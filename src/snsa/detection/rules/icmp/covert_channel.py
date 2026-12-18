"""ICMP Covert Channel detection rule (icmp_covert_channel).

Detects low-and-slow exfiltration hidden inside normal-looking echo
bodies. Unlike tunneling (volume/entropy driven), this rule looks at
*consistency across packets of one directional flow* plus payload
shape, so it can fire at low rates on standard-sized pings.

Tier 2 weights/threshold are the plan's priors for
`ICMPCovertChannelRule`:
- non_os_payload_divergence (0.35): 1 - similarity to stock OS ping
  fills (Windows literal / Linux-style incrementing bytes).
- payload_variance (0.30): fraction of packets (after the first) whose
  payload differs materially from the previous packet in the flow.
  A stock pinger resends (nearly) the same body; Linux differs only in
  an 8-byte timestamp, hence a fractional-difference test, not equality.
- seq_id_inconsistency (0.20): fraction of packets whose ICMP id changes
  or whose sequence number is not previous+1 (mod 65536).
- base64_ascii_signature (0.15): base64-alphabet fraction of the payload,
  counted only to the extent the payload is non-stock (a stock Windows
  fill is also all-letters).

State key (plan): `icmp:covert:patterns:{src}:{dst}` (payload-change
events). Auxiliary keys: `icmp:covert:total:{src}:{dst}` and
`icmp:covert:seqinc:{src}:{dst}`.

Per-flow *value* memory: StateManager keeps only timestamps, so
comparing "this payload vs the previous one" needs the previous
payload head / id / seq. That is held in a small bounded LRU
(`_FLOW_MEMORY_MAX_FLOWS`) attached to the StateManager *instance*
(so separate engines never share it). Memory is only trusted when the
StateManager still shows a prior packet for the flow in-window, so
`DetectionEngine.reset()` / `StateManager.clear()` correctly
invalidates it too.
"""

from collections import OrderedDict
from datetime import datetime, timedelta
from typing import Any, Dict, Optional, Tuple

from snsa.detection.interface import DetectionRule
from snsa.events.schema import NormalizedEvent
from snsa.detection.findings.models import Finding

from .features import (
    clip as _clip,
    severity_from_score as _severity_from_score,
    load_rule_config as _load_rule_config,
    os_pattern_similarity as _os_pattern_similarity,
    base64_charset_ratio as _base64_charset_ratio,
)

_FLOW_MEMORY_MAX_FLOWS = 50_000

_DEFAULT_CONFIG: Dict[str, Any] = {
    "window_seconds": 120,
    "burst_window_seconds": 10,
    "min_samples": 6,
    "weights": {
        "non_os_payload_divergence": 0.35,
        "payload_variance": 0.30,
        "seq_id_inconsistency": 0.20,
        "base64_ascii_signature": 0.15,
    },
    "thresholds": {
        "non_os_payload_divergence": 0.5,
        "payload_variance": 0.5,
        "seq_id_inconsistency": 0.3,
        "base64_ascii_signature": 0.8,
    },
    "score_threshold": 0.53,
    # Fraction of differing byte positions above which two consecutive
    # payloads in a flow count as "changed".
    "payload_change_fraction": 0.25,
}


def _load_config() -> Dict[str, Any]:
    return _load_rule_config(__file__, "covert_channel_model.json", _DEFAULT_CONFIG)


_CONFIG: Dict[str, Any] = _load_config()


def _flow_memory(state: Any) -> "OrderedDict[str, Tuple[bytes, Optional[int], Optional[int]]]":
    mem = getattr(state, "_icmp_covert_flow_memory", None)
    if mem is None:
        mem = OrderedDict()
        setattr(state, "_icmp_covert_flow_memory", mem)
    return mem


def _diff_fraction(a: bytes, b: bytes) -> float:
    n = max(len(a), len(b))
    if n == 0:
        return 0.0
    same = sum(1 for x, y in zip(a, b) if x == y)
    return 1.0 - same / n


class ICMPCovertChannelRule(DetectionRule):
    """Detect low-and-slow covert payload channels in ICMP echo traffic."""

    rule_id = "icmp_covert_channel"
    enabled = True

    def __init__(
        self,
        window_seconds: Optional[int] = None,
        score_threshold: Optional[float] = None,
    ):
        self._window_override = window_seconds
        self._score_threshold_override = score_threshold

    def evaluate(
        self, event: NormalizedEvent, features: Dict[str, Any]
    ) -> Optional[Finding]:
        if event.protocol != "ICMP":
            return None
        if event.event_type not in ("echo_request", "echo_reply"):
            return None
        if not features.get("has_payload", False):
            return None

        src_ip = event.src_ip or "unknown"
        dst_ip = event.dst_ip or "unknown"
        ts = event.timestamp
        window_seconds = (self._window_override if self._window_override is not None else _CONFIG["window_seconds"])
        score_threshold = (self._score_threshold_override if self._score_threshold_override is not None else _CONFIG["score_threshold"])
        weights = _CONFIG["weights"]
        thresholds = _CONFIG["thresholds"]

        try:
            head = bytes.fromhex(event.payload.get("payload_head_hex", "") or "")
        except ValueError:
            head = b""
        icmp_id = features.get("icmp_id")
        icmp_seq = features.get("icmp_seq")

        flow = f"{src_ip}:{dst_ip}"
        total_key = f"icmp:covert:total:{flow}"
        patterns_key = f"icmp:covert:patterns:{flow}"
        seqinc_key = f"icmp:covert:seqinc:{flow}"

        prior_total = self.state.count_recent(total_key, ts, window_seconds=window_seconds)
        mem = _flow_memory(self.state)
        prev = mem.get(flow) if prior_total > 0 else None

        if prev is not None:
            prev_head, prev_id, prev_seq = prev
            if _diff_fraction(prev_head, head) > _CONFIG["payload_change_fraction"]:
                self.state.record(patterns_key, ts)
            expected_seq = None if prev_seq is None else (prev_seq + 1) & 0xFFFF
            if (icmp_id != prev_id) or (
                icmp_seq is not None and expected_seq is not None and icmp_seq != expected_seq
            ):
                self.state.record(seqinc_key, ts)

        if flow not in mem and len(mem) >= _FLOW_MEMORY_MAX_FLOWS:
            mem.popitem(last=False)
        mem[flow] = (head, icmp_id, icmp_seq)
        mem.move_to_end(flow)
        self.state.record(total_key, ts)

        total = prior_total + 1
        if total < _CONFIG["min_samples"]:
            return None

        patterns = self.state.count_recent(patterns_key, ts, window_seconds=window_seconds)
        seqinc = self.state.count_recent(seqinc_key, ts, window_seconds=window_seconds)
        pairs = max(total - 1, 1)

        similarity = _os_pattern_similarity(head)
        divergence = 1.0 - similarity
        b64_ratio = _base64_charset_ratio(head)
        normalized = {
            "non_os_payload_divergence": _clip(divergence),
            "payload_variance": _clip(patterns / pairs),
            "seq_id_inconsistency": _clip(seqinc / pairs),
            "base64_ascii_signature": _clip(b64_ratio * divergence),
        }
        contributions = {
            k: round(weights.get(k, 0.0) * v, 4) for k, v in normalized.items()
        }
        weighted_score = sum(contributions.values())
        if weighted_score < score_threshold:
            return None

        tags = []
        for name, tag in (
            ("non_os_payload_divergence", "non_os_payload"),
            ("payload_variance", "varying_payload_content"),
            ("seq_id_inconsistency", "seq_id_irregularity"),
            ("base64_ascii_signature", "base64_like_payload"),
        ):
            if normalized[name] >= thresholds[name]:
                tags.append(tag)

        top_factors = sorted(contributions, key=contributions.get, reverse=True)[:3]
        severity = _severity_from_score(weighted_score)
        evidence: Dict[str, Any] = {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "window_seconds": window_seconds,
            "tags": tags,
            "raw_features": {
                "packets_in_flow": total,
                "payload_change_events": patterns,
                "seq_id_inconsistency_events": seqinc,
                "os_pattern_similarity": round(similarity, 3),
                "base64_charset_ratio": round(b64_ratio, 3),
                "payload_size": features.get("payload_size", 0),
            },
            "normalized_features": normalized,
            "weights": weights,
            "weighted_contributions": contributions,
            "top_contributing_factors": top_factors,
            "heuristic_score": round(weighted_score, 4),
        }
        reason = (
            f"Possible ICMP covert channel (heuristic_score={weighted_score:.2f}, "
            f"severity={severity}): {total} echo packets {src_ip}->{dst_ip} in "
            f"{window_seconds}s, top factors {', '.join(top_factors)}"
        )
        return Finding(
            rule_id=self.rule_id,
            timestamp=datetime.utcnow(),
            window_start=ts - timedelta(seconds=window_seconds),
            window_end=ts,
            protocol="ICMP",
            severity=severity,
            reason=reason,
            evidence=evidence,
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
            entity_ip=src_ip,
            heuristic_score=round(weighted_score, 3),
        )

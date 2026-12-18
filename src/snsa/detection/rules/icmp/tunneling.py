"""ICMP Tunneling detection rule (icmp_tunneling).

Detects bi-directional ICMP payload encapsulation -- the behaviour of
tools like ptunnel, icmpsh, and hans, which smuggle arbitrary data
inside echo request/reply bodies in both directions (the client sends
attacker-controlled data in echo requests, and the far end answers
with its own payload in echo replies, rather than a reply simply
echoing the request's bytes back).

Signals (Tier 2 weights are exactly as specified in the calibration
plan's pre-flight dossier for `ICMPTunnelingRule`):
- payload_size_anomaly (0.30): deviation of this packet's payload
  size from the RFC/engineering baseline of 56 bytes (Tier 1 fixed).
- payload_entropy (0.30): Shannon entropy of this packet's payload;
  tunneled/encrypted data looks far more random than a stock OS ping
  fill pattern.
- echo_rate_volume (0.20): how many echo request/reply packets this
  (src, dst) flow has exchanged in the window -- tunnels are
  typically much chattier than a human running `ping`.
- bidirectional_payload (0.20): whether *both* directions of the flow
  have carried an anomalous (non-baseline-size or high-entropy)
  payload in the window. A plain ping always has the reply mirror the
  request's bytes; a tunnel usually has independent, non-mirrored
  payload content flowing each way.

State management:
The plan specifies state keys `icmp:tun:flow:{src}:{dst}` and
`icmp:tun:bytes:{src}:{dst}` literally, i.e. per-*directional* flow
(not a canonicalized/sorted pair). This rule honours that literally:
`echo_rate_volume` sums the forward and reverse directional counts
(by looking up both `{src}:{dst}` and `{dst}:{src}`), and
`bidirectional_payload` checks whether *both* directional
`icmp:tun:bytes:*` keys have at least one recent anomalous-payload
observation -- which is the natural reading of "bidirectional" when
the state keys themselves are kept directional.
"""

from datetime import datetime, timedelta
from typing import Any, Dict, Optional

from snsa.detection.interface import DetectionRule
from snsa.events.schema import NormalizedEvent
from snsa.detection.findings.models import Finding

from .features import (
    clip as _clip,
    severity_from_score as _severity_from_score,
    load_rule_config as _load_rule_config,
    os_pattern_similarity as _os_pattern_similarity,
)

_BASELINE_PAYLOAD_SIZE = 56  # Tier 1 fixed (RFC/engineering baseline)


def features_head_hex(event: NormalizedEvent) -> str:
    return event.payload.get("payload_head_hex", "") or ""


_DEFAULT_CONFIG: Dict[str, Any] = {
    "window_seconds": 120,
    "burst_window_seconds": 10,
    "min_samples": 6,
    "weights": {
        "payload_size_anomaly": 0.30,
        "payload_entropy": 0.30,
        "echo_rate_volume": 0.20,
        "bidirectional_payload": 0.20,
    },
    "thresholds": {
        # Human-readable tagging thresholds, not score gates.
        "payload_entropy": 6.0,
        "payload_size_delta": 16,
    },
    "score_threshold": 0.49,
    # Caps used to normalize volumetric / size-delta signals into [0,1].
    "payload_size_delta_cap": 200,
    "payload_entropy_cap": 7.5,  # bytes have at most 8.0 bits of entropy
    "echo_rate_volume_cap": 40,
    # Similarity at/above which a payload is considered a stock OS ping fill.
    "stock_fill_similarity": 0.8,
}


def _load_config() -> Dict[str, Any]:
    return _load_rule_config(__file__, "tunneling_model.json", _DEFAULT_CONFIG)


_CONFIG: Dict[str, Any] = _load_config()


class ICMPTunnelingRule(DetectionRule):
    """Detect bi-directional ICMP payload tunneling via weighted scoring."""

    rule_id = "icmp_tunneling"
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
        # Only echo request/reply carry the free-form payload this
        # rule is about; error-type messages embed a foreign IP
        # header instead, not attacker-controlled tunnel data.
        if event.event_type not in ("echo_request", "echo_reply"):
            return None

        src_ip = event.src_ip or "unknown"
        dst_ip = event.dst_ip or "unknown"
        ts = event.timestamp

        window_seconds = (self._window_override if self._window_override is not None else _CONFIG["window_seconds"])
        score_threshold = (self._score_threshold_override if self._score_threshold_override is not None else _CONFIG["score_threshold"])
        weights = _CONFIG["weights"]
        thresholds = _CONFIG["thresholds"]

        payload_size = features.get("payload_size", 0)
        payload_entropy = features.get("payload_entropy", 0.0)
        payload_size_delta = abs(payload_size - _BASELINE_PAYLOAD_SIZE)

        # A payload that matches a stock OS ping fill (Windows literal
        # or Linux-style incrementing bytes) is ordinary ping traffic
        # regardless of its length (Windows pings 32 bytes, not 56),
        # so it must not contribute size/entropy evidence.
        try:
            head = bytes.fromhex(features_head_hex(event))
        except ValueError:
            head = b""
        stock_fill = (
            len(head) >= min(payload_size, 8)
            and _os_pattern_similarity(head) >= _CONFIG["stock_fill_similarity"]
        )
        if stock_fill:
            payload_size_delta = 0
            payload_entropy = 0.0

        # --- State bookkeeping (directional, per the plan's literal key names) ---
        forward_flow_key = f"icmp:tun:flow:{src_ip}:{dst_ip}"
        reverse_flow_key = f"icmp:tun:flow:{dst_ip}:{src_ip}"
        self.state.record(forward_flow_key, ts)

        is_anomalous_payload = (
            payload_size_delta >= thresholds["payload_size_delta"]
            or payload_entropy >= thresholds["payload_entropy"]
        )
        forward_bytes_key = f"icmp:tun:bytes:{src_ip}:{dst_ip}"
        reverse_bytes_key = f"icmp:tun:bytes:{dst_ip}:{src_ip}"
        if is_anomalous_payload:
            self.state.record(forward_bytes_key, ts)

        # --- Count retrieval ---
        forward_count = self.state.count_recent(
            forward_flow_key, ts, window_seconds=window_seconds
        )
        reverse_count = self.state.count_recent(
            reverse_flow_key, ts, window_seconds=window_seconds
        )
        echo_volume = forward_count + reverse_count

        if echo_volume < _CONFIG["min_samples"]:
            return None

        forward_anomalous = self.state.count_recent(
            forward_bytes_key, ts, window_seconds=window_seconds
        )
        reverse_anomalous = self.state.count_recent(
            reverse_bytes_key, ts, window_seconds=window_seconds
        )
        bidirectional_payload = forward_anomalous > 0 and reverse_anomalous > 0

        # --- Feature computation ---
        normalized = {
            "payload_size_anomaly": _clip(
                payload_size_delta / _CONFIG["payload_size_delta_cap"]
            ),
            "payload_entropy": _clip(
                payload_entropy / _CONFIG["payload_entropy_cap"]
            ),
            "echo_rate_volume": _clip(echo_volume / _CONFIG["echo_rate_volume_cap"]),
            "bidirectional_payload": 1.0 if bidirectional_payload else 0.0,
        }

        contributions = {
            key: round(weights.get(key, 0.0) * value, 4)
            for key, value in normalized.items()
        }
        weighted_score = sum(contributions.values())

        if weighted_score < score_threshold:
            return None

        tags = []
        if payload_size_delta >= thresholds["payload_size_delta"]:
            tags.append("anomalous_payload_size")
        if payload_entropy >= thresholds["payload_entropy"]:
            tags.append("high_payload_entropy")
        if bidirectional_payload:
            tags.append("bidirectional_payload_exchange")
        if echo_volume >= _CONFIG["echo_rate_volume_cap"]:
            tags.append("high_echo_volume")

        top_factors = sorted(contributions, key=contributions.get, reverse=True)[:3]
        severity = _severity_from_score(weighted_score)

        evidence: Dict[str, Any] = {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "window_seconds": window_seconds,
            "tags": tags,
            "raw_features": {
                "payload_size": payload_size,
                "payload_size_delta_from_baseline": payload_size_delta,
                "payload_entropy": round(payload_entropy, 3),
                "echo_volume_forward": forward_count,
                "echo_volume_reverse": reverse_count,
                "echo_volume_total": echo_volume,
                "anomalous_payload_forward_count": forward_anomalous,
                "anomalous_payload_reverse_count": reverse_anomalous,
            },
            "normalized_features": normalized,
            "weights": weights,
            "weighted_contributions": contributions,
            "top_contributing_factors": top_factors,
            "heuristic_score": round(weighted_score, 4),
            "bidirectional_payload": bidirectional_payload,
        }

        reason = (
            f"Possible ICMP tunneling (heuristic_score={weighted_score:.2f}, "
            f"severity={severity}): {echo_volume} echo packets between "
            f"{src_ip} and {dst_ip} in {window_seconds}s, top factors "
            f"{', '.join(top_factors)}"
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

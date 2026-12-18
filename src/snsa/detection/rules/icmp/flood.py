"""ICMP Flood detection rule (icmp_flood).

Detects echo-request flooding and Smurf-style broadcast reflection
from a single source IP using a weighted behavioural score. Tier 2
weights/threshold are the plan's initial priors for `ICMPFloodRule`:

- request_rate (0.35): echo requests sent by the source in the window
  (log-free linear cap; Tier 3 `request_rate_cap`).
- burst_concentration (0.30): how much of that volume lands in the
  short burst sub-window versus a uniform spread.
- broadcast_destination (0.20): fraction of the source's requests
  addressed to a broadcast-style destination (Smurf amplification).
- destination_fanout (0.15): distinct destinations touched by the
  source in the window.

State keys (plan): `icmp:flood:rate:{src}`, `icmp:flood:dsts:{src}`.
Auxiliary keys (needed because StateManager stores only timestamps):
`icmp:flood:dst_seen:{src}:{dst}` (first-seen marker for distinct
counting) and `icmp:flood:bcast:{src}` (broadcast-destined requests).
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
    count_windows as _count_windows,
    first_seen_in_window as _first_seen_in_window,
)

_DEFAULT_CONFIG: Dict[str, Any] = {
    "window_seconds": 120,
    "burst_window_seconds": 10,
    "min_samples": 15,
    "weights": {
        "request_rate": 0.35,
        "burst_concentration": 0.30,
        "broadcast_destination": 0.20,
        "destination_fanout": 0.15,
    },
    "thresholds": {
        "broadcast_destination": 0.5,
        "burst_concentration": 0.6,
        "destination_fanout": 0.5,
    },
    "score_threshold": 0.65,
    "request_rate_cap": 80,
    "destination_fanout_cap": 20,
    "trusted_source_ips": [],
    "allowlist_dampening": 0.30,
}


def _load_config() -> Dict[str, Any]:
    config = _load_rule_config(__file__, "flood_model.json", _DEFAULT_CONFIG)
    config["trusted_ip_set"] = set(config.get("trusted_source_ips", []))
    return config


_CONFIG: Dict[str, Any] = _load_config()


class ICMPFloodRule(DetectionRule):
    """Detect ICMP echo-request floods / broadcast reflection per source."""

    rule_id = "icmp_flood"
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
        if event.event_type != "echo_request":
            return None

        src_ip = event.src_ip or "unknown"
        dst_ip = event.dst_ip or "unknown"
        ts = event.timestamp

        window_seconds = (self._window_override if self._window_override is not None else _CONFIG["window_seconds"])
        burst_window_seconds = min(_CONFIG["burst_window_seconds"], window_seconds)
        score_threshold = (self._score_threshold_override if self._score_threshold_override is not None else _CONFIG["score_threshold"])
        weights = _CONFIG["weights"]
        thresholds = _CONFIG["thresholds"]

        rate_key = f"icmp:flood:rate:{src_ip}"
        dsts_key = f"icmp:flood:dsts:{src_ip}"
        dst_seen_key = f"icmp:flood:dst_seen:{src_ip}:{dst_ip}"
        bcast_key = f"icmp:flood:bcast:{src_ip}"

        # Distinctness bookkeeping must precede recording the marker.
        if _first_seen_in_window(self.state, dst_seen_key, ts, window_seconds):
            self.state.record(dsts_key, ts)
        self.state.record(dst_seen_key, ts)
        if features.get("is_broadcast_dst", False):
            self.state.record(bcast_key, ts)
        self.state.record(rate_key, ts)

        count, count_burst = _count_windows(
            self.state, rate_key, ts, window_seconds, burst_window_seconds
        )
        if count < _CONFIG["min_samples"]:
            return None

        distinct_dsts = self.state.count_recent(dsts_key, ts, window_seconds=window_seconds)
        bcast_count = self.state.count_recent(bcast_key, ts, window_seconds=window_seconds)

        expected_uniform = count * (burst_window_seconds / window_seconds)
        burst_ratio = count_burst / max(expected_uniform, 1e-6)
        broadcast_fraction = bcast_count / max(count, 1)

        normalized = {
            "request_rate": _clip(count / _CONFIG["request_rate_cap"]),
            "burst_concentration": _clip((burst_ratio - 1.0) / 4.0),
            "broadcast_destination": _clip(broadcast_fraction),
            "destination_fanout": _clip(distinct_dsts / _CONFIG["destination_fanout_cap"]),
        }
        contributions = {
            k: round(weights.get(k, 0.0) * v, 4) for k, v in normalized.items()
        }
        weighted_score = sum(contributions.values())

        trusted = src_ip in _CONFIG["trusted_ip_set"]
        if trusted:
            weighted_score *= _CONFIG["allowlist_dampening"]

        if weighted_score < score_threshold:
            return None

        tags = []
        if broadcast_fraction >= thresholds["broadcast_destination"]:
            tags.append("broadcast_reflection")
        if burst_ratio >= thresholds["burst_concentration"] + 1.0:
            tags.append("concentrated_burst")
        if normalized["destination_fanout"] >= thresholds["destination_fanout"]:
            tags.append("wide_destination_fanout")
        if count >= _CONFIG["request_rate_cap"]:
            tags.append("high_request_volume")

        top_factors = sorted(contributions, key=contributions.get, reverse=True)[:3]
        severity = _severity_from_score(weighted_score)

        evidence: Dict[str, Any] = {
            "src_ip": src_ip,
            "latest_dst_ip": dst_ip,
            "window_seconds": window_seconds,
            "tags": tags,
            "raw_features": {
                "request_count": count,
                "request_count_burst_window": count_burst,
                "broadcast_request_count": bcast_count,
                "distinct_destinations": distinct_dsts,
                "burst_concentration_ratio": round(burst_ratio, 3),
                "broadcast_fraction": round(broadcast_fraction, 3),
            },
            "normalized_features": normalized,
            "weights": weights,
            "weighted_contributions": contributions,
            "top_contributing_factors": top_factors,
            "heuristic_score": round(weighted_score, 4),
            "dampened": trusted,
        }
        reason = (
            f"ICMP flood (heuristic_score={weighted_score:.2f}, severity={severity}): "
            f"{count} echo requests from {src_ip} in {window_seconds}s "
            f"({distinct_dsts} destinations, {bcast_count} broadcast)"
        )
        if trusted:
            reason += " [score dampened: trusted source IP]"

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

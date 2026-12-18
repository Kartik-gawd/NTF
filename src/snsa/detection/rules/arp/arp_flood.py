"""ARP flood / broadcast saturation detection rule.

Target: broadcast-domain DoS via ARP request volume. Evaluates ARP
*requests* only (op == 1) for the volume/burst/target-diversity
signals, since "request_volume" is explicitly a request-side metric
in the plan; broadcast_ratio is computed over the same request stream
(ARP requests are broadcast by design, so a *lower* broadcast_ratio
from an otherwise high-volume source is itself informative -- it
suggests unicast probing rather than segment-wide saturation).

State keys:
  arp:flood:req:{mac}    -- timestamp log of all requests from this
                             MAC. Both the full-window volume and the
                             burst-window count (the plan's separate
                             "arp:flood:burst:{mac}" concept) are
                             derived from this single key via
                             count_windows()'s two-window traversal,
                             rather than double-recording the same
                             observation into two deques.
  arp:flood:bcast:{mac}   -- namespaced sub-key: timestamp log of
                             just the broadcast-destined requests from
                             this MAC, for broadcast_ratio.
  arp:flood:targets:{mac}:{ip} / arp:flood:distinct:{mac}
                          -- distinct-target tracking, same
                             first_seen_in_window pattern nxdomain.py
                             uses for distinct-domain tracking.
"""

from typing import Any, Dict, Optional

from snsa.detection.interface import DetectionRule
from snsa.events.schema import NormalizedEvent
from snsa.detection.findings.models import Finding

from .features import (
    clip, severity_from_score, load_rule_config, count_windows,
    first_seen_in_window, entity_mac,
)

_DEFAULT_CONFIG: Dict[str, Any] = {
    "weights": {
        "request_volume": 0.35,
        "burst_concentration": 0.30,
        "target_diversity": 0.20,
        "broadcast_ratio": 0.15,
    },
    "score_threshold": 0.58,
    "window_seconds": 60,
    "burst_window_seconds": 10,
    "volume_cap": 200,
    # Tier 3 placeholders not given a value in the plan.
    "target_diversity_cap": 30,
    "min_samples": 5,
}


def _load_model() -> Dict[str, Any]:
    return load_rule_config(__file__, "arp_flood_model.json", _DEFAULT_CONFIG)


_MODEL_CACHE: Dict[str, Any] = _load_model()


def _get_model() -> Dict[str, Any]:
    return _MODEL_CACHE


class ARPFloodRule(DetectionRule):
    """Detect ARP request-flood / broadcast-saturation behavior per MAC."""

    rule_id = "arp_flood"

    def evaluate(self, event: NormalizedEvent, features: Dict[str, Any]) -> Optional[Finding]:
        if event.protocol != "ARP" or event.payload.get("opcode") != 1:
            return None

        model = _get_model()
        weights = model["weights"]
        window = model["window_seconds"]
        burst_window = model["burst_window_seconds"]

        mac = entity_mac(event)
        if not mac:
            return None

        payload = event.payload
        target_ip = payload.get("pdst", "")
        is_broadcast = payload.get("is_broadcast", False)

        req_key = f"arp:flood:req:{mac}"
        bcast_key = f"arp:flood:bcast:{mac}"
        target_key = f"arp:flood:targets:{mac}:{target_ip}" if target_ip else None
        distinct_key = f"arp:flood:distinct:{mac}"

        is_new_target = (
            first_seen_in_window(self.state, target_key, event.timestamp, window) if target_key else False
        )

        self.state.record(req_key, event.timestamp)
        if is_broadcast:
            self.state.record(bcast_key, event.timestamp)
        if target_key:
            self.state.record(target_key, event.timestamp)
        if is_new_target:
            self.state.record(distinct_key, event.timestamp)

        req_count, burst_count = count_windows(self.state, req_key, event.timestamp, window, burst_window)
        if req_count < model["min_samples"]:
            return None

        bcast_count = self.state.count_recent(bcast_key, event.timestamp, window_seconds=window)
        distinct_count = self.state.count_recent(distinct_key, event.timestamp, window_seconds=window)

        expected_uniform = req_count * (burst_window / window)
        burst_ratio = burst_count / max(expected_uniform, 1e-6)
        broadcast_ratio = bcast_count / max(req_count, 1)

        normalized = {
            "request_volume": clip(req_count / model["volume_cap"]),
            "burst_concentration": clip((burst_ratio - 1.0) / 4.0),
            "target_diversity": clip(distinct_count / model["target_diversity_cap"]),
            "broadcast_ratio": clip(broadcast_ratio),
        }
        contributions = {k: round(weights[k] * v, 4) for k, v in normalized.items()}
        weighted_score = sum(contributions.values())

        if weighted_score < model["score_threshold"]:
            return None

        severity = severity_from_score(weighted_score)
        tags = []
        if req_count >= model["volume_cap"]:
            tags.append("volume_cap_exceeded")
        if burst_ratio >= 2.0:
            tags.append("concentrated_burst")
        if distinct_count >= model["target_diversity_cap"] * 0.5:
            tags.append("broad_target_diversity")
        if broadcast_ratio >= 0.8:
            tags.append("broadcast_saturation")

        top_factors = sorted(contributions, key=contributions.get, reverse=True)[:3]
        evidence = {
            "mac": mac,
            "tags": tags,
            "raw_features": {
                "request_count": req_count,
                "burst_count": burst_count,
                "broadcast_count": bcast_count,
                "distinct_targets": distinct_count,
                "burst_ratio": round(burst_ratio, 3),
            },
            "normalized_features": normalized,
            "weights": weights,
            "weighted_contributions": contributions,
            "top_contributing_factors": top_factors,
            "heuristic_score": round(weighted_score, 4),
        }
        reason = (
            f"ARP flood indicator (heuristic_score={weighted_score:.2f}, "
            f"severity={severity}): {req_count} requests from {mac} in "
            f"{window}s window, top factors {', '.join(top_factors)}"
        )

        return Finding(
            rule_id=self.rule_id,
            timestamp=event.timestamp,
            window_start=event.timestamp,
            window_end=event.timestamp,
            protocol="ARP",
            severity=severity,
            reason=reason,
            evidence=evidence,
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
            entity_ip=mac,
            heuristic_score=round(weighted_score, 3),
        )

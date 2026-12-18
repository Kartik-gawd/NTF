"""ARP reconnaissance / network sweep detection rule.

Target: host-discovery sweeps (nmap -sn, netdiscover, arp-scan).
Evaluates both requests and replies from a MAC -- request_only_ratio
specifically needs to see this MAC's reply activity too, to tell
"mostly asks, rarely answers" (recon) apart from a normal chatty host.

State keys:
  arp:recon:targets:{mac}:{ip} / arp:recon:distinct:{mac}
                              -- distinct-target breadth, same pattern
                                 as arp_flood's target diversity.
  arp:recon:req:{mac} / arp:recon:reply:{mac}
                              -- namespaced sub-keys for
                                 request_only_ratio. get_observations()
                                 on arp:recon:req:{mac} also supplies
                                 the raw timestamp list timing_regularity
                                 needs -- no extra key required.
  arp:recon:last_target:{mac} -- record_value() latest-value store
                                 (the new StateManager primitive) for
                                 sequential-target detection.
  arp:recon:sequential:{mac}  -- timestamp log of events where the
                                 current target IP was adjacent
                                 (same /24, last octet distance 1) to
                                 the previous one from this MAC.
"""

import statistics
from typing import Any, Dict, Optional

from snsa.detection.interface import DetectionRule
from snsa.events.schema import NormalizedEvent
from snsa.detection.findings.models import Finding

from .features import (
    clip, severity_from_score, load_rule_config, first_seen_in_window,
    entity_mac, ip_last_octet_distance,
)

_DEFAULT_CONFIG: Dict[str, Any] = {
    "weights": {
        "sequential_target_ips": 0.35,
        "target_breadth": 0.30,
        "request_only_ratio": 0.20,
        "timing_regularity": 0.15,
    },
    "score_threshold": 0.60,
    "window_seconds": 120,
    "target_breadth_cap": 50,
    # Tier 3 placeholders not given a value in the plan.
    "sequential_cap": 5,
    "min_samples": 5,
}


def _load_model() -> Dict[str, Any]:
    return load_rule_config(__file__, "arp_recon_model.json", _DEFAULT_CONFIG)


_MODEL_CACHE: Dict[str, Any] = _load_model()


def _get_model() -> Dict[str, Any]:
    return _MODEL_CACHE


def _timing_regularity(gaps_seconds):
    """Coefficient-of-variation based regularity: low variance relative
    to the mean gap (scripted/automated timing) -> value near 1.0.
    Needs at least 2 gaps (3 timestamps); otherwise 0.0 (insufficient
    data, not "irregular")."""
    if len(gaps_seconds) < 2:
        return 0.0
    mean_gap = statistics.mean(gaps_seconds)
    if mean_gap <= 0:
        return 0.0
    cv = statistics.stdev(gaps_seconds) / mean_gap
    return clip(1.0 - cv)


class ARPReconRule(DetectionRule):
    """Detect ARP-sweep host-discovery behavior per MAC."""

    rule_id = "arp_recon"

    def evaluate(self, event: NormalizedEvent, features: Dict[str, Any]) -> Optional[Finding]:
        if event.protocol != "ARP":
            return None

        model = _get_model()
        weights = model["weights"]
        window = model["window_seconds"]

        mac = entity_mac(event)
        if not mac:
            return None

        payload = event.payload
        opcode = payload.get("opcode")
        is_request = opcode == 1
        target_ip = payload.get("pdst", "")

        req_key = f"arp:recon:req:{mac}"
        reply_key = f"arp:recon:reply:{mac}"

        if is_request:
            self.state.record(req_key, event.timestamp)
        elif opcode == 2:
            self.state.record(reply_key, event.timestamp)
            return None  # recon scoring only fires on the probing side
        else:
            return None

        target_key = f"arp:recon:targets:{mac}:{target_ip}" if target_ip else None
        distinct_key = f"arp:recon:distinct:{mac}"
        is_new_target = (
            first_seen_in_window(self.state, target_key, event.timestamp, window) if target_key else False
        )
        if target_key:
            self.state.record(target_key, event.timestamp)
        if is_new_target:
            self.state.record(distinct_key, event.timestamp)

        last_target_key = f"arp:recon:last_target:{mac}"
        prev_target = self.state.get_latest_value(last_target_key)
        distance = ip_last_octet_distance(prev_target, target_ip) if prev_target else None
        self.state.record_value(last_target_key, event.timestamp, target_ip)
        if distance == 1:
            self.state.record(f"arp:recon:sequential:{mac}", event.timestamp)

        req_count = self.state.count_recent(req_key, event.timestamp, window_seconds=window)
        if req_count < model["min_samples"]:
            return None

        reply_count = self.state.count_recent(reply_key, event.timestamp, window_seconds=window)
        distinct_count = self.state.count_recent(distinct_key, event.timestamp, window_seconds=window)
        sequential_count = self.state.count_recent(f"arp:recon:sequential:{mac}", event.timestamp, window_seconds=window)

        timestamps = self.state.get_observations(req_key)
        gaps = [
            (b - a).total_seconds()
            for a, b in zip(timestamps, timestamps[1:])
        ]
        regularity = _timing_regularity(gaps)

        request_only_ratio = req_count / max(req_count + reply_count, 1)

        normalized = {
            "sequential_target_ips": clip(sequential_count / model["sequential_cap"]),
            "target_breadth": clip(distinct_count / model["target_breadth_cap"]),
            "request_only_ratio": clip(request_only_ratio),
            "timing_regularity": regularity,
        }
        contributions = {k: round(weights[k] * v, 4) for k, v in normalized.items()}
        weighted_score = sum(contributions.values())

        if weighted_score < model["score_threshold"]:
            return None

        severity = severity_from_score(weighted_score)
        tags = []
        if sequential_count >= 3:
            tags.append("sequential_sweep")
        if distinct_count >= model["target_breadth_cap"] * 0.3:
            tags.append("broad_target_breadth")
        if request_only_ratio >= 0.9:
            tags.append("request_only")
        if regularity >= 0.8:
            tags.append("regular_timing")

        top_factors = sorted(contributions, key=contributions.get, reverse=True)[:3]
        evidence = {
            "mac": mac,
            "tags": tags,
            "raw_features": {
                "request_count": req_count,
                "reply_count": reply_count,
                "distinct_targets": distinct_count,
                "sequential_count": sequential_count,
                "regularity": round(regularity, 3),
            },
            "normalized_features": normalized,
            "weights": weights,
            "weighted_contributions": contributions,
            "top_contributing_factors": top_factors,
            "heuristic_score": round(weighted_score, 4),
        }
        reason = (
            f"ARP recon indicator (heuristic_score={weighted_score:.2f}, "
            f"severity={severity}): {mac} probed {distinct_count} distinct "
            f"IPs in {window}s, top factors {', '.join(top_factors)}"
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

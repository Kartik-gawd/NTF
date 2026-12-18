"""ARP gratuitous-anomaly detection rule.

Target: stealthy poisoning via gratuitous ARP (psrc == pdst) without
a preceding request -- a technique that bypasses request-based
heuristics entirely. Only evaluates events where is_gratuitous is
True (Tier 1, fixed per the plan); request/reply opcode doesn't
matter since gratuitous ARP is legitimately sent as either.

State keys:
  arp:grat:count:{mac}       -- timestamp log of gratuitous claims
                                 sent by this MAC (any IP).
  arp:grat:owner:{ip}        -- record_value() latest-value store:
                                 which MAC most recently gratuitously
                                 claimed this IP.
  arp:grat:pair:{ip}:{mac}   -- namespaced sub-key: has this specific
                                 (ip, mac) pair been seen gratuitously
                                 claimed before in-window, for
                                 new_mac_for_ip (distinct from
                                 ip_conflict, which requires an
                                 existing *different* owner).
"""

from typing import Any, Dict, Optional

from snsa.detection.interface import DetectionRule
from snsa.events.schema import NormalizedEvent
from snsa.detection.findings.models import Finding

from .features import (
    clip, severity_from_score, load_rule_config, first_seen_in_window,
    entity_mac, entity_claimed_ip, is_gateway_ip, is_redundancy_protocol_mac,
)

_DEFAULT_CONFIG: Dict[str, Any] = {
    "weights": {
        "gratuitous_burst": 0.35,
        "ip_conflict": 0.30,
        "new_mac_for_ip": 0.20,
        "gateway_claim": 0.15,
    },
    "score_threshold": 0.48,
    "window_seconds": 120,
    # Tier 3 placeholders not given a value in the plan.
    "gratuitous_burst_cap": 3,
    "gateway_ips": [],
    "redundancy_protocol_dampening": 0.4,
}


def _load_model() -> Dict[str, Any]:
    return load_rule_config(__file__, "arp_gratuitous_anomaly_model.json", _DEFAULT_CONFIG)


_MODEL_CACHE: Dict[str, Any] = _load_model()


def _get_model() -> Dict[str, Any]:
    return _MODEL_CACHE


class ARPGratuitousAnomalyRule(DetectionRule):
    """Detect anomalous gratuitous ARP claims."""

    rule_id = "arp_gratuitous_anomaly"

    def evaluate(self, event: NormalizedEvent, features: Dict[str, Any]) -> Optional[Finding]:
        if event.protocol != "ARP" or not event.payload.get("is_gratuitous"):
            return None

        model = _get_model()
        weights = model["weights"]
        window = model["window_seconds"]

        mac = entity_mac(event)
        claimed_ip = entity_claimed_ip(event)
        if not mac or not claimed_ip:
            return None

        count_key = f"arp:grat:count:{mac}"
        owner_key = f"arp:grat:owner:{claimed_ip}"
        pair_key = f"arp:grat:pair:{claimed_ip}:{mac}"

        prev_owner = self.state.get_latest_value(owner_key)
        is_new_pair = first_seen_in_window(self.state, pair_key, event.timestamp, window)

        self.state.record(count_key, event.timestamp)
        self.state.record(pair_key, event.timestamp)
        self.state.record_value(owner_key, event.timestamp, mac)

        burst_count = self.state.count_recent(count_key, event.timestamp, window_seconds=window)

        ip_conflict = bool(prev_owner and prev_owner != mac)
        new_mac_for_ip = is_new_pair and not ip_conflict  # distinct from conflict, not a restatement of it

        gateway_ips = set(model.get("gateway_ips", []))
        gateway_claim = is_gateway_ip(claimed_ip, gateway_ips)

        normalized = {
            "gratuitous_burst": clip(burst_count / model["gratuitous_burst_cap"]),
            "ip_conflict": 1.0 if ip_conflict else 0.0,
            "new_mac_for_ip": 1.0 if new_mac_for_ip else 0.0,
            "gateway_claim": 1.0 if gateway_claim else 0.0,
        }
        contributions = {k: round(weights[k] * v, 4) for k, v in normalized.items()}
        weighted_score = sum(contributions.values())

        is_redundancy_claim = is_redundancy_protocol_mac(mac) or is_redundancy_protocol_mac(prev_owner or "")
        if is_redundancy_claim:
            weighted_score *= model.get("redundancy_protocol_dampening", 0.4)

        if weighted_score < model["score_threshold"]:
            return None

        severity = severity_from_score(weighted_score)
        tags = []
        if is_redundancy_claim:
            tags.append("redundancy_protocol_mac")
        if ip_conflict:
            tags.append("ip_conflict")
        if new_mac_for_ip:
            tags.append("new_mac_for_ip")
        if gateway_claim:
            tags.append("gateway_claim")
        if burst_count >= model["gratuitous_burst_cap"]:
            tags.append("gratuitous_burst")

        top_factors = sorted(contributions, key=contributions.get, reverse=True)[:3]
        evidence = {
            "claimed_ip": claimed_ip,
            "mac": mac,
            "previous_owner_mac": prev_owner,
            "tags": tags,
            "raw_features": {"gratuitous_burst_count": burst_count},
            "normalized_features": normalized,
            "weights": weights,
            "weighted_contributions": contributions,
            "top_contributing_factors": top_factors,
            "heuristic_score": round(weighted_score, 4),
            "redundancy_protocol_dampening_applied": is_redundancy_claim,
        }
        reason = (
            f"Gratuitous ARP anomaly (heuristic_score={weighted_score:.2f}, "
            f"severity={severity}): {claimed_ip} gratuitously claimed by "
            f"{mac}; top factors {', '.join(top_factors)}"
        )
        if is_redundancy_claim:
            reason += " [score dampened: VRRP/HSRP virtual MAC involved]"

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

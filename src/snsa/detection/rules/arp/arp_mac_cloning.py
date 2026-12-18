"""ARP MAC-cloning detection rule.

Target: a single MAC claiming multiple distinct IPs in rapid
succession -- the inverse of arp_spoofing (one IP, many MACs). Any
event asserts "this MAC is associated with psrc", so both requests
and replies are evaluated.

State keys:
  arp:mac:ips:{mac}                -- timestamp log of every claim
                                       event from this MAC (any IP).
  arp:mac:ips:{mac}:{ip} / arp:mac:distinct_ips:{mac}
                                    -- distinct-IP breadth tracking.
  arp:mac:seen:{mac}                -- namespaced sub-key, longer
                                       baseline window: has this MAC
                                       been seen on the segment before,
                                       for new_mac_on_segment.
"""

from typing import Any, Dict, Optional

from snsa.detection.interface import DetectionRule
from snsa.events.schema import NormalizedEvent
from snsa.detection.findings.models import Finding

from .features import (
    clip, severity_from_score, load_rule_config, first_seen_in_window,
    entity_mac, entity_claimed_ip, oui_vendor, is_locally_administered_mac,
    is_transient_dhcp_address,
)

_DEFAULT_CONFIG: Dict[str, Any] = {
    "weights": {
        "multi_ip_per_mac": 0.40,
        "ip_oscillation": 0.30,
        "new_mac_on_segment": 0.20,
        "oui_vendor_mismatch": 0.10,
    },
    "score_threshold": 0.54,
    "window_seconds": 120,
    # Tier 3 placeholders not given a value in the plan.
    "distinct_ip_cap": 5,
    "oscillation_cap": 5,
    "segment_baseline_seconds": 3600,
    "min_samples": 2,
    "oui_vendors": {},
}


def _load_model() -> Dict[str, Any]:
    return load_rule_config(__file__, "arp_mac_cloning_model.json", _DEFAULT_CONFIG)


_MODEL_CACHE: Dict[str, Any] = _load_model()


def _get_model() -> Dict[str, Any]:
    return _MODEL_CACHE


class ARPMACCloningRule(DetectionRule):
    """Detect a single MAC claiming multiple distinct IPs."""

    rule_id = "arp_mac_cloning"

    def evaluate(self, event: NormalizedEvent, features: Dict[str, Any]) -> Optional[Finding]:
        if event.protocol != "ARP":
            return None

        model = _get_model()
        weights = model["weights"]
        window = model["window_seconds"]

        mac = entity_mac(event)
        claimed_ip = entity_claimed_ip(event)
        if not mac or not claimed_ip:
            return None
        if is_transient_dhcp_address(claimed_ip):
            # ARP probe (0.0.0.0) or RFC 3927 link-local fallback --
            # legitimately claimed transiently during DHCP acquisition,
            # not a real "this MAC owns this IP" assertion. Confirmed
            # against real benign capture data: without this, a normal
            # DHCP boot sequence (probe -> APIPA -> leased IP, all
            # within seconds) false-positives as multi-IP cloning.
            return None

        ips_key = f"arp:mac:ips:{mac}"
        ip_pair_key = f"arp:mac:ips:{mac}:{claimed_ip}"
        distinct_key = f"arp:mac:distinct_ips:{mac}"
        seen_key = f"arp:mac:seen:{mac}"

        # NOTE: deliberately NOT first_seen_in_window() (strict "zero
        # prior sightings ever"). This rule only scores once
        # total_claims >= min_samples, which means the single event
        # where a strict first-seen check could be True is always the
        # same event the min_samples gate drops -- the feature could
        # never contribute to an actual finding. Instead, "new to the
        # segment" means "still within its first min_samples sightings
        # in the baseline window", which stays true for the same
        # handful of early events the rule is actually able to score.
        prior_segment_sightings = self.state.count_recent(
            seen_key, event.timestamp, window_seconds=model["segment_baseline_seconds"]
        )
        is_new_segment_mac = prior_segment_sightings < model["min_samples"]
        is_new_ip_for_mac = first_seen_in_window(self.state, ip_pair_key, event.timestamp, window)

        self.state.record(ips_key, event.timestamp)
        self.state.record(ip_pair_key, event.timestamp)
        self.state.record(seen_key, event.timestamp)
        if is_new_ip_for_mac:
            self.state.record(distinct_key, event.timestamp)

        total_claims = self.state.count_recent(ips_key, event.timestamp, window_seconds=window)
        if total_claims < model["min_samples"]:
            return None

        distinct_count = self.state.count_recent(distinct_key, event.timestamp, window_seconds=window)
        revisits = max(total_claims - distinct_count, 0)

        vendor = oui_vendor(mac, model)
        vendor_mismatch = vendor is None  # unknown prefix or locally-administered

        normalized = {
            "multi_ip_per_mac": clip(distinct_count / model["distinct_ip_cap"]),
            "ip_oscillation": clip(revisits / model["oscillation_cap"]),
            "new_mac_on_segment": 1.0 if is_new_segment_mac else 0.0,
            "oui_vendor_mismatch": 1.0 if vendor_mismatch else 0.0,
        }
        contributions = {k: round(weights[k] * v, 4) for k, v in normalized.items()}
        weighted_score = sum(contributions.values())

        if weighted_score < model["score_threshold"]:
            return None

        severity = severity_from_score(weighted_score)
        tags = []
        if distinct_count >= model["distinct_ip_cap"] * 0.5:
            tags.append("multi_ip_per_mac")
        if revisits >= 2:
            tags.append("ip_oscillation")
        if is_new_segment_mac:
            tags.append("new_mac_on_segment")
        if vendor_mismatch:
            tags.append(
                "locally_administered_mac" if is_locally_administered_mac(mac) else "unknown_oui_vendor"
            )

        top_factors = sorted(contributions, key=contributions.get, reverse=True)[:3]
        evidence = {
            "mac": mac,
            "claimed_ip": claimed_ip,
            "vendor": vendor,
            "tags": tags,
            "raw_features": {
                "total_claims": total_claims,
                "distinct_ips": distinct_count,
                "revisits": revisits,
            },
            "normalized_features": normalized,
            "weights": weights,
            "weighted_contributions": contributions,
            "top_contributing_factors": top_factors,
            "heuristic_score": round(weighted_score, 4),
        }
        reason = (
            f"ARP MAC cloning indicator (heuristic_score={weighted_score:.2f}, "
            f"severity={severity}): {mac} claimed {distinct_count} distinct "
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

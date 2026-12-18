"""DHCP lease anomaly detection rule.

Target: a single client behaving abnormally with respect to its own
lease lifecycle -- rapid release/rebind cycling, hopping across many
different addresses, or a high NAK ratio (often a sign of IP conflict
exploitation or a misbehaving/spoofing client). Per-client-MAC, not
per-subnet, unlike dhcp_starvation.

State keys:
  dhcp:lease:churn:{mac}          -- timestamp log of release/request
                                      events for this MAC.
  dhcp:lease:ips:{mac}:{ip} / dhcp:lease:distinct_ips:{mac}
                                   -- distinct requested/assigned IP
                                      tracking, same pattern as
                                      arp_mac_cloning's multi-IP
                                      tracking.
  dhcp:lease:ack:{mac} / dhcp:lease:nak:{mac}
                                   -- namespaced sub-keys for
                                      nak_ratio.
  dhcp:lease:inform:{mac}         -- timestamp log of INFORM messages.
"""

from typing import Any, Dict, Optional

from snsa.detection.interface import DetectionRule
from snsa.events.schema import NormalizedEvent
from snsa.detection.findings.models import Finding

from .features import (
    clip, severity_from_score, load_rule_config, first_seen_in_window,
    entity_client_mac,
)

_DEFAULT_CONFIG: Dict[str, Any] = {
    "weights": {
        "rapid_release_rebind": 0.35,
        "ip_hopping_frequency": 0.30,
        "nak_ratio": 0.20,
        "inform_flood_rate": 0.15,
    },
    "score_threshold": 0.50,
    "window_seconds": 300,
    # Tier 3 placeholders not given a value in the plan.
    "churn_cap": 5,
    "distinct_ip_cap": 4,
    "inform_cap": 10,
    "min_samples": 1,
}


def _load_model() -> Dict[str, Any]:
    return load_rule_config(__file__, "dhcp_lease_anomaly_model.json", _DEFAULT_CONFIG)


_MODEL_CACHE: Dict[str, Any] = _load_model()


def _get_model() -> Dict[str, Any]:
    return _MODEL_CACHE


class DHCPLeaseAnomalyRule(DetectionRule):
    """Detect abnormal per-client DHCP lease lifecycle behavior."""

    rule_id = "dhcp_lease_anomaly"

    def evaluate(self, event: NormalizedEvent, features: Dict[str, Any]) -> Optional[Finding]:
        if event.protocol != "DHCP":
            return None
        if event.event_type not in ("release", "request", "ack", "nak", "inform"):
            return None

        model = _get_model()
        weights = model["weights"]
        window = model["window_seconds"]
        payload = event.payload
        mac = entity_client_mac(event)
        if not mac:
            return None

        churn_key = f"dhcp:lease:churn:{mac}"
        if event.event_type in ("release", "request"):
            self.state.record(churn_key, event.timestamp)

        ip = payload.get("requested_ip") or payload.get("yiaddr") or ""
        if ip and ip != "0.0.0.0":
            ip_pair_key = f"dhcp:lease:ips:{mac}:{ip}"
            distinct_key = f"dhcp:lease:distinct_ips:{mac}"
            is_new_ip = first_seen_in_window(self.state, ip_pair_key, event.timestamp, window)
            self.state.record(ip_pair_key, event.timestamp)
            if is_new_ip:
                self.state.record(distinct_key, event.timestamp)

        if event.event_type == "ack":
            self.state.record(f"dhcp:lease:ack:{mac}", event.timestamp)
        elif event.event_type == "nak":
            self.state.record(f"dhcp:lease:nak:{mac}", event.timestamp)
        elif event.event_type == "inform":
            self.state.record(f"dhcp:lease:inform:{mac}", event.timestamp)

        # Score on an ack/nak (transaction outcome) or a churn event,
        # so there's always something fresh to report against; inform
        # alone doesn't score (handled via inform_flood_rate on the
        # next scoring event, graceful-insufficient-data style).
        if event.event_type not in ("release", "request", "ack", "nak"):
            return None

        churn_count = self.state.count_recent(churn_key, event.timestamp, window_seconds=window)
        distinct_ip_count = self.state.count_recent(
            f"dhcp:lease:distinct_ips:{mac}", event.timestamp, window_seconds=window
        )
        ack_count = self.state.count_recent(f"dhcp:lease:ack:{mac}", event.timestamp, window_seconds=window)
        nak_count = self.state.count_recent(f"dhcp:lease:nak:{mac}", event.timestamp, window_seconds=window)
        inform_count = self.state.count_recent(
            f"dhcp:lease:inform:{mac}", event.timestamp, window_seconds=window
        )

        if churn_count + ack_count + nak_count < model["min_samples"]:
            return None

        nak_ratio = nak_count / max(ack_count + nak_count, 1)

        normalized = {
            "rapid_release_rebind": clip(churn_count / model["churn_cap"]),
            "ip_hopping_frequency": clip(distinct_ip_count / model["distinct_ip_cap"]),
            "nak_ratio": clip(nak_ratio),
            "inform_flood_rate": clip(inform_count / model["inform_cap"]),
        }
        contributions = {k: round(weights[k] * v, 4) for k, v in normalized.items()}
        weighted_score = sum(contributions.values())

        if weighted_score < model["score_threshold"]:
            return None

        severity = severity_from_score(weighted_score)
        tags = []
        if churn_count >= model["churn_cap"] * 0.5:
            tags.append("rapid_release_rebind")
        if distinct_ip_count >= model["distinct_ip_cap"] * 0.5:
            tags.append("ip_hopping")
        if nak_ratio >= 0.5:
            tags.append("high_nak_ratio")
        if inform_count >= model["inform_cap"] * 0.5:
            tags.append("inform_flood")

        top_factors = sorted(contributions, key=contributions.get, reverse=True)[:3]
        evidence = {
            "client_mac": mac,
            "tags": tags,
            "raw_features": {
                "churn_count": churn_count,
                "distinct_ip_count": distinct_ip_count,
                "ack_count": ack_count,
                "nak_count": nak_count,
                "inform_count": inform_count,
            },
            "normalized_features": normalized,
            "weights": weights,
            "weighted_contributions": contributions,
            "top_contributing_factors": top_factors,
            "heuristic_score": round(weighted_score, 4),
        }
        reason = (
            f"DHCP lease anomaly (heuristic_score={weighted_score:.2f}, "
            f"severity={severity}): client {mac}; top factors {', '.join(top_factors)}"
        )

        return Finding(
            rule_id=self.rule_id,
            timestamp=event.timestamp,
            window_start=event.timestamp,
            window_end=event.timestamp,
            protocol="DHCP",
            severity=severity,
            reason=reason,
            evidence=evidence,
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
            entity_ip=mac,
            heuristic_score=round(weighted_score, 3),
        )

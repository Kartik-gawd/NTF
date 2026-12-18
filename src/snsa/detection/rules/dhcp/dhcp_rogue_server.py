"""DHCP rogue server detection rule.

Target: unauthorized DHCP servers hijacking gateway/DNS settings, or
racing a legitimate server to answer the same client's DISCOVER.
Evaluates OFFER and ACK only -- these are the two message types where
a server actually asserts configuration a client might adopt; NAK
carries no lease/config to evaluate.

DORA-awareness (per the explicit instruction not to treat packets as
independent): `offer_race_condition` specifically correlates OFFER
events sharing the same xid -- the DORA transaction identifier -- to
detect multiple distinct servers racing to answer one client's single
DISCOVER, which a single-packet view cannot see at all.

State keys:
  dhcp:servers:distinct:{subnet} / dhcp:servers:seen:{subnet}:{server_id}
                              -- distinct-server-count tracking per
                                 subnet (first_seen_in_window pattern).
  dhcp:offers:{xid}:{server_id}
                              -- namespaced sub-key: has this
                                 (xid, server_id) pair offered before,
                                 for offer_race_condition.
  dhcp:gw:{subnet}           -- record_value() latest-value store:
                                 the established (router, dns_servers)
                                 baseline for this subnet. Intentionally
                                 SHARED with dhcp_spoofing.py (same
                                 StateManager, same key) -- both rules
                                 track the identical underlying fact
                                 ("what does this subnet's gateway/DNS
                                 normally look like"), so sharing
                                 avoids tracking it twice, unlike the
                                 cross-rule-key-reuse this project
                                 otherwise avoids for unrelated facts.
"""

from typing import Any, Dict, Optional

from snsa.detection.interface import DetectionRule
from snsa.events.schema import NormalizedEvent
from snsa.detection.findings.models import Finding

from .features import (
    clip, severity_from_score, load_rule_config, first_seen_in_window,
    entity_client_mac, entity_server_ip, subnet_of,
)

_DEFAULT_CONFIG: Dict[str, Any] = {
    # Tier 1 (fixed, administrative allowlist per the plan -- not
    # calibrated, operator-provided).
    "trusted_dhcp_servers": [],
    "weights": {
        "unknown_server_id": 0.40,
        "server_count_anomaly": 0.25,
        "gateway_dns_divergence": 0.20,
        "offer_race_condition": 0.15,
    },
    "score_threshold": 0.45,
    "window_seconds": 180,
    # Tier 3 placeholders not given a value in the plan.
    "server_count_cap": 2,
    "min_samples": 1,
}


def _load_model() -> Dict[str, Any]:
    return load_rule_config(__file__, "dhcp_rogue_server_model.json", _DEFAULT_CONFIG)


_MODEL_CACHE: Dict[str, Any] = _load_model()


def _get_model() -> Dict[str, Any]:
    return _MODEL_CACHE


class DHCPRogueServerRule(DetectionRule):
    """Detect unauthorized DHCP servers."""

    rule_id = "dhcp_rogue_server"

    def evaluate(self, event: NormalizedEvent, features: Dict[str, Any]) -> Optional[Finding]:
        if event.protocol != "DHCP" or event.event_type not in ("offer", "ack"):
            return None

        model = _get_model()
        weights = model["weights"]
        window = model["window_seconds"]

        server_id = entity_server_ip(event)
        if not server_id:
            return None
        client_mac = entity_client_mac(event)
        payload = event.payload
        xid = payload.get("xid")
        yiaddr = payload.get("yiaddr", "")
        subnet = subnet_of(yiaddr if yiaddr and yiaddr != "0.0.0.0" else server_id)

        trusted = set(model.get("trusted_dhcp_servers", []))
        unknown_server = bool(trusted) and server_id not in trusted

        seen_key = f"dhcp:servers:seen:{subnet}:{server_id}"
        distinct_key = f"dhcp:servers:distinct:{subnet}"
        is_new_server = first_seen_in_window(self.state, seen_key, event.timestamp, window)
        self.state.record(seen_key, event.timestamp)
        if is_new_server:
            self.state.record(distinct_key, event.timestamp)
        distinct_server_count = self.state.count_recent(distinct_key, event.timestamp, window_seconds=window)

        offer_race = False
        if xid is not None and event.event_type == "offer":
            race_key = f"dhcp:offers:{xid}:{server_id}"
            is_new_offer_for_xid = first_seen_in_window(self.state, race_key, event.timestamp, window)
            self.state.record(race_key, event.timestamp)
            # A race requires a DIFFERENT server to have already
            # offered for this same xid -- i.e. some other server-keyed
            # sub-key under this xid already exists. We can't enumerate
            # keys by prefix with this StateManager, so track it via a
            # per-xid distinct-server counter instead, same pattern as
            # the subnet-level one above.
            xid_distinct_key = f"dhcp:offers:distinct:{xid}"
            if is_new_offer_for_xid:
                self.state.record(xid_distinct_key, event.timestamp)
            xid_server_count = self.state.count_recent(xid_distinct_key, event.timestamp, window_seconds=window)
            offer_race = xid_server_count >= 2

        gw_key = f"dhcp:gw:{subnet}"
        baseline = self.state.get_latest_value(gw_key)
        router = payload.get("router")
        dns_servers = tuple(payload.get("dns_servers") or [])
        current = (router, dns_servers)
        gateway_dns_divergence = bool(baseline and baseline != current and router)
        if router:
            self.state.record_value(gw_key, event.timestamp, current)

        normalized = {
            "unknown_server_id": 1.0 if unknown_server else 0.0,
            "server_count_anomaly": clip((distinct_server_count - 1) / model["server_count_cap"]),
            "gateway_dns_divergence": 1.0 if gateway_dns_divergence else 0.0,
            "offer_race_condition": 1.0 if offer_race else 0.0,
        }
        contributions = {k: round(weights[k] * v, 4) for k, v in normalized.items()}
        weighted_score = sum(contributions.values())

        if weighted_score < model["score_threshold"]:
            return None

        severity = severity_from_score(weighted_score)
        tags = []
        if unknown_server:
            tags.append("unknown_server_id")
        if distinct_server_count > 1:
            tags.append("server_count_anomaly")
        if gateway_dns_divergence:
            tags.append("gateway_dns_divergence")
        if offer_race:
            tags.append("offer_race_condition")

        top_factors = sorted(contributions, key=contributions.get, reverse=True)[:3]
        evidence = {
            "server_id": server_id,
            "client_mac": client_mac,
            "subnet": subnet,
            "tags": tags,
            "raw_features": {
                "distinct_server_count": distinct_server_count,
                "router": router,
                "dns_servers": list(dns_servers),
                "baseline": baseline,
            },
            "normalized_features": normalized,
            "weights": weights,
            "weighted_contributions": contributions,
            "top_contributing_factors": top_factors,
            "heuristic_score": round(weighted_score, 4),
        }
        reason = (
            f"DHCP rogue server indicator (heuristic_score={weighted_score:.2f}, "
            f"severity={severity}): server {server_id} on subnet {subnet}; "
            f"top factors {', '.join(top_factors)}"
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
            entity_ip=server_id,
            heuristic_score=round(weighted_score, 3),
        )

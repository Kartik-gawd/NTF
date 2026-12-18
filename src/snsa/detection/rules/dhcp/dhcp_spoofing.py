"""DHCP spoofing / config-injection detection rule.

Target: a server (rogue or compromised-legitimate) pushing malicious
configuration through otherwise-valid-looking OFFER/ACK messages --
WPAD injection (credential/traffic interception), gateway or DNS
override (traffic redirection), or an abnormally short lease (lets an
attacker's config keep renewing/propagating quickly). Evaluates OFFER
and ACK only, same scope as dhcp_rogue_server.

Complementary to dhcp_rogue_server.py, not a duplicate: that rule
asks "is this server allowed to speak at all"; this one asks "is
*what this server is saying* malicious", regardless of whether the
server's identity itself is already known/trusted -- a compromised
legitimate server passes dhcp_rogue_server's checks but can still
trip this one.

State keys:
  dhcp:gw:{subnet}  -- SHARED with dhcp_rogue_server.py (see that
                       file's module docstring for why sharing this
                       specific key is intentional).
"""

from typing import Any, Dict, Optional

from snsa.detection.interface import DetectionRule
from snsa.events.schema import NormalizedEvent
from snsa.detection.findings.models import Finding

from .features import clip, severity_from_score, load_rule_config, subnet_of

_DEFAULT_CONFIG: Dict[str, Any] = {
    "weights": {
        "wpad_option_present": 0.35,
        "gateway_override": 0.30,
        "dns_override": 0.25,
        "abnormal_lease_ttl": 0.10,
    },
    "score_threshold": 0.40,
    # Tier 3 placeholders not given a value in the plan.
    "trusted_wpad_patterns": [],
    "min_lease_seconds": 60,
    "max_lease_seconds": 2592000,  # 30 days
}


def _load_model() -> Dict[str, Any]:
    return load_rule_config(__file__, "dhcp_spoofing_model.json", _DEFAULT_CONFIG)


_MODEL_CACHE: Dict[str, Any] = _load_model()


def _get_model() -> Dict[str, Any]:
    return _MODEL_CACHE


class DHCPSpoofingRule(DetectionRule):
    """Detect malicious configuration pushed via DHCP OFFER/ACK."""

    rule_id = "dhcp_spoofing"

    def evaluate(self, event: NormalizedEvent, features: Dict[str, Any]) -> Optional[Finding]:
        if event.protocol != "DHCP" or event.event_type not in ("offer", "ack"):
            return None

        model = _get_model()
        weights = model["weights"]
        payload = event.payload

        wpad_url = payload.get("wpad_url")
        trusted_wpad = set(model.get("trusted_wpad_patterns", []))
        wpad_present = bool(wpad_url) and not any(p in wpad_url for p in trusted_wpad)

        router = payload.get("router")
        dns_servers = tuple(payload.get("dns_servers") or [])
        yiaddr = payload.get("yiaddr", "")
        subnet = subnet_of(yiaddr if yiaddr and yiaddr != "0.0.0.0" else payload.get("server_id", ""))
        gw_key = f"dhcp:gw:{subnet}"
        baseline = self.state.get_latest_value(gw_key)

        gateway_override = bool(baseline and router and baseline[0] and baseline[0] != router)
        dns_override = bool(baseline and dns_servers and baseline[1] and baseline[1] != dns_servers)

        lease_time = payload.get("lease_time")
        abnormal_lease = bool(
            lease_time is not None
            and (lease_time < model["min_lease_seconds"] or lease_time > model["max_lease_seconds"])
        )

        if router or dns_servers:
            self.state.record_value(gw_key, event.timestamp, (router, dns_servers))

        normalized = {
            "wpad_option_present": 1.0 if wpad_present else 0.0,
            "gateway_override": 1.0 if gateway_override else 0.0,
            "dns_override": 1.0 if dns_override else 0.0,
            "abnormal_lease_ttl": 1.0 if abnormal_lease else 0.0,
        }
        contributions = {k: round(weights[k] * v, 4) for k, v in normalized.items()}
        weighted_score = sum(contributions.values())

        if weighted_score < model["score_threshold"]:
            return None

        severity = severity_from_score(weighted_score)
        tags = []
        if wpad_present:
            tags.append("wpad_option_present")
        if gateway_override:
            tags.append("gateway_override")
        if dns_override:
            tags.append("dns_override")
        if abnormal_lease:
            tags.append("abnormal_lease_ttl")

        top_factors = sorted(contributions, key=contributions.get, reverse=True)[:3]
        evidence = {
            "subnet": subnet,
            "server_id": payload.get("server_id"),
            "tags": tags,
            "raw_features": {
                "wpad_url": wpad_url,
                "router": router,
                "dns_servers": list(dns_servers),
                "lease_time": lease_time,
                "baseline": baseline,
            },
            "normalized_features": normalized,
            "weights": weights,
            "weighted_contributions": contributions,
            "top_contributing_factors": top_factors,
            "heuristic_score": round(weighted_score, 4),
        }
        reason = (
            f"DHCP spoofing indicator (heuristic_score={weighted_score:.2f}, "
            f"severity={severity}): subnet {subnet}; top factors {', '.join(top_factors)}"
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
            entity_ip=payload.get("server_id") or event.src_ip,
            heuristic_score=round(weighted_score, 3),
        )

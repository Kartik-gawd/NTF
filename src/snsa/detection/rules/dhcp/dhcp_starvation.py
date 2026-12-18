"""DHCP starvation / pool exhaustion detection rule.

Target: tools (yersinia, dhcpig, gobbler) that blast DISCOVER
messages with randomized MAC addresses to exhaust a subnet's address
pool. Evaluates DISCOVER and REQUEST messages, tracked per subnet
(starvation targets a whole pool, not one client).

DORA-awareness: `missing_request_ratio` specifically needs to know
whether a DISCOVER's xid was ever followed by a REQUEST -- a
starvation tool typically never completes DORA (it only needs the
server to commit/reserve an address on OFFER, or doesn't even care
about completing the handshake), so this ratio is a transaction-level
signal a single-packet view cannot produce.

State keys:
  dhcp:starv:discover:{subnet}       -- timestamp log of DISCOVERs.
  dhcp:starv:macs:{subnet}:{mac} / dhcp:starv:distinct_macs:{subnet}
                                      -- distinct-MAC churn tracking,
                                         same first_seen_in_window
                                         pattern used elsewhere.
  dhcp:starv:completed:{subnet}      -- timestamp log of xids that
                                         reached REQUEST, for
                                         missing_request_ratio.
"""

from typing import Any, Dict, Optional

from snsa.detection.interface import DetectionRule
from snsa.events.schema import NormalizedEvent
from snsa.detection.findings.models import Finding

from .features import (
    clip, severity_from_score, load_rule_config, count_windows,
    first_seen_in_window, entity_client_mac, subnet_of,
)

_DEFAULT_CONFIG: Dict[str, Any] = {
    "weights": {
        "discover_volume": 0.35,
        "mac_churn_rate": 0.35,
        "burst_concentration": 0.20,
        "missing_request_ratio": 0.10,
    },
    "score_threshold": 0.62,
    "window_seconds": 60,
    "min_samples": 10,
    # Tier 3 placeholders not given a value in the plan.
    "discover_rate_cap": 50,
    "mac_churn_cap": 30,
    "burst_window_seconds": 15,
}


def _load_model() -> Dict[str, Any]:
    return load_rule_config(__file__, "dhcp_starvation_model.json", _DEFAULT_CONFIG)


_MODEL_CACHE: Dict[str, Any] = _load_model()


def _get_model() -> Dict[str, Any]:
    return _MODEL_CACHE


class DHCPStarvationRule(DetectionRule):
    """Detect DHCP pool-exhaustion/starvation behavior per subnet."""

    rule_id = "dhcp_starvation"

    def evaluate(self, event: NormalizedEvent, features: Dict[str, Any]) -> Optional[Finding]:
        if event.protocol != "DHCP" or event.event_type not in ("discover", "request"):
            return None

        model = _get_model()
        weights = model["weights"]
        window = model["window_seconds"]
        burst_window = model["burst_window_seconds"]

        payload = event.payload
        mac = entity_client_mac(event)
        xid = payload.get("xid")
        requested_ip = payload.get("requested_ip") or payload.get("yiaddr", "")
        subnet = subnet_of(requested_ip) if requested_ip and requested_ip != "0.0.0.0" else "unknown"

        if event.event_type == "request":
            # Track transaction completion for missing_request_ratio;
            # REQUEST doesn't itself drive the volume/churn scoring.
            if xid is not None:
                self.state.record(f"dhcp:starv:completed:{subnet}", event.timestamp)
            return None

        discover_key = f"dhcp:starv:discover:{subnet}"
        mac_key = f"dhcp:starv:macs:{subnet}:{mac}"
        distinct_mac_key = f"dhcp:starv:distinct_macs:{subnet}"

        is_new_mac = first_seen_in_window(self.state, mac_key, event.timestamp, window)
        self.state.record(mac_key, event.timestamp)
        if is_new_mac:
            self.state.record(distinct_mac_key, event.timestamp)
        self.state.record(discover_key, event.timestamp)

        discover_count, discover_burst = count_windows(
            self.state, discover_key, event.timestamp, window, burst_window
        )
        if discover_count < model["min_samples"]:
            return None

        distinct_mac_count = self.state.count_recent(distinct_mac_key, event.timestamp, window_seconds=window)
        completed_count = self.state.count_recent(
            f"dhcp:starv:completed:{subnet}", event.timestamp, window_seconds=window
        )

        expected_uniform = discover_count * (burst_window / window)
        burst_ratio = discover_burst / max(expected_uniform, 1e-6)
        missing_request_ratio = 1.0 - clip(completed_count / max(discover_count, 1))

        normalized = {
            "discover_volume": clip(discover_count / model["discover_rate_cap"]),
            "mac_churn_rate": clip(distinct_mac_count / model["mac_churn_cap"]),
            "burst_concentration": clip((burst_ratio - 1.0) / 4.0),
            "missing_request_ratio": missing_request_ratio,
        }
        contributions = {k: round(weights[k] * v, 4) for k, v in normalized.items()}
        weighted_score = sum(contributions.values())

        if weighted_score < model["score_threshold"]:
            return None

        severity = severity_from_score(weighted_score)
        tags = []
        if discover_count >= model["discover_rate_cap"]:
            tags.append("discover_volume_exceeded")
        if distinct_mac_count >= model["mac_churn_cap"] * 0.5:
            tags.append("mac_churn")
        if burst_ratio >= 2.0:
            tags.append("concentrated_burst")
        if missing_request_ratio >= 0.8:
            tags.append("incomplete_dora")

        top_factors = sorted(contributions, key=contributions.get, reverse=True)[:3]
        evidence = {
            "subnet": subnet,
            "tags": tags,
            "raw_features": {
                "discover_count": discover_count,
                "discover_burst_count": discover_burst,
                "distinct_mac_count": distinct_mac_count,
                "completed_count": completed_count,
                "burst_ratio": round(burst_ratio, 3),
            },
            "normalized_features": normalized,
            "weights": weights,
            "weighted_contributions": contributions,
            "top_contributing_factors": top_factors,
            "heuristic_score": round(weighted_score, 4),
        }
        reason = (
            f"DHCP starvation indicator (heuristic_score={weighted_score:.2f}, "
            f"severity={severity}): {discover_count} DISCOVERs from "
            f"{distinct_mac_count} distinct MACs on subnet {subnet} in {window}s; "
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
            entity_ip=subnet,
            heuristic_score=round(weighted_score, 3),
        )

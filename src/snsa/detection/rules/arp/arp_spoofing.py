"""ARP spoofing / cache poisoning detection rule.

Target: MITM cache poisoning -- a new MAC claiming an IP that was
already recently, reliably bound to a different MAC, especially via
an unsolicited reply. Evaluates ARP *replies* only (op == 2): Tier 1,
fixed RFC 826 semantics -- a request cannot itself assert an IP->MAC
binding the way a reply does.

State keys (per plan):
  arp:map:{ip}        -- dual-purpose: record_value() holds the
                          latest MAC claimed for this IP (flip
                          detection); record() holds a timestamp log
                          of all replies for this IP (recency context).
  arp:req:{ip}         -- timestamp log of ARP *requests* ("who-has")
                          for this IP, used to judge whether a reply
                          was solicited.
  arp:flips:{ip}       -- timestamp log of MAC-change events for
                          this IP (not every reply -- only ones where
                          the claimed MAC actually differs from the
                          last known one).

Deliberate extension beyond the plan's literal 3 keys: `arp:map:grat:{ip}`
tracks gratuitous-specifically claims for this IP, needed for
`gratuitous_frequency`; it's a namespaced sub-key of arp:map, not a
new concept, the same way nxdomain.py's actual implementation needed
one level more granularity than the plan's top-level key names.
"""

from typing import Any, Dict, Optional

from snsa.detection.interface import DetectionRule
from snsa.events.schema import NormalizedEvent
from snsa.detection.findings.models import Finding

from .features import (
    clip, severity_from_score, load_rule_config, entity_mac,
    entity_claimed_ip, is_gateway_ip, is_redundancy_protocol_mac,
)

_DEFAULT_CONFIG: Dict[str, Any] = {
    "weights": {
        "mac_flip_rate": 0.35,
        "unsolicited_reply": 0.30,
        "gratuitous_frequency": 0.15,
        "gateway_target": 0.15,
        "bidirectional_conflict": 0.05,
    },
    "score_threshold": 0.52,
    "window_seconds": 120,
    "min_samples": 3,
    # Tier 3 placeholders not given a value in the plan; initial
    # engineering priors only, not calibrated.
    "flip_count_cap": 3,
    "gratuitous_frequency_cap": 2,
    "gateway_ips": [],
    "redundancy_protocol_dampening": 0.4,
}


def _load_model() -> Dict[str, Any]:
    return load_rule_config(__file__, "arp_spoofing_model.json", _DEFAULT_CONFIG)


_MODEL_CACHE: Dict[str, Any] = _load_model()


def _get_model() -> Dict[str, Any]:
    return _MODEL_CACHE


class ARPSpoofingRule(DetectionRule):
    """Detect ARP cache-poisoning-style MAC flips for a given IP."""

    rule_id = "arp_spoofing"

    def evaluate(self, event: NormalizedEvent, features: Dict[str, Any]) -> Optional[Finding]:
        if event.protocol != "ARP":
            return None

        payload = event.payload
        opcode = payload.get("opcode")

        # Track requests regardless of outcome, so later replies can be
        # judged solicited/unsolicited.
        if opcode == 1:
            target_ip = payload.get("pdst", "")
            if target_ip:
                self.state.record(f"arp:req:{target_ip}", event.timestamp)
            return None

        if opcode != 2:
            return None

        model = _get_model()
        weights = model["weights"]
        window = model["window_seconds"]

        claimed_ip = entity_claimed_ip(event)
        target_ip = payload.get("pdst", "")
        mac = entity_mac(event)
        if not claimed_ip or not mac:
            return None

        map_key = f"arp:map:{claimed_ip}"
        prev_mac = self.state.get_latest_value(map_key)
        total_claims = self.state.count_recent(map_key, event.timestamp, window_seconds=window)

        # Graceful insufficient-data behavior: first-ever sighting of
        # this IP has nothing to flip from and no history to judge --
        # record it and stop, don't manufacture a finding from nothing.
        self.state.record(map_key, event.timestamp)
        self.state.record_value(map_key, event.timestamp, mac)
        if payload.get("is_gratuitous"):
            self.state.record(f"arp:map:grat:{claimed_ip}", event.timestamp)

        if prev_mac is None or total_claims < model["min_samples"]:
            return None

        flipped = prev_mac != mac
        if flipped:
            self.state.record(f"arp:flips:{claimed_ip}", event.timestamp)
        flip_count = self.state.count_recent(f"arp:flips:{claimed_ip}", event.timestamp, window_seconds=window)

        request_count = self.state.count_recent(f"arp:req:{claimed_ip}", event.timestamp, window_seconds=window)
        unsolicited = request_count == 0

        grat_count = self.state.count_recent(f"arp:map:grat:{claimed_ip}", event.timestamp, window_seconds=window)

        gateway_ips = set(model.get("gateway_ips", []))
        gateway_target = is_gateway_ip(claimed_ip, gateway_ips)

        # bidirectional_conflict: this same MAC is also the currently
        # recorded owner of the *target* IP -- one MAC asserting both
        # ends of a conversation, a hallmark of symmetric MITM.
        other_owner = self.state.get_latest_value(f"arp:map:{target_ip}") if target_ip else None
        bidirectional_conflict = bool(other_owner and other_owner == mac and target_ip != claimed_ip)

        normalized = {
            "mac_flip_rate": clip(flip_count / model["flip_count_cap"]),
            "unsolicited_reply": 1.0 if unsolicited else 0.0,
            "gratuitous_frequency": clip(grat_count / model["gratuitous_frequency_cap"]),
            "gateway_target": 1.0 if gateway_target else 0.0,
            "bidirectional_conflict": 1.0 if bidirectional_conflict else 0.0,
        }
        contributions = {k: round(weights[k] * v, 4) for k, v in normalized.items()}
        weighted_score = sum(contributions.values())

        is_redundancy_flip = flipped and (
            is_redundancy_protocol_mac(mac) or is_redundancy_protocol_mac(prev_mac or "")
        )
        if is_redundancy_flip:
            weighted_score *= model.get("redundancy_protocol_dampening", 0.4)

        if weighted_score < model["score_threshold"]:
            return None

        severity = severity_from_score(weighted_score)
        tags = []
        if is_redundancy_flip:
            tags.append("redundancy_protocol_mac")
        if flipped:
            tags.append("mac_flip")
        if unsolicited:
            tags.append("unsolicited_reply")
        if gateway_target:
            tags.append("gateway_target")
        if bidirectional_conflict:
            tags.append("bidirectional_conflict")

        top_factors = sorted(contributions, key=contributions.get, reverse=True)[:3]
        evidence = {
            "claimed_ip": claimed_ip,
            "mac": mac,
            "previous_mac": prev_mac,
            "tags": tags,
            "raw_features": {
                "flip_count": flip_count,
                "request_count": request_count,
                "gratuitous_count": grat_count,
                "flipped_this_event": flipped,
            },
            "normalized_features": normalized,
            "weights": weights,
            "weighted_contributions": contributions,
            "top_contributing_factors": top_factors,
            "heuristic_score": round(weighted_score, 4),
            "redundancy_protocol_dampening_applied": is_redundancy_flip,
        }
        reason = (
            f"ARP spoofing indicator (heuristic_score={weighted_score:.2f}, "
            f"severity={severity}): {claimed_ip} now claimed by {mac} "
            f"(was {prev_mac}); top factors {', '.join(top_factors)}"
        )
        if is_redundancy_flip:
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
            entity_ip=mac,  # MAC, not IP -- see module docstring in arp/features.py.
            heuristic_score=round(weighted_score, 3),
        )

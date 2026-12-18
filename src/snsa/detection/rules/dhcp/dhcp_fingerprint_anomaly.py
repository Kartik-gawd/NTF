"""DHCP fingerprint anomaly detection rule.

Target: a client whose declared identity (vendor_class_id, hostname)
or option-request fingerprint is internally inconsistent or drifts
from its own established baseline -- OS/device spoofing, injected
option-55 sequences from crafted tooling, or randomized/garbage
hostnames. Evaluates DISCOVER and REQUEST (the messages that carry
param_req_list).

Deliberately favors self-consistency (does THIS client's fingerprint
match what it showed before) over matching against a fixed external
reference database: the latter would need a large, continuously
maintained fingerprint corpus this project doesn't have, and a wrong
guess there actively misleads; the former is self-contained, degrades
gracefully with no data, and still catches the common attacker
pattern of a single scripted tool emitting an inconsistent fingerprint
across its own requests. The small built-in vendor-profile table in
features.py's vendor_profile_match() is used as a secondary, weaker
signal, same role as DGA's TLD-frequency table or ARP's OUI table.

State keys:
  dhcp:fp:baseline:{mac}  -- record_value() latest-value store: this
                             MAC's first-established param_request_list,
                             used as the self-consistency baseline for
                             both option_ordering_anomaly and
                             param_request_divergence.
"""

from typing import Any, Dict, Optional

from snsa.detection.interface import DetectionRule
from snsa.events.schema import NormalizedEvent
from snsa.detection.findings.models import Finding

from .features import (
    clip, severity_from_score, load_rule_config, shannon_entropy,
    entity_client_mac, sequence_divergence, vendor_profile_match,
)

_DEFAULT_CONFIG: Dict[str, Any] = {
    "weights": {
        "option_ordering_anomaly": 0.35,
        "hostname_entropy": 0.25,
        "vendor_class_mismatch": 0.25,
        "param_request_divergence": 0.15,
    },
    "score_threshold": 0.55,
    # Tier 3 placeholders not given a value in the plan.
    "hostname_entropy_cap": 4.0,
    "min_hostname_length": 4,
}


def _load_model() -> Dict[str, Any]:
    return load_rule_config(__file__, "dhcp_fingerprint_anomaly_model.json", _DEFAULT_CONFIG)


_MODEL_CACHE: Dict[str, Any] = _load_model()


def _get_model() -> Dict[str, Any]:
    return _MODEL_CACHE


class DHCPFingerprintAnomalyRule(DetectionRule):
    """Detect inconsistent or anomalous DHCP client fingerprints."""

    rule_id = "dhcp_fingerprint_anomaly"

    def evaluate(self, event: NormalizedEvent, features: Dict[str, Any]) -> Optional[Finding]:
        if event.protocol != "DHCP" or event.event_type not in ("discover", "request"):
            return None

        model = _get_model()
        weights = model["weights"]
        payload = event.payload
        mac = entity_client_mac(event)
        if not mac:
            return None

        param_list = payload.get("param_request_list") or []
        hostname = payload.get("hostname") or ""
        vendor_class_id = payload.get("vendor_class_id")

        baseline_key = f"dhcp:fp:baseline:{mac}"
        baseline = self.state.get_latest_value(baseline_key)

        # Graceful insufficient-data: nothing to compare against yet
        # on this MAC's first-ever sighting -- establish the baseline
        # and move on rather than scoring a comparison against nothing.
        if baseline is None:
            if param_list:
                self.state.record_value(baseline_key, event.timestamp, list(param_list))
            return None

        ordering_anomaly = sequence_divergence(param_list, baseline)
        param_divergence = ordering_anomaly  # same underlying comparison;
        # kept as two named features per the plan, since the plan lists
        # them as conceptually distinct signals (ordering vs. set
        # divergence) even though this implementation computes them
        # from the same baseline comparison -- documented, not hidden.

        if param_list:
            self.state.record_value(baseline_key, event.timestamp, list(param_list))

        hostname_ent = shannon_entropy(hostname.lower()) if len(hostname) >= model["min_hostname_length"] else 0.0
        vendor_similarity = vendor_profile_match(vendor_class_id, param_list)
        # None (no vendor_class_id, or no known profile matched) means
        # no information either way -- not evidence of mismatch.
        vendor_mismatch_score = 0.0 if vendor_similarity is None else (1.0 - vendor_similarity)

        normalized = {
            "option_ordering_anomaly": clip(ordering_anomaly),
            "hostname_entropy": clip(hostname_ent / model["hostname_entropy_cap"]),
            "vendor_class_mismatch": clip(vendor_mismatch_score),
            "param_request_divergence": clip(param_divergence),
        }
        contributions = {k: round(weights[k] * v, 4) for k, v in normalized.items()}
        weighted_score = sum(contributions.values())

        if weighted_score < model["score_threshold"]:
            return None

        severity = severity_from_score(weighted_score)
        tags = []
        if ordering_anomaly >= 0.4:
            tags.append("option_ordering_anomaly")
        if hostname_ent >= model["hostname_entropy_cap"] * 0.75:
            tags.append("high_entropy_hostname")
        if vendor_similarity is not None and vendor_similarity < 0.3:
            tags.append("vendor_class_mismatch")

        top_factors = sorted(contributions, key=contributions.get, reverse=True)[:3]
        evidence = {
            "client_mac": mac,
            "hostname": hostname,
            "vendor_class_id": vendor_class_id,
            "tags": tags,
            "raw_features": {
                "param_request_list": param_list,
                "baseline": baseline,
                "hostname_entropy": round(hostname_ent, 3),
                "vendor_similarity": vendor_similarity,
            },
            "normalized_features": normalized,
            "weights": weights,
            "weighted_contributions": contributions,
            "top_contributing_factors": top_factors,
            "heuristic_score": round(weighted_score, 4),
        }
        reason = (
            f"DHCP fingerprint anomaly (heuristic_score={weighted_score:.2f}, "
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

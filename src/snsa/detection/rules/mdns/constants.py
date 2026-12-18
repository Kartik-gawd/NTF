"""Tier 1 constants for the mDNS subsystem: protocol semantics and wire
invariants.  These are NEVER learned or overridden by a calibrated model.
"""

from snsa.protocols.mdns.constants import (  # noqa: F401  (re-exported Tier 1)
    META_QUERY_NAME, MDNS_PORT, MDNS_V4_GROUP, MDNS_V6_GROUP, PROTOCOL, is_mdns_protocol,
)

# RFC 6762 s10.1: a record with TTL=0 is a goodbye / cache-flush.
GOODBYE_TTL = 0
# RFC 6762 s6: a unique record must not be multicast more than once per second.
MIN_RECORD_INTERVAL_S = 1.0
# RFC 6762 s10 recommended TTLs (reference baselines, not enforced limits).
RFC_HOST_TTL_S = 120
RFC_OTHER_TTL_S = 4500

# Universal severity policy (plan s2, Tier 1).
SEVERITY_LOW = "Low"
SEVERITY_CUTOFFS = ((0.91, "Critical"), (0.73, "High"), (0.46, "Medium"))


def severity_from_score(score: float) -> str:
    for cutoff, label in SEVERITY_CUTOFFS:
        if score >= cutoff:
            return label
    return SEVERITY_LOW


RULE_SPOOFING = "mdns_spoofing"
RULE_RECON = "mdns_recon"
RULE_CACHE_POISONING = "mdns_cache_poisoning"
RULE_FLOOD = "mdns_flood"
RULE_SERVICE_ANOMALY = "mdns_service_anomaly"

# Feature names per rule are fixed structure (Tier 1); only their weights are
# calibratable.  A calibrated model must supply exactly this key set.
RULE_FEATURES = {
    RULE_SPOOFING: (
        "service_instance_conflict",
        "rapid_reannouncement_rate",
        "ip_divergence_for_known_svc",
        "goodbye_cache_flush_abuse",
    ),
    RULE_RECON: (
        "meta_service_query_volume",
        "service_type_sweep_breadth",
        "ptr_enumeration_rate",
        "burst_clustering",
    ),
    RULE_CACHE_POISONING: (
        "duplicate_a_record_conflict",
        "ttl_override_escalation",
        "flush_then_claim_latency",
        "unsolicited_unicast_answer",
    ),
    RULE_FLOOD: (
        "packet_rate_volume",
        "announcement_burst_rate",
        "response_amplification_ratio",
        "unique_names_announced",
    ),
    RULE_SERVICE_ANOMALY: (
        "unusual_service_signature",
        "sensitive_port_advertisement",
        "txt_attribute_entropy",
        "instance_randomness",
    ),
}

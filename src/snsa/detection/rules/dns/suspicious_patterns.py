"""Suspicious DNS patterns detection rule.

Detects combinations of DNS attributes that are individually
unremarkable but together indicate potentially suspicious activity:

- ANY queries, scaled by response size (amplification/reflection risk)
- Domains that are, or encode, a raw IPv4 address rather than a name
- Numeric-heavy and high-entropy subdomain labels
- Unusually high label counts (deep subdomain nesting)
- Oversized labels / query names (DNS-tunneling payload encoding)
- TXT/NULL query types (commonly abused for tunneling & exfiltration)
- Very low (including zero) TTL in responses (fast-flux indicator)

All signals feed a single weighted score rather than a simple
"N signals fired" count -- see dga.py's DNSDGARule for the same
pattern and the reasoning behind it. Severity bucket boundaries
(0.46 / 0.73 / 0.91) intentionally match DNSDGARule's, so a "Medium"
from this rule and a "Medium" from that one represent roughly the
same evidentiary strength to an analyst or dashboard.

This is a stateless, single-event rule; two stub companion rules at
the bottom sketch the stateful/volumetric extensions (burst of ANY
queries, sustained tunneling volume) that a single event can't reveal
on its own.

Performance:
Under live traffic the same (qname, labels) pair recurs constantly --
a query is immediately followed by its response, resolvers retry,
multiple clients look up the same name. The signals that depend only
on the domain string itself (IP-literal check, numeric-label ratio,
label entropy, label/qname length, allowlist membership) are memoized
with `lru_cache` rather than re-derived on every single packet, the
same approach `nxdomain.py` uses for its lexical sub-score. Signals
that genuinely vary per packet even for a repeated domain (qtype,
TTL, answer_count, is_any) are deliberately left out of the cache key.
"""

import re
from functools import lru_cache
from typing import Any, Dict, List, Optional, Tuple

from snsa.detection.interface import DetectionRule
from snsa.events.schema import NormalizedEvent
from snsa.detection.findings.models import Finding
from .features import (
    entity_ip as _entity_ip,
    deep_merge as _deep_merge,
    clip as _clip,
    shannon_entropy as _shannon_entropy,
    severity_from_score as _severity_from_score,
    subdomain_labels as _subdomain_labels,
    numeric_label_ratio as _numeric_label_ratio,
    max_label_entropy as _max_label_entropy,
    max_label_length as _max_label_length,
    looks_like_ip_literal as _looks_like_ip_literal,
    length_anomaly_score as _length_anomaly_score,
    deep_subdomain_score as _deep_subdomain_score,
    min_response_ttl as _min_response_ttl,
    domain_lexical_features as _domain_lexical_features,
)


# ---------------------------------------------------------------------------
# Descriptive / calibrated thresholds.
#
# Used for human-readable evidence tags, not to gate the finding (the
# weighted score does that -- see _WEIGHTS below). As with dga.py, these
# should eventually come from a calibrated config rather than being
# guessed; placeholders are marked accordingly.
# ---------------------------------------------------------------------------
import os
import json
from datetime import datetime

_DEFAULT_CONFIG: Dict[str, Any] = {
    "thresholds": {
        "label_count": 5,
        "low_ttl": 10,
        "long_label": 45,
        "long_qname": 120,
        "high_answer_count": 8,
    },
    "tunneling_qtypes": ["TXT", "NULL"],
    "weights": {
        "any_amplification": 0.20,
        "ip_literal": 0.15,
        "numeric_label_ratio": 0.025,
        "label_entropy": 0.05,
        "deep_subdomain": 0.20,
        "long_label_or_qname": 0.05,
        "low_ttl": 0.20,
        "tunneling_qtype": 0.05,
        "ip_diversity": 0.025,
        "invalid_chars": 0.05,
    },
    "score_threshold": 0.18,
    "allowlisted_suffixes": [
        "google.com",
        "gstatic.com",
        "akamaiedge.net",
        "akamai.net",
        "cloudfront.net",
        "amazonaws.com",
        "googleusercontent.com",
        "googleapis.com",
        "azureedge.net",
        "windows.net",
        "fastly.net",
        "cloudflare.com",
        "cloudflare-dns.com",
        "one.one.one.one",
        "steampowered.com",
        "steamstatic.com",
        "steamcommunity.com",
        "duckdns.org",
        "no-ip.com",
        "dyn.com",
        "sslip.io",
        "nip.io",
    ],
    "allowlist_score_dampening": 0.3
}

from .features import load_rule_config as _load_rule_config

def _load_config() -> Dict[str, Any]:
    config = _load_rule_config(__file__, "suspicious_patterns_model.json", _DEFAULT_CONFIG)
    config["allowlisted_suffixes_set"] = set(config.get("allowlisted_suffixes", []))
    config["allowlisted_dotted_suffixes"] = tuple("." + s for s in config["allowlisted_suffixes_set"])
    config["tunneling_qtypes_set"] = set(config.get("tunneling_qtypes", []))
    return config

_CONFIG: Dict[str, Any] = _load_config()

def _get_config() -> Dict[str, Any]:
    return _CONFIG

# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------
def _amplification_score(qtype: str, answer_count: int, edns0_size: int) -> float:
    """ANY/DNSKEY/RRSIG queries with large EDNS0 buffers are amplification risks."""
    config = _get_config()
    high_answer_count_threshold = config["thresholds"]["high_answer_count"]
    if qtype in ("ANY", "DNSKEY", "RRSIG"):
        return 1.0
    if answer_count and answer_count >= high_answer_count_threshold:
        return _clip(answer_count / (high_answer_count_threshold * 2))
    return 0.0


def _tunneling_qtype_score(qtype: str, max_label_len: int) -> float:
    config = _get_config()
    if qtype not in config["tunneling_qtypes_set"]:
        return 0.0
    long_label_threshold = config["thresholds"]["long_label"]
    return 1.0 if max_label_len >= long_label_threshold else 0.5


def _low_ttl_score(min_ttl: Optional[int]) -> float:
    if min_ttl is None or min_ttl < 0:
        return 0.0
    config = _get_config()
    low_ttl_threshold = config["thresholds"]["low_ttl"]
    if min_ttl < low_ttl_threshold:
        return 1.0
    return 0.0


@lru_cache(maxsize=50_000)
def _is_allowlisted(domain: str) -> bool:
    config = _get_config()
    domain = domain.lower().rstrip(".")
    return domain in config["allowlisted_suffixes_set"] or domain.endswith(
        config["allowlisted_dotted_suffixes"]
    )


@lru_cache(maxsize=50_000)
def _cached_domain_lexical_features(
    qname_clean: str, labels: Tuple[str, ...]
) -> Tuple[bool, float, float, int, int, bool]:
    """Cached wrapper around `_domain_lexical_features`. These five
    values depend only on the (qname, labels) pair -- not on qtype,
    TTL, answer_count or is_any, which genuinely vary per packet even
    for a repeated domain -- so under live traffic (retries, a query
    immediately followed by its response, multiple resolvers/clients
    querying the same name) this avoids re-deriving them from scratch
    on every single packet. `lru_cache` is internally thread-safe
    (CPython guards it with a lock), so this is safe to share across
    worker threads without extra locking here.
    """
    return _domain_lexical_features(qname_clean, labels)


class DNSSuspiciousPatternRule(DetectionRule):
    """Detect suspicious DNS patterns from attribute combinations.

    Fires when a weighted combination of the signals in the module
    docstring crosses ``_SCORE_THRESHOLD``. As with DNSDGARule, a
    single strong signal (e.g. a genuinely IP-literal domain) can no
    longer be diluted or substituted by weaker ones.
    """

    rule_id = "dns_suspicious_pattern"
    enabled = True

    def evaluate(
        self, event: NormalizedEvent, features: Dict[str, Any]
    ) -> Optional[Finding]:
        if event.protocol != "DNS":
            return None
        if features.get("is_retransmission", False):
            return None

        tx = features.get("transaction")

        qname = event.payload.get("qname", "")
        qname_clean = qname.rstrip(".")

        # Prefer real labels from the event payload (needed for entropy,
        # numeric-ratio and IP-literal analysis); fall back to splitting
        # the qname, then to whatever aggregate features the upstream
        # pipeline already computed, so this still degrades gracefully.
        labels = event.payload.get("labels") or (
            qname_clean.split(".") if qname_clean else []
        )
        label_count = len(labels) if labels else features.get("label_count", 0)
        domain = ".".join(labels) if labels else qname_clean

        qtype = features.get("qtype", "")
        is_any = features.get("is_any_query", False)
        is_response = features.get("is_response", False)
        answers = event.payload.get("answers", []) if is_response else []
        answer_count = len(answers) or features.get("answer_count", 0)

        # Reverse-DNS zones are legitimately dense with IP-derived,
        # numeric-looking labels -- exclude them from those two signals
        # specifically, rather than skipping the whole rule (a low-TTL
        # or ANY-query signal on a reverse-DNS record is still worth
        # scoring).
        is_reverse_dns = "in-addr" in qname_clean or "ip6" in qname_clean

        # `labels` must be hashable for lru_cache, hence tuple(); this
        # single cached lookup replaces four separate uncached calls
        # for the domain-only signals (see _cached_domain_lexical_features).
        (
            ip_literal_raw,
            numeric_label_ratio_raw,
            max_label_entropy,
            max_label_len,
            qname_len,
            has_invalid_chars,
        ) = _cached_domain_lexical_features(qname_clean, tuple(labels))
        numeric_label_ratio = 0.0 if is_reverse_dns else numeric_label_ratio_raw
        ip_literal = False if is_reverse_dns else ip_literal_raw
        min_ttl = _min_response_ttl(answers) if is_response else None

        # Distinct IPs in answer (Fast-flux)
        distinct_answer_ips = len(set(
            a.get("data") for a in answers 
            if a.get("type") in ("A", "AAAA") and a.get("data")
        ))
        ip_diversity_score = _clip(distinct_answer_ips / 8.0)

        # CNAME chain length (cloaking)
        cname_chain_len = sum(1 for a in answers if a.get("type") == "CNAME")
        cname_anomaly_score = _clip((cname_chain_len - 2) / 3.0) if cname_chain_len > 2 else 0.0

        edns0_size = features.get("edns0_buffer_size", 0)
        allowlisted = _is_allowlisted(domain)

        config = _get_config()
        thresholds = config["thresholds"]

        has_response_signals = bool(
            (min_ttl is not None and _low_ttl_score(min_ttl) > 0)
            or (ip_diversity_score > 0)
            or (answer_count >= thresholds.get("high_answer_count", 8))
            or (cname_anomaly_score > 0)
        )

        # If this transaction already fired for this rule on the query,
        # only re-evaluate/enrich if the response contributes new response-specific signals.
        if is_response and tx is not None and self.rule_id in tx.rule_findings:
            if not has_response_signals:
                return None
        weights = config["weights"]
        score_threshold = config["score_threshold"]
        allowlist_score_dampening = config["allowlist_score_dampening"]

        label_count_threshold = thresholds["label_count"]
        long_label_threshold = thresholds["long_label"]
        long_qname_threshold = thresholds["long_qname"]
        low_ttl_threshold = thresholds["low_ttl"]
        tunneling_qtypes_set = config["tunneling_qtypes_set"]

        # --- Normalize into [0, 1] feature vector -------------------------
        normalized = {
            "any_amplification": 1.0 if is_any else _amplification_score(qtype, answer_count, edns0_size),
            "ip_literal": 1.0 if ip_literal else 0.0,
            "numeric_label_ratio": _clip(numeric_label_ratio),
            "label_entropy": _clip((max_label_entropy - 3.2) / 1.2) if max_label_entropy > 3.2 else 0.0,
            "deep_subdomain": 1.0 if label_count >= label_count_threshold else max(_deep_subdomain_score(label_count), cname_anomaly_score),
            "long_label_or_qname": _length_anomaly_score(max_label_len, qname_len),
            "low_ttl": _low_ttl_score(min_ttl),
            "tunneling_qtype": _tunneling_qtype_score(qtype, max_label_len),
            "ip_diversity": ip_diversity_score,
            "invalid_chars": 1.0 if has_invalid_chars else 0.0,
        }

        contributions = {
            key: round(weights.get(key, 0.0) * value, 4)
            for key, value in normalized.items()
        }
        weighted_score = sum(contributions.values())

        if allowlisted:
            weighted_score *= allowlist_score_dampening

        if weighted_score < score_threshold:
            return None

        # Human-readable tags for the reason string / evidence.
        tags = []
        if qtype in ("ANY", "DNSKEY", "RRSIG") or is_any:
            tags.append("amplification_risk")
            tags.append("any_query")
        if ip_literal:
            tags.append("ip_literal_domain")
        if numeric_label_ratio > 0:
            tags.append("numeric_label")
        if is_reverse_dns:
            tags.append("reverse_dns_context")
        if label_count >= label_count_threshold:
            tags.append("deep_subdomain")
        if cname_chain_len > 2:
            tags.append("long_cname_chain")
        if max_label_len >= long_label_threshold or qname_len >= long_qname_threshold:
            tags.append("oversized_label_or_qname")
        if qtype in tunneling_qtypes_set:
            tags.append("tunneling_qtype")
        if min_ttl is not None and min_ttl < low_ttl_threshold:
            tags.append("low_ttl")
        if distinct_answer_ips >= 4:
            tags.append("high_ip_diversity")
        if has_invalid_chars:
            tags.append("invalid_chars")

        top_factors = sorted(contributions, key=contributions.get, reverse=True)[:3]
        severity = _severity_from_score(weighted_score)

        evidence: Dict[str, Any] = {
            "qname": qname,
            "qtype": qtype,
            "tags": tags,
            "signals": tags,
            "raw_features": {
                "label_count": label_count,
                "max_label_length": max_label_len,
                "qname_length": qname_len,
                "numeric_label_ratio": round(numeric_label_ratio, 3),
                "max_label_entropy": round(max_label_entropy, 3),
                "answer_count": answer_count,
                "min_ttl": min_ttl,
                "is_any_query": is_any,
                "edns0_buffer_size": edns0_size,
                "cname_chain_length": cname_chain_len,
                "is_response": is_response,
                "ip_literal": ip_literal,
                "is_reverse_dns": is_reverse_dns,
            },
            "normalized_features": normalized,
            "weights": weights,
            "weighted_contributions": contributions,
            "top_contributing_factors": top_factors,
            "heuristic_score": round(weighted_score, 4),
            "allowlisted": allowlisted,
            "allowlist_dampening_applied": (
                allowlist_score_dampening if allowlisted else None
            ),
        }

        reason = (
            f"Suspicious DNS pattern (heuristic_score={weighted_score:.2f}, "
            f"severity={severity}): top factors {', '.join(top_factors)} "
            f"in {'response' if is_response else 'query'} for {qname}"
        )
        if allowlisted:
            reason += " [score dampened: matched infrastructure allowlist]"

        finding = Finding(
            rule_id=self.rule_id,
            timestamp=datetime.utcnow(),
            window_start=event.timestamp,
            window_end=event.timestamp,
            protocol="DNS",
            severity=severity,
            reason=reason,
            evidence=evidence,
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
            entity_ip=_entity_ip(event, features),
            heuristic_score=round(weighted_score, 3),
            transaction_id=tx.transaction_id if tx else None,
        )
        if tx is not None:
            tx.rule_findings[self.rule_id] = finding
        return finding


# ===========================================================================
# Behavioral / Aggregate Rules (Stateful extensions)
#
# `enabled = False`: these are scaffolding only (see dga.py's equivalent
# stubs and the earlier review note about a rule registry auto-discovering
# and calling stub rules for zero benefit). Flip to True once implemented.
# ===========================================================================
class DNSAmplificationBurstRule(DetectionRule):
    """Detects a burst of ANY (or other large-response) queries from a
    single host in a short window -- the staging pattern for a DNS
    reflection/amplification attack, which a single event can't reveal
    on its own (one ANY query is unremarkable; a hundred in ten seconds
    to open resolvers is not).
    """

    rule_id = "dns_amplification_burst"
    enabled = False

    def evaluate(
        self, event: NormalizedEvent, features: Dict[str, Any]
    ) -> Optional[Finding]:
        # TODO: implement via StateManager, tracking ANY-query rate (and
        # total answer bytes returned) per src_ip over a sliding window.
        # Remember to _clip() any externally-sourced rate/ratio feature
        # before it touches a weighted score (see dga.py's fix for the
        # same class of bug).
        return None


class DNSTunnelingVolumeRule(DetectionRule):
    """Detects sustained high-volume TXT/NULL queries, or high aggregate
    subdomain entropy, to a single parent domain from one host -- the
    volumetric fingerprint of DNS tunneling/exfiltration. Complements
    DNSSuspiciousPatternRule's per-query tunneling_qtype/entropy signals,
    which can only see one query at a time.
    """

    rule_id = "dns_tunneling_volume"
    enabled = False

    def evaluate(
        self, event: NormalizedEvent, features: Dict[str, Any]
    ) -> Optional[Finding]:
        # TODO: implement via StateManager, aggregating query rate and
        # mean subdomain entropy per (src_ip, registered_domain) over a
        # sliding window.
        return None
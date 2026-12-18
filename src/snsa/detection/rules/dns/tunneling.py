"""DNS Tunneling detection rule.

Detects possible DNS tunneling indicators by examining:
- Domain/subdomain length
- Subdomain entropy and multiple high-entropy chunks (payload encoding)
- Explicit base32/hex payload encoding checks (differentiating from plain English)
- TXT record usage (common tunneling channel)
- Invalid/non-hostname characters in labels

This rule uses a weighted combination of lexical and attribute signals,
similar to dga.py and suspicious_patterns.py, rather than flat signal counting.
It explicitly excludes the TLD (via PSL awareness) and reverse-DNS zones,
and incorporates a known-infrastructure allowlist to minimize false positives.

Design Note: This rule is deliberately complementary to suspicious_patterns.py. 
While suspicious_patterns.py flags weaker, single-signal evidence across 
various anomalous behaviors, this rule requires strong convergence of 
explicitly tunneling-specific signals (like high entropy + long payloads + TXT) 
to generate a high-confidence finding.
"""

import re
from functools import lru_cache
from typing import Dict, Any, Optional, Tuple, List

from snsa.detection.interface import DetectionRule
from snsa.events.schema import NormalizedEvent
from snsa.detection.findings.models import Finding

from .features import (
    shannon_entropy as _shannon_entropy,
    clip as _clip,
    severity_from_score as _severity_from_score,
    get_effective_sld_tld as _get_effective_sld_tld,
    dictionary_coverage as _dictionary_coverage,
    entity_ip as _entity_ip,
    deep_merge as _deep_merge,
)
from .dga import _get_model as _get_dga_model

_BASE32_RE = re.compile(r'^[a-z2-7]+$')
_HEX_RE = re.compile(r'^[0-9a-f]+$')
_INVALID_CHARS_RE = re.compile(r'[^a-zA-Z0-9\-]')

import os
import json
from datetime import datetime

_DEFAULT_CONFIG: Dict[str, Any] = {
    "thresholds": {
        "subdomain_entropy": 3.5,
        "subdomain_length": 40,
        "domain_length": 50,
        "max_label_length": 30,
    },
    "weights": {
        "encoded_label": 0.20,
        "multiple_high_entropy_labels": 0.15,
        "high_subdomain_entropy": 0.15,
        "long_subdomain": 0.10,
        "long_domain": 0.10,
        "long_label": 0.10,
        "txt_query": 0.10,
        "invalid_chars": 0.10,
    },
    "score_threshold": 0.30,
    "allowlisted_suffixes": [
        "amazonaws.com",
        "googleusercontent.com",
        "azureedge.net",
        "windows.net",
        "fastly.net",
        "cloudflare.com",
        "cloudfront.net",
        "s3.amazonaws.com",
    ],
    "allowlist_score_dampening": 0.3
}
from .features import load_rule_config as _load_rule_config

def _load_config() -> Dict[str, Any]:
    config = _load_rule_config(__file__, "tunneling_model.json", _DEFAULT_CONFIG)
    config["allowlisted_suffixes_set"] = set(config.get("allowlisted_suffixes", []))
    config["allowlisted_dotted_suffixes"] = tuple("." + s for s in config["allowlisted_suffixes_set"])
    return config

_CONFIG: Dict[str, Any] = _load_config()

def _get_config() -> Dict[str, Any]:
    return _CONFIG


@lru_cache(maxsize=50_000)
def _is_allowlisted(domain: str) -> bool:
    config = _get_config()
    domain = domain.lower().rstrip(".")
    return domain in config["allowlisted_suffixes_set"] or domain.endswith(config["allowlisted_dotted_suffixes"])


def _tunneling_lexical_features(
    qname_clean: str, labels: Tuple[str, ...]
) -> Tuple[float, int, int, int, int, bool, bool]:
    # Use PSL awareness to isolate the true subdomain/SLD
    sld, tld = _get_effective_sld_tld(list(labels))
    
    subdomain_labels = list(labels)
    if sld and tld:
        tld_parts = len(tld.split("."))
        if len(labels) > tld_parts:
            subdomain_labels = list(labels[:-tld_parts])

    if not subdomain_labels:
        return 0.0, 0, len(qname_clean), 0, 0, False, False

    subdomain = ".".join(subdomain_labels)
    subdomain_entropy = _shannon_entropy(subdomain)
    subdomain_length = len(subdomain)
    domain_length = len(qname_clean)
    max_label_length = max((len(l) for l in labels), default=0)
    
    config = _get_config()
    thresholds = config["thresholds"]
    subdomain_entropy_threshold = thresholds["subdomain_entropy"]
    
    # Track multiple high-entropy chunks
    high_entropy_count = sum(
        1 for l in subdomain_labels if _shannon_entropy(l.lower()) >= subdomain_entropy_threshold
    )
    
    model = _get_dga_model()
    # Base32/Hex encoded payload check
    has_encoded_label = False
    for l in subdomain_labels:
        if len(l) >= 20:
            ll = l.lower()
            is_b32 = bool(_BASE32_RE.match(ll))
            is_hex = bool(_HEX_RE.match(ll))
            is_b64 = len(l) >= 16 and bool(re.match(r'^[a-zA-Z0-9_-]+$', l))
            
            # Require digit presence, mixed case, or high entropy to differentiate from long English words
            # (e.g. "internationalization" fits base32 [a-z2-7]). Dictionary coverage provides
            # an additional safeguard against concatenated dictionary words.
            if is_b32 or is_hex or is_b64:
                entropy = _shannon_entropy(ll)
                dict_cov = _dictionary_coverage(ll, model)
                if (any(c.isdigit() for c in l) or (any(c.isupper() for c in l) and any(c.islower() for c in l)) or entropy >= 4.0) and dict_cov < 0.2:
                    has_encoded_label = True
                    break
                
    # Invalid characters outside RFC 1035 / IDNA (xn--) conventions
    has_invalid_chars = any(bool(_INVALID_CHARS_RE.search(l)) for l in labels)
    
    return (
        subdomain_entropy,
        subdomain_length,
        domain_length,
        max_label_length,
        high_entropy_count,
        has_encoded_label,
        has_invalid_chars,
    )


@lru_cache(maxsize=50_000)
def _cached_tunneling_lexical_features(
    qname_clean: str, labels: Tuple[str, ...]
) -> Tuple[float, int, int, int, int, bool, bool]:
    return _tunneling_lexical_features(qname_clean, labels)


class DNSTunnelingRule(DetectionRule):
    """Detect possible DNS tunneling indicators using weighted scoring."""

    rule_id = "dns_tunneling"
    enabled = True

    def evaluate(
        self, event: NormalizedEvent, features: Dict[str, Any]
    ) -> Optional[Finding]:
        if event.protocol != "DNS":
            return None
        # Only evaluate queries — responses echo the same domain
        if features.get("is_response", False):
            return None
        if features.get("is_retransmission", False):
            return None

        qname = event.payload.get("qname", "")
        qname_clean = qname.rstrip(".")
        
        # Reverse-DNS domains are long and label-dense by construction
        is_reverse_dns = "in-addr.arpa" in qname_clean or "ip6.arpa" in qname_clean
        if is_reverse_dns:
            return None

        labels = event.payload.get("labels") or (qname_clean.split(".") if qname_clean else [])
        if not labels:
            return None

        (
            subdomain_entropy,
            subdomain_length,
            domain_length,
            max_label_length,
            high_entropy_count,
            has_encoded_label,
            has_invalid_chars,
        ) = _cached_tunneling_lexical_features(qname_clean, tuple(labels))

        config = _get_config()
        thresholds = config["thresholds"]
        weights = config["weights"]
        score_threshold = config["score_threshold"]
        allowlist_score_dampening = config["allowlist_score_dampening"]

        subdomain_entropy_threshold = thresholds["subdomain_entropy"]
        subdomain_length_threshold = thresholds["subdomain_length"]
        domain_length_threshold = thresholds["domain_length"]
        max_label_length_threshold = thresholds["max_label_length"]

        qtype = features.get("qtype", "")
        is_txt = features.get("is_txt_query", False)
        
        # Normalize features to [0, 1]
        normalized = {
            "encoded_label": 1.0 if has_encoded_label else 0.0,
            "multiple_high_entropy_labels": _clip(high_entropy_count / 3.0),
            "high_subdomain_entropy": _clip((subdomain_entropy - subdomain_entropy_threshold) / 1.5) if subdomain_entropy >= subdomain_entropy_threshold else 0.0,
            "long_subdomain": _clip((subdomain_length - subdomain_length_threshold) / 40.0) if subdomain_length >= subdomain_length_threshold else 0.0,
            "long_domain": _clip((domain_length - domain_length_threshold) / 50.0) if domain_length >= domain_length_threshold else 0.0,
            "long_label": _clip((max_label_length - max_label_length_threshold) / 30.0) if max_label_length >= max_label_length_threshold else 0.0,
            "txt_query": 1.0 if is_txt else 0.0,
            "invalid_chars": 1.0 if has_invalid_chars else 0.0,
        }

        contributions = {
            key: round(weights.get(key, 0.0) * value, 4)
            for key, value in normalized.items()
        }
        weighted_score = sum(contributions.values())
        
        # Dampening for known infrastructure
        allowlisted = _is_allowlisted(qname_clean)
        if allowlisted:
            weighted_score *= allowlist_score_dampening

        # Legitimate TXT record dampening (e.g. Bare apex SPF or RFC 8552 underscore domains)
        legit_txt_dampening = is_txt and (len(labels) <= 2 or any(l.startswith('_') for l in labels))
        if legit_txt_dampening:
            weighted_score *= 0.5

        if weighted_score < score_threshold:
            return None

        tags = []
        if has_encoded_label:
            tags.append("encoded_label")
        if high_entropy_count >= 2:
            tags.append("multiple_high_entropy_labels")
        elif subdomain_entropy >= subdomain_entropy_threshold:
            tags.append("high_subdomain_entropy")
        if subdomain_length >= subdomain_length_threshold:
            tags.append("long_subdomain")
        if domain_length >= domain_length_threshold:
            tags.append("long_domain")
        if max_label_length >= max_label_length_threshold:
            tags.append("long_label")
        if is_txt:
            tags.append("txt_query")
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
                "subdomain_entropy": round(subdomain_entropy, 3),
                "subdomain_length": subdomain_length,
                "domain_length": domain_length,
                "max_label_length": max_label_length,
                "high_entropy_label_count": high_entropy_count,
                "has_encoded_label": has_encoded_label,
                "has_invalid_chars": has_invalid_chars,
            },
            "normalized_features": normalized,
            "weights": weights,
            "weighted_contributions": contributions,
            "top_contributing_factors": top_factors,
            "heuristic_score": round(weighted_score, 4),
            "allowlisted": allowlisted,
            "legit_txt_dampening_applied": legit_txt_dampening,
        }

        reason = (
            f"Possible DNS tunneling (heuristic_score={weighted_score:.2f}, "
            f"severity={severity}): top factors {', '.join(top_factors)} "
            f"in query for {qname}"
        )
        if allowlisted:
            reason += " [score dampened: matched infrastructure allowlist]"
        elif legit_txt_dampening:
            reason += " [score dampened: legitimate verification TXT record pattern]"

        return Finding(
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
        )

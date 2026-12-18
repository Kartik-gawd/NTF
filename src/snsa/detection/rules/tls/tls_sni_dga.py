"""TLS ClientHello Server Name Indication (SNI) DGA Detection Rule.

Detects algorithmically generated domain names (DGA) observed in TLS ClientHello
SNI extensions. This provides detection visibility for encrypted DNS (DoH/DoT)
workflows where initial DNS queries are not observable on the network, but the
subsequent TLS connection hostname is visible in the TLS handshake.
"""

import json
import os
from typing import Any, Dict, List, Optional

from snsa.detection.findings.models import Finding
from snsa.detection.interface import DetectionRule
from snsa.events.schema import NormalizedEvent
from snsa.features.domain_features import (
    clip,
    consecutive_consonant_stats,
    digit_ratio,
    extract_sld_and_tld_from_domain,
    is_domain_allowlisted,
    ngram_naturalness_score,
    readability_scores,
    repeated_char_ratio,
    severity_from_score,
    shannon_entropy,
    tld_frequency,
    unique_char_ratio,
    vowel_consonant_ratios,
)

_DEFAULT_CONFIG: Dict[str, Any] = {
    "weights": {
        "entropy": 0.20,
        "ngram_anomaly": 0.35,
        "gibberish": 0.15,
        "digit_ratio": 0.10,
        "length": 0.05,
        "unique_ratio": 0.10,
        "consecutive_consonants": 0.05,
    },
    "thresholds": {
        "entropy": 3.80,
        "consonant_ratio": 0.80,
        "digit_ratio": 0.22,
        "sld_length": 16,
        "ngram_anomaly": 0.60,
        "gibberish": 0.60,
    },
    "score_threshold": 0.38,
    "unvalidated_calibration_notice": (
        "Baseline lexical threshold for TLS SNI observations; "
        "not yet calibrated against a labeled TLS dataset."
    ),
    "tld_frequency_default": 0.05,
    "allowlist_score_dampening": 0.25,
    "tranco_score_dampening": 0.50,
    "resolver_allowlist": [
        "cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "dns.google",
        "dns.quad9.net",
        "dns.adguard.com",
        "dns.nextdns.io",
        "one.one.one.one",
        "dns.opendns.com",
        "doh.opendns.com",
        "doh.cleanbrowsing.org",
        "dns.controld.com",
        "doh.mullvad.net",
    ],
    "infrastructure_allowlist": [
        "googleapis.com",
        "google.com",
        "gstatic.com",
        "cloudflare.com",
        "microsoft.com",
        "azure.com",
        "amazonaws.com",
        "apple.com",
        "steampowered.com",
        "akamai.net",
        "akamaiedge.net",
        "fastly.net",
        "github.com",
        "github.io",
    ],
}


def _load_model() -> Dict[str, Any]:
    """Loads configuration and pre-populates shared lexical models."""
    config_dir = os.path.join(os.path.dirname(__file__), "helper function")
    config_file = os.path.join(config_dir, "tls_sni_dga_model.json")

    model = dict(_DEFAULT_CONFIG)
    if os.path.exists(config_file):
        try:
            with open(config_file, "r", encoding="utf-8") as f:
                overrides = json.load(f)
                for k, v in overrides.items():
                    if isinstance(v, dict) and isinstance(model.get(k), dict):
                        model[k].update(v)
                    else:
                        model[k] = v
        except Exception:
            pass

    # Load lexical ngrams and corpus from DNS DGA model if available
    dns_model_file = os.path.join(
        os.path.dirname(os.path.dirname(__file__)), "dns", "helper function", "dga_model.json"
    )
    if os.path.exists(dns_model_file):
        try:
            with open(dns_model_file, "r", encoding="utf-8") as f:
                dns_model = json.load(f)
                model["ngrams"] = dns_model.get("ngrams", {})
                model["tld_freq"] = dns_model.get("tld_freq", {})
                model["tranco_domains"] = dns_model.get("tranco_domains", [])
                corpus = dns_model.get("corpus_words", [])
                model["candidate_words"] = sorted(
                    {w for w in corpus if len(w) >= 3}, key=len, reverse=True
                )
        except Exception:
            pass

    # Precompute fast lookup sets
    model["resolver_allowlist_set"] = {
        h.lower().rstrip(".") for h in model.get("resolver_allowlist", [])
    }
    model["infra_allowlist_set"] = {
        h.lower().rstrip(".") for h in model.get("infrastructure_allowlist", [])
    }
    model["tranco_set"] = {
        d.lower().rstrip(".") for d in model.get("tranco_domains", [])
    }
    if "candidate_words" not in model:
        model["candidate_words"] = []
    if "ngrams" not in model:
        model["ngrams"] = {}

    return model


_MODEL_CACHE: Dict[str, Any] = _load_model()


class TLSSNIDGARule(DetectionRule):
    """Detection rule for identifying algorithmically generated domains in TLS SNI."""

    rule_id = "tls_sni_dga"

    def __init__(self, threshold: Optional[float] = None) -> None:
        self.threshold = threshold

    def evaluate(
        self, event: NormalizedEvent, features: Dict[str, Any]
    ) -> Optional[Finding]:
        if event.protocol != "TLS" or event.event_type != "client_hello":
            return None

        sni = event.payload.get("sni")
        if not sni or not isinstance(sni, str):
            return None

        clean_sni = sni.strip().lower().rstrip(".")
        if not clean_sni:
            return None

        model = _MODEL_CACHE
        resolver_set = model.get("resolver_allowlist_set", set())

        # Resolver allowlist check: skip DGA scoring on known DNS resolvers
        if is_domain_allowlisted(clean_sni, resolver_set):
            return None

        sld, tld, labels = extract_sld_and_tld_from_domain(clean_sni)
        if len(labels) < 2 or not sld:
            return None

        weights = model.get("weights", {})
        thresholds = model.get("thresholds", {})
        score_threshold = (
            self.threshold
            if self.threshold is not None
            else model.get("score_threshold", 0.38)
        )

        sld_length = len(sld)

        # Raw lexical feature extraction
        entropy = shannon_entropy(sld)
        vowel_ratio, consonant_ratio = vowel_consonant_ratios(sld)
        digit_ratio_val = digit_ratio(sld)
        unique_ratio_val = unique_char_ratio(sld)
        repeated_ratio_val = repeated_char_ratio(sld)
        max_consec_consonants, avg_consec_consonants = consecutive_consonant_stats(sld)
        ngram_score = ngram_naturalness_score(sld, model)
        dict_score, read_score, gibberish_score = readability_scores(sld, model)
        tld_freq = tld_frequency(tld, model)

        # Normalized [0, 1] feature vector
        normalized = {
            "entropy": clip(entropy / 4.5),
            "ngram_anomaly": clip(ngram_score / 10.0),
            "gibberish": gibberish_score,
            "digit_ratio": clip(digit_ratio_val),
            "length": clip((sld_length - 6) / 18.0),
            "unique_ratio": clip(unique_ratio_val),
            "consecutive_consonants": clip(max_consec_consonants / 6.0),
        }

        contributions = {
            key: round(weights.get(key, 0.0) * val, 4)
            for key, val in normalized.items()
        }
        weighted_score = sum(contributions.values())

        # Contextual dampening
        infra_set = model.get("infra_allowlist_set", set())
        is_infra_allowlisted = is_domain_allowlisted(clean_sni, infra_set)
        if is_infra_allowlisted:
            weighted_score *= model.get("allowlist_score_dampening", 0.25)

        reg_domain = f"{sld}.{tld}"
        is_tranco = (
            clean_sni in model.get("tranco_set", set())
            or reg_domain in model.get("tranco_set", set())
        )
        if is_tranco:
            weighted_score *= model.get("tranco_score_dampening", 0.50)

        if weighted_score < score_threshold:
            return None

        # Tags
        tags: List[str] = []
        if entropy >= thresholds.get("entropy", 3.80):
            tags.append("high_entropy")
        if consonant_ratio >= thresholds.get("consonant_ratio", 0.80):
            tags.append("high_consonant_ratio")
        if digit_ratio_val >= thresholds.get("digit_ratio", 0.22):
            tags.append("high_digit_ratio")
        if sld_length >= thresholds.get("sld_length", 16):
            tags.append("long_sld")
        if normalized["ngram_anomaly"] >= thresholds.get("ngram_anomaly", 0.60):
            tags.append("unnatural_ngram_structure")
        if gibberish_score >= thresholds.get("gibberish", 0.60):
            tags.append("low_readability")

        top_factors = sorted(contributions, key=contributions.get, reverse=True)[:3]
        severity = severity_from_score(weighted_score)

        evidence: Dict[str, Any] = {
            "sni": clean_sni,
            "sld": sld,
            "tld": tld,
            "tls_version": event.payload.get("tls_version", "TLS 1.2"),
            "observation_type": "tls_client_hello_sni",
            "is_doh_candidate": True,
            "heuristic_score": round(weighted_score, 4),
            "score_threshold": score_threshold,
            "tags": tags,
            "raw_features": {
                "entropy": round(entropy, 4),
                "vowel_ratio": round(vowel_ratio, 4),
                "consonant_ratio": round(consonant_ratio, 4),
                "digit_ratio": round(digit_ratio_val, 4),
                "sld_length": sld_length,
                "unique_ratio": round(unique_ratio_val, 4),
                "repeated_char_ratio": round(repeated_ratio_val, 4),
                "max_consecutive_consonants": max_consec_consonants,
                "avg_consecutive_consonants": round(avg_consec_consonants, 3),
                "ngram_score": round(ngram_score, 3),
                "dictionary_score": round(dict_score, 3),
                "readability_score": round(read_score, 3),
                "gibberish_score": round(gibberish_score, 3),
                "tld_frequency": tld_freq,
            },
            "normalized_features": normalized,
            "weights": weights,
            "weighted_contributions": contributions,
            "top_contributing_factors": top_factors,
            "calibration_status": "unvalidated_baseline",
            "is_infra_allowlisted": is_infra_allowlisted,
            "is_tranco": is_tranco,
        }

        return Finding(
            rule_id=self.rule_id,
            timestamp=event.timestamp,
            protocol="TLS",
            severity=severity,
            reason=f"DGA-like hostname observed in TLS ClientHello SNI: {clean_sni} (score={weighted_score:.3f})",
            evidence=evidence,
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
            entity_ip=event.src_ip,
            event_id=None,
            confidence=round(min(1.0, weighted_score), 2),
            heuristic_score=round(weighted_score, 4),
        )

"""
Detects domains that exhibit characteristics of algorithmically
generated names (DGA) using a weighted combination of lexical and
statistical signals:

- Shannon entropy of the second-level domain (SLD)
- Character n-gram "naturalness" (unigram / bigram / trigram)
- Vowel / consonant / digit ratios
- Unique-character ratio and repeated-character ratio
- Longest run of consecutive consonants
- A lightweight dictionary / readability (gibberish) score
- TLD frequency (contextual, not a verdict on its own)
- A small allowlist of known-legitimate infrastructure suffixes
  (CDNs, cloud providers, update/auth services)
"""

from typing import Any, Dict, List, Optional, Tuple

from snsa.detection.interface import DetectionRule
from snsa.events.schema import NormalizedEvent
from snsa.detection.findings.models import Finding

from .features import (
    deep_merge as _deep_merge,
    clip as _clip,
    alpha_only as _alpha_only,
    shannon_entropy as _shannon_entropy,
    vowel_consonant_ratios as _vowel_consonant_ratios,
    digit_ratio as _digit_ratio,
    unique_char_ratio as _unique_char_ratio,
    repeated_char_ratio as _repeated_char_ratio,
    consecutive_consonant_stats as _consecutive_consonant_stats,
    get_effective_sld_tld as _get_effective_sld_tld,
    entity_ip as _entity_ip,
    severity_from_score as _severity_from_score,
    unigram_logprob as _unigram_logprob,
    bigram_logprob as _bigram_logprob,
    trigram_logprob as _trigram_logprob,
    ngram_naturalness_score as _ngram_naturalness_score,
    dictionary_coverage as _dictionary_coverage,
    alternation_score as _alternation_score,
    readability_scores as _readability_scores,
    tld_frequency as _tld_frequency,
    is_domain_allowlisted,
    VOWELS,
    ALPHABET_SIZE as _ALPHABET_SIZE,
    MULTI_PART_TLDS as _MULTI_PART_TLDS,
)

import os
import json
from datetime import datetime

def _is_allowlisted(domain: str, model: dict) -> bool:
    return is_domain_allowlisted(domain, model.get("allowlist_set", set()))



_DEFAULT_CONFIG: Dict[str, Any] = {
    "weights": {
        "entropy": 0.15, "ngram_anomaly": 0.2, "gibberish": 0.1, "digit_ratio": 0.05, "length": 0.05, "unique_ratio": 0.05, "consecutive_consonants": 0.05, "domain_age_nrd": 0.1, "fast_flux_ttl": 0.05, "registrar_reputation": 0.05, "nxdomain_ratio_per_host": 0.15
    },
    "thresholds": {
        "entropy": 4.15, "consonant_ratio": 0.78, "digit_ratio": 0.21, "sld_length": 16, "ngram_anomaly": 0.6, "gibberish": 0.6
    },
    "score_threshold": 0.35,
    "tld_frequency_default": 0.05,
    "allowlist_score_dampening": 0.25,
    "tranco_score_dampening": 0.50
}
from .features import load_rule_config as _load_rule_config

def _load_model() -> Dict[str, Any]:
    model = _load_rule_config(__file__, "dga_model.json", _DEFAULT_CONFIG)

    # Precompute runtime sets for O(1) lookups
    model["tranco_set"] = set(model.get("tranco_domains", []))
    model["allowlist_set"] = set(model.get("allowlist", []))

    # Sort corpus words by length descending for dictionary coverage greedy matching
    corpus = model.get("corpus_words", [])
    model["candidate_words"] = sorted(
        {w for w in corpus if len(w) >= 3}, key=len, reverse=True
    )
    return model


# Loaded once at import time (engine start-up) rather than lazily on
# the first evaluated packet. A lazy "if cache is None: build it"
# singleton is a check-then-act race if this module is ever evaluated
# from multiple worker threads/processes over the live capture;
# loading eagerly at import removes the race instead of guarding the
# lazy path with a lock.
_MODEL_CACHE: Dict[str, Any] = _load_model()


def _get_model() -> Dict[str, Any]:
    return _MODEL_CACHE



class DNSDGARule(DetectionRule):
    """Detect DGA-like domain behaviour.

    Fires when a weighted combination of lexical/statistical signals for
    the queried domain's second-level label crosses ``_SCORE_THRESHOLD``.
    Unlike the previous "N signals fired" gate, a single strong signal
    (e.g. a very high n-gram anomaly) can no longer be diluted or
    equally substituted by weaker ones — each contributes proportionally
    to its calibrated weight.

    WARNING: Caching/Memoization
    Because `nxdomain_ratio_per_host` incorporates the querying host's state,
    the final severity score for a domain is host-dependent. Do NOT cache the 
    final `Finding` or `weighted_score` strictly by domain name. Caching should 
    only be applied to the lexical sub-scores (entropy, ngram, etc.).
    """

    rule_id = "dns_dga"

    def evaluate( self, event: NormalizedEvent, features: Dict[str, Any]
    ) -> Optional[Finding]:
        if event.protocol != "DNS":
            return None
        if features.get("is_response", False):
            return None
        if features.get("is_retransmission", False):
            return None

        labels = event.payload.get("labels", [])
        if len(labels) < 2:
            return None

        model = _get_model()
        weights = model.get("weights", {})
        thresholds = model.get("thresholds", {})
        score_threshold = model.get("score_threshold", 0.35)

        # Second-level domain label (e.g. "x7k2m9p4q1r8" in "x7k2m9p4q1r8.com")
        sld, tld = _get_effective_sld_tld(labels)
        domain = ".".join(labels)
        sld_length = len(sld)

        # --- Raw features ----------------------
        entropy = features.get("entropy")
        if entropy is None:
            entropy = _shannon_entropy(sld.lower())

        vowel_ratio, consonant_ratio_calc = _vowel_consonant_ratios(sld)
        consonant_ratio = features.get("consonant_ratio", consonant_ratio_calc)

        digit_ratio = features.get("digit_ratio")
        if digit_ratio is None:
            digit_ratio = _digit_ratio(sld)

        unique_ratio = _unique_char_ratio(sld)
        repeated_char_ratio = _repeated_char_ratio(sld)
        max_consecutive_consonants, avg_consecutive_consonants = (
            _consecutive_consonant_stats(sld)
        )
        ngram_score = _ngram_naturalness_score(sld, model)
        dictionary_score, readability_score, gibberish_score = (
            _readability_scores(sld, model)
        )
        tld_frequency = _tld_frequency(tld, model)
        allowlisted = _is_allowlisted(domain, model)

        #  External Enrichments (Stubs) 
        domain_age_nrd = _clip(features.get("domain_age_nrd", 0.0))
        fast_flux_ttl = _clip(features.get("fast_flux_ttl", 0.0))
        registrar_reputation = _clip(features.get("registrar_reputation", 0.0))
        nxdomain_ratio_per_host = _clip(features.get("nxdomain_ratio_per_host", 0.0))

        #  Normalize into [0, 1] feature vector 
        normalized = {
            "entropy": _clip(entropy / 4.5),
            "ngram_anomaly": _clip(ngram_score / 10.0),
            "gibberish": gibberish_score,
            "digit_ratio": _clip(digit_ratio),
            "length": _clip((sld_length - 6) / 18.0),
            "unique_ratio": _clip(unique_ratio),
            "consecutive_consonants": _clip(max_consecutive_consonants / 6.0),
            "domain_age_nrd": domain_age_nrd,
            "fast_flux_ttl": fast_flux_ttl,
            "registrar_reputation": registrar_reputation,
            "nxdomain_ratio_per_host": nxdomain_ratio_per_host,
        }

        contributions = {
            key: round(weights.get(key, 0.0) * value, 4) 
            for key, value in normalized.items()
        }
        weighted_score = sum(contributions.values())

        if allowlisted:
            weighted_score *= model.get("allowlist_score_dampening", 0.25)
            
        # Tranco Legitimate/Popularity Reference Dampener
        in_tranco = domain in model.get("tranco_set", set())
        if in_tranco:
            weighted_score *= model.get("tranco_score_dampening", 0.50)

        if weighted_score < score_threshold:
            return None

        # Human-readable tags for the reason string
        tags = []
        if entropy >= thresholds.get("entropy", 4.15):
            tags.append("high_entropy")
        if consonant_ratio >= thresholds.get("consonant_ratio", 0.78):
            tags.append("high_consonant_ratio")
        if digit_ratio >= thresholds.get("digit_ratio", 0.21):
            tags.append("high_digit_ratio")
        if sld_length >= thresholds.get("sld_length", 16):
            tags.append("long_sld")
        if normalized["ngram_anomaly"] >= thresholds.get("ngram_anomaly", 0.60):
            tags.append("unnatural_ngram_structure")
        if gibberish_score >= thresholds.get("gibberish", 0.60):
            tags.append("low_readability")

        top_factors = sorted(contributions, key=contributions.get, reverse=True)[:3]
        severity = _severity_from_score(weighted_score)

        evidence: Dict[str, Any] = {
            "sld": sld,
            "tld": tld,
            "qname": event.payload.get("qname", domain),
            "tags": tags,
            "raw_features": {
                "entropy": entropy,
                "vowel_ratio": vowel_ratio,
                "consonant_ratio": consonant_ratio,
                "digit_ratio": digit_ratio,
                "sld_length": sld_length,
                "unique_ratio": unique_ratio,
                "repeated_char_ratio": repeated_char_ratio,
                "max_consecutive_consonants": max_consecutive_consonants,
                "avg_consecutive_consonants": round(avg_consecutive_consonants, 3),
                "ngram_score": round(ngram_score, 3),
                "dictionary_score": round(dictionary_score, 3),
                "readability_score": round(readability_score, 3),
                "gibberish_score": round(gibberish_score, 3),
                "tld_frequency": tld_frequency,
            },
            "normalized_features": normalized,
            "weights": weights,
            "weighted_contributions": contributions,
            "top_contributing_factors": top_factors,
            # Heuristic, not a calibrated probability — mirrors
            # Finding.heuristic_score below. Kept in evidence too so it's
            # visible in raw exports/dashboards that only read evidence.
            "heuristic_score": round(weighted_score, 4),
            "allowlisted": allowlisted,
            "allowlist_dampening_applied": (
                model.get("allowlist_score_dampening", 0.25) if allowlisted else None
            ),
        }

        reason = (
            f"DGA-like domain behaviour (heuristic_score="
            f"{weighted_score:.2f}, severity={severity}): "
            f"top factors {', '.join(top_factors)} in {evidence['qname']}"
        )
        if allowlisted:
            reason += " [score dampened: matched infrastructure allowlist]"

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
            # Uncalibrated rule heuristic, not a calibrated probability.
            # `confidence` is left as None (its default) until/unless this
            # rule's scoring is calibrated against labeled outcomes.
            heuristic_score=round(weighted_score, 3),
        )


# ===========================================================================
# Behavioral / Aggregate Rules (Stateful DGA Detections)
# 
# The following rules represent the evolution from single-event lexical 
# analysis to stateful, behavioral analysis across multiple events.
# ===========================================================================

class DNSQueryPeriodicityRule(DetectionRule):
    """Detects Query Periodicity / Beaconing.
    
    Many DGA callbacks run on a fixed schedule. This rule uses the 
    StateManager to track inter-query timing per host. If a host queries 
    unresolved or high-entropy domains at highly regular intervals (e.g., 
    every 300s with < 2s variance) over a sliding window, it alerts on 
    potential beaconing.
    """
    rule_id = "dns_dga_beaconing"
    enabled = False  # Scaffolding: disabled until implemented so it doesn't run on every event
    
    def evaluate(self, event: NormalizedEvent, features: Dict[str, Any]) -> Optional[Finding]:
        # TODO: Implement autocorrelation on inter-query timing per src_ip
        return None


class DNSSLDClusterRule(DetectionRule):
    """Detects SLD Family Clustering.
    
    A DGA family is often more visible as a cluster than any single domain is 
    individually. This rule clusters same-host SLDs queried in a time window 
    by structural similarity (e.g., n-gram cosine distance, edit distance).
    Even if each domain individually scores "Low" in DNSDGARule, a dense 
    cluster triggers a high-confidence finding.
    """
    rule_id = "dns_dga_cluster"
    enabled = False  # Scaffolding: disabled until implemented so it doesn't run on every event

    def evaluate(self, event: NormalizedEvent, features: Dict[str, Any]) -> Optional[Finding]:
        # TODO: Implement structural similarity clustering via StateManager
        return None


class DNSFanOutAnomalyRule(DetectionRule):
    """Detects Fan-out Anomalies (Aggregate Heuristic Score).
    
    A host suddenly querying many distinct high-scoring domains in a short 
    window is a much stronger indicator than one high-scoring domain in 
    isolation. This rule aggregates the per-event `heuristic_score` outputs 
    from DNSDGARule over a time window.
    """
    rule_id = "dns_dga_fanout"
    enabled = False  # Scaffolding: disabled until implemented so it doesn't run on every event

    def evaluate(self, event: NormalizedEvent, features: Dict[str, Any]) -> Optional[Finding]:
        # TODO: Implement aggregation of heuristic_score per src_ip over a sliding window
        return None
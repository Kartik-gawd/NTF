"""Shared pure feature functions for DNS detection rules.

Functions in this module MUST be:
  - Pure: output depends only on inputs, no side effects
  - Stateless: no module-level mutable state or config singletons
  - Model-parameterized: if a function needs model data (n-grams,
    corpus, etc.), it takes it as an explicit parameter
"""

import ipaddress
import json
import math
import os
import re
from collections import Counter
from datetime import timedelta
from typing import Any, Dict, List, Optional, Tuple

from snsa.events.schema import NormalizedEvent

class ConfigValidationError(Exception):
    """Raised when a rule configuration is invalid."""
    pass

def load_rule_config(rule_file_path: str, model_filename: str, default_config: Dict[str, Any]) -> Dict[str, Any]:
    """Loads and validates a JSON model configuration for a rule.
    
    Validates that:
    1. The JSON file exists and is parsable.
    2. Missing or corrupted configs raise an explicit ConfigValidationError (no silent fallback).
    3. The weights defined in the config sum to ~1.0.
    """
    config_path = os.path.join(os.path.dirname(rule_file_path), "helper function", model_filename)
    
    if not os.path.exists(config_path):
        raise ConfigValidationError(f"Configuration file not found: {config_path}")
        
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            overrides = json.load(f)
    except json.JSONDecodeError as e:
        raise ConfigValidationError(f"Invalid JSON in {config_path}: {e}")
        
    config = deep_merge(default_config, overrides)
    
    # Validate weights sum to 1.0
    if "weights" in config:
        weights_sum = sum(config["weights"].values())
        if not math.isclose(weights_sum, 1.0, abs_tol=0.01):
            raise ConfigValidationError(f"Weights in {model_filename} do not sum to 1.0 (sum={weights_sum})")
            
    # Validate score_threshold exists
    if "score_threshold" not in config:
        raise ConfigValidationError(f"Missing score_threshold in {model_filename}")
        
    return config


# Constants and reusable domain lexical functions
from snsa.features.domain_features import (
    VOWELS,
    ALPHABET_SIZE,
    MULTI_PART_TLDS,
    clip,
    deep_merge,
    alpha_only,
    shannon_entropy,
    vowel_consonant_ratios,
    digit_ratio,
    unique_char_ratio,
    repeated_char_ratio,
    consecutive_consonant_stats,
    get_effective_sld_tld,
    unigram_logprob,
    bigram_logprob,
    trigram_logprob,
    ngram_naturalness_score,
    dictionary_coverage,
    alternation_score,
    readability_scores,
    tld_frequency,
    is_domain_allowlisted,
    severity_from_score,
)

_DASH_IPV4_RE = re.compile(
    r"(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)-){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)


# General utilities

def entity_ip(event: NormalizedEvent, features: Dict[str, Any]) -> str:
    """Return the logical entity IP to track state and group incidents.

    For a response packet, event.src_ip is the DNS resolver, not the
    client that originated the query. This swaps to dst_ip so we
    always track against the originating client.
    """
    ip = event.dst_ip if features.get("is_response", False) else event.src_ip
    return ip or "unknown"


def parse_qname(qname: str) -> Tuple[str, str, List[str]]:
    """Split a qname into (sld, tld, labels)."""
    labels = [p for p in qname.strip(".").lower().split(".") if p]
    if len(labels) < 2:
        return "", "", labels
    sld, tld = get_effective_sld_tld(labels)
    return sld, tld, labels


# Label / subdomain analysis

def subdomain_labels(labels: List[str]) -> List[str]:
    """All labels except the TLD — the attacker-controlled part."""
    return labels[:-1] if len(labels) > 1 else labels


def numeric_label_ratio(labels: List[str]) -> float:
    """Fraction of subdomain labels that are purely numeric."""
    sub = subdomain_labels(labels)
    if not sub:
        return 0.0
    numeric = sum(1 for label in sub if label.isdigit())
    return numeric / len(sub)


def max_label_entropy(labels: List[str]) -> float:
    """Maximum Shannon entropy across subdomain labels."""
    sub = [label for label in subdomain_labels(labels) if label]
    if not sub:
        return 0.0
    return max(shannon_entropy(label.lower()) for label in sub)


def max_label_length(labels: List[str]) -> int:
    """Length of the longest label."""
    return max((len(label) for label in labels), default=0)


def looks_like_ip_literal(qname: str, labels: List[str]) -> bool:
    """True if the queried name encodes a raw IPv4 address.

    Checks for four consecutive numeric-octet labels (e.g. 8.8.8.8)
    or a dash-separated IPv4 pattern (e.g. 192-168-1-1.example.com).
    Reverse-DNS zones are excluded by the caller, not here.
    """
    if len(labels) >= 4:
        for i in range(len(labels) - 3):
            window = labels[i:i + 4]
            if not all(label.isdigit() and len(label) <= 3 for label in window):
                continue
            try:
                ipaddress.IPv4Address(".".join(window))
                return True
            except ValueError:
                continue
    return bool(_DASH_IPV4_RE.search(qname))


def length_anomaly_score(max_label_len: int, qname_len: int) -> float:
    """Score based on label / qname length relative to DNS limits."""
    label_component = clip(max_label_len / 63.0)
    qname_component = clip(qname_len / 253.0)
    return max(label_component, qname_component)


def deep_subdomain_score(label_count: int) -> float:
    """Score based on subdomain nesting depth (2 labels = baseline)."""
    return clip((label_count - 2) / 8.0)


def min_response_ttl(answers: List[Dict[str, Any]]) -> Optional[int]:
    """Minimum TTL across answer records, or None if no TTL data."""
    ttl = min(
        (a.get("ttl") for a in answers if isinstance(a.get("ttl"), (int, float))),
        default=None,
    )
    return int(ttl) if ttl is not None else None


def domain_lexical_features(
    qname_clean: str, labels: Tuple[str, ...]
) -> Tuple[bool, float, float, int, int, bool]:
    """Bundle of lexical features for suspicious_patterns caching.

    Returns (ip_literal, numeric_label_ratio, max_label_entropy,
    max_label_len, qname_len, has_invalid_chars).
    """
    has_invalid_chars = any(
        bool(re.search(r'[^a-zA-Z0-9\-]', label)) for label in labels
    )
    return (
        looks_like_ip_literal(qname_clean, list(labels)),
        numeric_label_ratio(list(labels)),
        max_label_entropy(list(labels)),
        max_label_length(list(labels)),
        len(qname_clean),
        has_invalid_chars,
    )


# Stateful window utilities (take state manager as parameter)

def count_windows(
    state: Any,
    key: str,
    timestamp: Any,
    window_seconds: int,
    burst_window_seconds: int,
) -> Tuple[int, int]:
    """Count observations in two nested windows in a single traversal.

    Returns (full_window_count, burst_window_count).
    """
    cutoff_full = timestamp - timedelta(seconds=window_seconds)
    cutoff_burst = timestamp - timedelta(seconds=burst_window_seconds)
    full_count = 0
    burst_count = 0
    for t in reversed(state.get_observations(key)):
        if t < cutoff_full:
            break
        full_count += 1
        if t >= cutoff_burst:
            burst_count += 1
    return full_count, burst_count


def first_seen_in_window(
    state: Any, key: str, timestamp: Any, window_seconds: int
) -> bool:
    """True if *key* has no prior events in-window.

    Must be called BEFORE state.record(key, timestamp) for this event.
    """
    return state.count_recent(key, timestamp, window_seconds=window_seconds) == 0

"""DNS feature extraction — lexical and statistical attributes.

Extracts security-relevant features from DNS NormalizedEvents.
These features are consumed by detection rules and can also serve
as an ML feature vector.

All features are derived from the event payload without requiring
cross-event state.  Stateful features (e.g. query frequency) belong
in the detection engine.
"""

import math
import re
import string
from typing import Dict, Any

from snsa.features.interface import FeatureExtractor
from snsa.events.schema import NormalizedEvent


def _shannon_entropy(s: str) -> float:
    """Compute Shannon entropy (bits) of a string.

    Returns 0.0 for empty strings.
    """
    if not s:
        return 0.0
    length = len(s)
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    entropy = 0.0
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def _consonant_ratio(s: str) -> float:
    """Ratio of consonant characters to total alphabetic characters."""
    alpha = [c for c in s if c.isalpha()]
    if not alpha:
        return 0.0
    vowels = set("aeiou")
    consonants = sum(1 for c in alpha if c.lower() not in vowels)
    return round(consonants / len(alpha), 4)


def _digit_ratio(s: str) -> float:
    """Ratio of digit characters to total string length."""
    if not s:
        return 0.0
    digits = sum(1 for c in s if c.isdigit())
    return round(digits / len(s), 4)


def _special_char_ratio(s: str) -> float:
    """Ratio of non-alphanumeric, non-dot characters to total length."""
    if not s:
        return 0.0
    special = sum(1 for c in s if not c.isalnum() and c != ".")
    return round(special / len(s), 4)


def _unique_char_ratio(s: str) -> float:
    """Ratio of unique characters to total string length."""
    if not s:
        return 0.0
    return round(len(set(s)) / len(s), 4)


def _max_label_length(labels: list) -> int:
    """Length of the longest label in the domain."""
    if not labels:
        return 0
    return max(len(lbl) for lbl in labels)


def _has_numeric_only_label(labels: list) -> bool:
    """Check if any label consists entirely of digits."""
    return any(lbl.isdigit() for lbl in labels if lbl)


class DNSFeatureExtractor(FeatureExtractor):
    """Extract lexical and statistical features from DNS events.

    The output dictionary uses stable string keys suitable for both
    rule-based evaluation and future ML model input.
    """

    def extract(self, event: NormalizedEvent) -> Dict[str, Any]:
        """Return a feature dictionary for a DNS NormalizedEvent.

        Returns an empty dict if the event is not a DNS event.
        """
        if event.protocol != "DNS":
            return {}

        payload = event.payload
        qname = payload.get("qname", "")
        labels = payload.get("labels", [])

        # --- Domain lexical features ---
        domain_length = len(qname)
        label_count = len(labels)
        max_label_len = _max_label_length(labels)

        # Subdomain = everything except the last two labels (SLD + TLD)
        subdomain = ".".join(labels[:-2]) if len(labels) > 2 else ""
        subdomain_length = len(subdomain)

        entropy = _shannon_entropy(qname)
        subdomain_entropy = _shannon_entropy(subdomain) if subdomain else 0.0

        consonant_ratio = _consonant_ratio(qname)
        digit_ratio = _digit_ratio(qname)
        special_char_ratio = _special_char_ratio(qname)
        unique_char_ratio = _unique_char_ratio(qname)
        has_numeric_label = _has_numeric_only_label(labels)

        # --- DNS protocol features ---
        qtype = payload.get("qtype", "")
        rcode = payload.get("rcode", "")
        is_response = payload.get("is_response", False)
        an_count = payload.get("an_count", 0)

        # TXT queries are commonly used in DNS tunneling
        is_txt_query = (qtype == "TXT")
        is_any_query = (qtype == "ANY")
        is_nxdomain = (rcode == "NXDOMAIN")

        features: Dict[str, Any] = {
            # Lexical
            "domain_length": domain_length,
            "label_count": label_count,
            "max_label_length": max_label_len,
            "subdomain_length": subdomain_length,
            "entropy": entropy,
            "subdomain_entropy": subdomain_entropy,
            "consonant_ratio": consonant_ratio,
            "digit_ratio": digit_ratio,
            "special_char_ratio": special_char_ratio,
            "unique_char_ratio": unique_char_ratio,
            "has_numeric_label": has_numeric_label,
            # Protocol
            "qtype": qtype,
            "rcode": rcode,
            "is_response": is_response,
            "is_txt_query": is_txt_query,
            "is_any_query": is_any_query,
            "is_nxdomain": is_nxdomain,
            "answer_count": an_count,
        }
        return features

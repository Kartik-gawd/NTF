"""Protocol-independent domain lexical and statistical feature functions.

Pure, stateless functions for evaluating domain names and labels regardless
of whether the domain originated from DNS queries, TLS SNI, HTTP Host, or
other protocol contexts.
"""

import ipaddress
import math
import re
from collections import Counter
from typing import Any, Dict, List, Optional, Set, Tuple

# Constants
VOWELS: Set[str] = set("aeiou")
ALPHABET_SIZE: int = 26

MULTI_PART_TLDS: Set[str] = {
    "co.uk", "org.uk", "me.uk", "net.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "com.br", "net.br", "org.br", "edu.br", "gov.br",
    "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp",
    "co.nz", "net.nz", "org.nz", "geek.nz", "ac.nz",
    "co.za", "net.za", "org.za", "edu.za", "gov.za", "gov.in",
    "github.io", "gitlab.io", "herokuapp.com", "appspot.com",
}

_DASH_IPV4_RE = re.compile(
    r"(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)-){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)


def clip(value: float, lo: float = 0.0, hi: float = 1.0) -> float:
    """Clamp *value* to [lo, hi]."""
    return max(lo, min(hi, value))


def deep_merge(base: Dict[str, Any], overrides: Dict[str, Any]) -> Dict[str, Any]:
    """Recursively merges overrides into a copy of base."""
    merged = dict(base)
    for k, v in overrides.items():
        if k in merged and isinstance(merged[k], dict) and isinstance(v, dict):
            merged[k] = deep_merge(merged[k], v)
        else:
            merged[k] = v
    return merged


def alpha_only(s: str) -> str:
    """Filter string to lowercase a-z only."""
    return "".join(ch for ch in s.lower() if "a" <= ch <= "z")


def shannon_entropy(s: str) -> float:
    """Shannon entropy of string *s* in bits."""
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def vowel_consonant_ratios(s: str) -> Tuple[float, float]:
    """Return (vowel_ratio, consonant_ratio) for string *s*."""
    letters = alpha_only(s)
    if not letters:
        return 0.0, 0.0
    vowels = sum(1 for ch in letters if ch in VOWELS)
    consonants = len(letters) - vowels
    return vowels / len(letters), consonants / len(letters)


def digit_ratio(s: str) -> float:
    """Fraction of characters that are numeric digits."""
    return sum(1 for ch in s if ch.isdigit()) / len(s) if s else 0.0


def unique_char_ratio(s: str) -> float:
    """Fraction of characters that are distinct."""
    return len(set(s)) / len(s) if s else 0.0


def repeated_char_ratio(s: str) -> float:
    """Fraction of characters that are a repeat of the preceding one."""
    if not s:
        return 0.0
    runs = 1
    for a, b in zip(s, s[1:]):
        if a != b:
            runs += 1
    return 1 - runs / len(s)


def consecutive_consonant_stats(s: str) -> Tuple[int, float]:
    """Return (max_run, avg_run) of consecutive consonant characters."""
    letters = alpha_only(s)
    if not letters:
        return 0, 0.0
    runs: List[int] = []
    current = 0
    for ch in letters:
        if ch not in VOWELS:
            current += 1
        else:
            if current > 0:
                runs.append(current)
            current = 0
    if current > 0:
        runs.append(current)
    if not runs:
        return 0, 0.0
    return max(runs), sum(runs) / len(runs)


def get_effective_sld_tld(labels: List[str]) -> Tuple[str, str]:
    """Extract (sld, tld) from a list of domain labels.

    Handles multi-part TLDs (e.g. .co.uk, .com.au) using MULTI_PART_TLDS.
    """
    if len(labels) < 2:
        return "", ""
    if len(labels) >= 3:
        two_part_tld = f"{labels[-2]}.{labels[-1]}".lower()
        if two_part_tld in MULTI_PART_TLDS:
            return labels[-3], two_part_tld
    return labels[-2], labels[-1]


def extract_sld_and_tld_from_domain(domain: str) -> Tuple[str, str, List[str]]:
    """Extract (sld, tld, labels) from a full domain string."""
    clean = domain.strip().lower().rstrip(".")
    labels = [lbl for lbl in clean.split(".") if lbl]
    sld, tld = get_effective_sld_tld(labels)
    return sld, tld, labels


# N-gram scoring (model-parameterized)

def unigram_logprob(ch: str, ngrams: dict) -> float:
    """Log-probability of a single character under the unigram model."""
    counts = ngrams.get("unigrams", {})
    total = ngrams.get("unigram_total", 0)
    count = counts.get(ch, 0)
    return math.log((count + 1) / (total + ALPHABET_SIZE))


def bigram_logprob(bigram: str, ngrams: dict) -> float:
    """Log-probability of a character bigram."""
    prefixes = ngrams.get("bigram_prefixes", {})
    counts = ngrams.get("bigrams", {})
    prefix_total = prefixes.get(bigram[0], 0)
    count = counts.get(bigram, 0)
    return math.log((count + 1) / (prefix_total + ALPHABET_SIZE + 2))


def trigram_logprob(trigram: str, ngrams: dict) -> float:
    """Log-probability of a character trigram."""
    prefixes = ngrams.get("trigram_prefixes", {})
    counts = ngrams.get("trigrams", {})
    prefix_total = prefixes.get(trigram[:2], 0)
    count = counts.get(trigram, 0)
    return math.log((count + 1) / (prefix_total + ALPHABET_SIZE + 2))


def ngram_naturalness_score(sld: str, model: dict) -> float:
    """Composite n-gram anomaly score (higher = more anomalous).

    Blends unigram (20%), bigram (40%), and trigram (40%) average
    negative log-probabilities trained on benign SLDs.
    """
    letters = alpha_only(sld)
    if len(letters) < 2:
        return 0.0

    ngrams = model.get("ngrams", {})
    w = "^" + letters + "$"
    uni_terms = [-unigram_logprob(ch, ngrams) for ch in letters]
    bi_terms = [-bigram_logprob(w[i:i + 2], ngrams) for i in range(len(w) - 1)]
    tri_terms = (
        [-trigram_logprob(w[i:i + 3], ngrams) for i in range(len(w) - 2)]
        if len(w) >= 3 else []
    )

    uni_score = sum(uni_terms) / len(uni_terms) if uni_terms else 0.0
    bi_score = sum(bi_terms) / len(bi_terms) if bi_terms else 0.0
    tri_score = sum(tri_terms) / len(tri_terms) if tri_terms else bi_score

    return 0.2 * uni_score + 0.4 * bi_score + 0.4 * tri_score


# Dictionary coverage and readability

def dictionary_coverage(sld: str, model: dict) -> float:
    """Greedy dictionary word coverage score."""
    words = model.get("candidate_words", [])
    if not words:
        return 0.0

    remaining = sld.lower()
    matched_chars = 0
    for word in words:
        if word in remaining:
            matched_chars += len(word)
            remaining = remaining.replace(word, "", 1)
            if not remaining:
                break
    return clip(matched_chars / len(sld)) if sld else 0.0


def alternation_score(sld: str) -> float:
    """Vowel-consonant alternation naturalness in [0, 1]."""
    letters = alpha_only(sld)
    if len(letters) < 2:
        return 0.5
    transitions = sum(
        1 for a, b in zip(letters, letters[1:]) if (a in VOWELS) != (b in VOWELS)
    )
    rate = transitions / (len(letters) - 1)
    if 0.45 <= rate <= 0.85:
        return 1.0
    distance = min(abs(rate - 0.45), abs(rate - 0.85))
    return clip(1.0 - distance * 2)


def readability_scores(sld: str, model: dict) -> Tuple[float, float, float]:
    """Return (dictionary_score, readability_score, gibberish_score)."""
    dict_score = dictionary_coverage(sld, model)
    read_score = 0.5 * dict_score + 0.5 * alternation_score(sld)
    gibberish = 1.0 - read_score
    return dict_score, read_score, gibberish


# TLD and allowlist checks

def tld_frequency(tld: str, model: dict) -> float:
    """Look up TLD frequency from the model's frequency table."""
    freqs = model.get("tld_freq", {})
    return freqs.get(tld.lower(), model.get("tld_frequency_default", 0.05))


def is_domain_allowlisted(domain: str, allowlist_set: Set[str]) -> bool:
    """Check if *domain* matches any suffix in *allowlist_set*.
    
    Guarantees exact match or dot-bounded subdomain suffix match.
    """
    domain = domain.lower().rstrip(".")
    return any(
        domain == suffix or domain.endswith("." + suffix)
        for suffix in allowlist_set
    )


def severity_from_score(score: float) -> str:
    """Map a [0,1] heuristic score to a severity label.

    Bucket boundaries (0.46 / 0.73 / 0.91) are shared across all
    calibrated rules so findings are comparable across detection
    types.
    """
    if score >= 0.91:
        return "Critical"
    if score >= 0.73:
        return "High"
    if score >= 0.46:
        return "Medium"
    return "Low"

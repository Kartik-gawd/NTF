"""Detects abnormal NXDOMAIN behaviour from a single source IP within a sliding time window

- Burst volume       -- raw NXDOMAIN count in the window (the original
                         signal), still useful but no longer decisive
                         on its own.
- Burst concentration -- whether failures are clustered into a short
                         sub-window (a spike) rather than spread evenly
                         across the whole window.
- Failure ratio      -- NXDOMAIN count relative to total DNS activity
                         from the host, so a host that is simply noisy
                         (lots of DNS overall) isn't penalised the same
                         as one whose lookups are failing.
- Domain distinctness -- fraction of NXDOMAIN events that are for a
                         *new* SLD not seen earlier in the window. A
                         DGA client burns through many unique
                         candidate names; a broken retry loop or a
                         stale cache hammers the same one.
- TLD diversity       -- fraction of NXDOMAIN events using a TLD not
                         seen earlier in the window. DGA families often
                         cycle through several TLDs for the same
                         algorithmically generated label.
- Lexical anomaly     -- entropy / n-gram "naturalness" of the most
                         recently failed SLD, reusing the same
                         corpus-trained model and helper functions as
                         the DGA rule (see `dga.py`) instead of
                         re-deriving a separate model.


Reference data:
Unlike DGA scoring -- which needs heavyweight corpus-derived
artifacts (n-gram tables, TLD frequency, a Tranco popularity set) --
NXDOMAIN behavioural scoring mostly needs *operational* knobs:
weights, thresholds, and a couple of allowlists. Those are small
enough to live inline as defaults, with an optional JSON override at
`helper function/nxdomain_model.json` (same directory convention as
`dga_model.json`) for tuning in production without a code change. The
lexical sub-score deliberately does NOT duplicate the DGA n-gram
model -- it imports and reuses the one `dga.py` already loads.

State management:
This rule only assumes the `StateManager` interface already used by
the original version of this rule: `record(key, timestamp)` and
`count_recent(key, timestamp, window_seconds=...)`. Distinctness
signals (new domain / new TLD) are derived from that same minimal
interface by checking `count_recent` on a per-(host, value) key
*before* recording the current event -- a zero count means "not seen
in this window yet" -- rather than assuming the StateManager can
return raw value history. This keeps the rule portable if the
StateManager backing store changes.
"""

import json
from datetime import datetime
import os
from datetime import timedelta
from functools import lru_cache
from typing import Any, Dict, List, Optional, Tuple

from snsa.detection.interface import DetectionRule
from snsa.events.schema import NormalizedEvent
from snsa.detection.findings.models import Finding

# Reuse the DGA rule's lexical model/helpers instead of maintaining a
# second copy of entropy / n-gram scoring logic. `dga.py` lives
# alongside this module in the same rules package.
from .features import (
    clip as _clip,
    get_effective_sld_tld as _get_effective_sld_tld,
    ngram_naturalness_score as _ngram_naturalness_score,
    severity_from_score as _severity_from_score,
    shannon_entropy as _shannon_entropy,
    entity_ip as _entity_ip,
    deep_merge as _deep_merge,
    parse_qname as _parse_qname_base,
    count_windows as _count_windows,
    first_seen_in_window as _first_seen_in_window,
    is_domain_allowlisted,
)
from .dga import _get_model as _get_dga_model, _is_allowlisted as _is_dga_infra_domain

_DEFAULT_CONFIG: Dict[str, Any] = {
    "window_seconds": 120,
    # Short sub-window used to detect concentrated bursts vs. a steady
    # trickle of failures across the full window.
    "burst_window_seconds": 15,
    # Minimum NXDOMAIN samples in-window before the rule scores at
    # all. Ratios/distinctness are noisy on 1-2 samples; this replaces
    # the old rigid `threshold` with a much lower statistical floor.
    "min_samples": 3,
    "weights": {
        "burst_volume": 0.20,
        "burst_concentration": 0.15,
        "failure_ratio": 0.25,
        "domain_distinctness": 0.20,
        "tld_diversity": 0.10,
        "lexical_anomaly": 0.10,
    },
    "thresholds": {
        # Used only for human-readable tagging, not gating.
        "failure_ratio": 0.5,
        "domain_distinctness": 0.7,
        "burst_concentration": 0.6,
    },
    "score_threshold": 0.40,
    # Volume normalization caps -- counts at/above these are treated
    # as "maximally suspicious" for that signal.
    "burst_volume_cap": 30,
    "allowlist_dampening": 0.30,
    # Known-benign NXDOMAIN generators: OS/browser connectivity and
    # captive-portal probes, search-bar "is this a hostname or a
    # search term" checks, etc.
    "benign_suffixes": [
        "msftncsi.com",
        "msftconnecttest.com",
        "detectportal.firefox.com",
        "connectivitycheck.gstatic.com",
        "connectivitycheck.android.com",
        "captive.apple.com",
        "nmcheck.gnome.org",
    ],
    # Source IPs known to generate high-volume legitimate NXDOMAIN
    # traffic (internal recursive resolvers, authorized vuln
    # scanners). Empty by default -- populate per-environment.
    "trusted_source_ips": [],
}
from .features import load_rule_config as _load_rule_config

def _load_config() -> Dict[str, Any]:
    config = _load_rule_config(__file__, "nxdomain_model.json", _DEFAULT_CONFIG)
    config["benign_suffix_set"] = {
        s.lower().lstrip(".") for s in config.get("benign_suffixes", [])
    }
    config["trusted_ip_set"] = set(config.get("trusted_source_ips", []))
    return config


# Loaded once at import time (first start)
_CONFIG: Dict[str, Any] = _load_config()


def _get_config() -> Dict[str, Any]:
    return _CONFIG


def _parse_qname(qname: str) -> Tuple[str, str, List[str]]:
    labels = [p for p in qname.strip(".").lower().split(".") if p]
    if len(labels) < 2:
        return "", "", labels
    sld, tld = _get_effective_sld_tld(labels)
    return sld, tld, labels


def _is_benign_suffix(qname: str, config: Dict[str, Any]) -> bool:
    qname = qname.lower().rstrip(".")
    return any(
        qname == suffix or qname.endswith("." + suffix)
        for suffix in config.get("benign_suffix_set", set())
    )


def _first_seen_in_window(
    state: Any, key: str, timestamp: float, window_seconds: int
) -> bool:
    """True if `key` has no prior events in-window, using only the
    minimal `record`/`count_recent` StateManager interface. Must be
    called *before* `state.record(key, timestamp)` for this event.
    """
    return state.count_recent(key, timestamp, window_seconds=window_seconds) == 0


# --- Cached pure per-domain computations -----------------------------
#
# Entropy, n-gram naturalness, and allowlist membership all depend
# only on the domain string itself, not on the querying host or when
# it was observed. Under live traffic the same failing SLD is often
# seen repeatedly in a short span (retry loops, repeated DGA probes,
# a misconfigured device hammering one stale name) -- recomputing
# these on every single packet is wasted work. `lru_cache` is
# thread-safe internally (CPython guards it with a lock), so this is
# safe to share across worker threads without extra locking here.

@lru_cache(maxsize=50_000)
def _cached_lexical_features(sld: str) -> Tuple[float, float]:
    """(entropy, ngram_naturalness_score) for `sld`, memoized."""
    model = _get_dga_model()
    return _shannon_entropy(sld), _ngram_naturalness_score(sld, model)


@lru_cache(maxsize=50_000)
def _cached_is_benign_suffix(qname: str) -> bool:
    return _is_benign_suffix(qname, _get_config())


@lru_cache(maxsize=50_000)
def _cached_is_dga_infra_domain(qname: str) -> bool:
    return _is_dga_infra_domain(qname, _get_dga_model())


def _count_windows(
    state: Any,
    key: str,
    timestamp: Any,
    window_seconds: int,
    burst_window_seconds: int,
) -> Tuple[int, int]:
    """Count observations for `key` within two nested windows ending at
    `timestamp`, in a single traversal instead of calling
    `StateManager.count_recent` twice on the same deque.

    `StateManager.count_recent` does a plain `sum(1 for t in obs if
    t >= cutoff)` linear scan (see engine.py). Calling it once for the
    full window and again for the shorter burst sub-window scans the
    same observations twice for every NXDOMAIN event. `get_observations`
    exposes the raw, chronologically-ordered deque, so instead we walk
    it newest-first and stop as soon as an entry falls before the
    *outer* (larger) cutoff -- everything earlier is guaranteed to be
    outside both windows, since they share the same right edge
    (`timestamp`). This also gives an early exit under normal traffic,
    where most stored history for a key is well outside the window and
    a full O(n) scan wouldn't be needed at all.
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


class DNSNXDomainRule(DetectionRule):
    """Detect NXDOMAIN anomalies via weighted behavioural scoring.

    Fires when a host's combination of NXDOMAIN burst volume, burst
    concentration, failure ratio, domain/TLD distinctness, and failing
    -domain lexical anomaly crosses `score_threshold`. Replaces the
    previous single hardcoded count-in-window gate, so e.g. a host
    quietly failing lookups for a handful of unique, high-entropy
    domains at a low steady rate can now be caught, while a host that
    generates many NXDOMAINs for the *same* stale/misconfigured name
    is not penalised as heavily as pure volume would suggest.
    """

    rule_id = "dns_nxdomain_anomaly"

    def __init__(
        self,
        threshold: Optional[int] = None,
        window_seconds: Optional[int] = None,
        score_threshold: Optional[float] = None,
    ):
        # Kept for backward-compatible construction; when provided
        # these override the corresponding config defaults at
        # instance level without requiring a JSON edit.
        self._threshold_override = threshold
        self._window_override = window_seconds
        self._score_threshold_override = score_threshold

    def evaluate(
        self, event: NormalizedEvent, features: Dict[str, Any]
    ) -> Optional[Finding]:
        if event.protocol != "DNS":
            return None

        config = _get_config()
        window_seconds = self._window_override or config["window_seconds"]
        burst_window_seconds = min(config["burst_window_seconds"], window_seconds)
        min_samples = self._threshold_override or config["min_samples"]
        score_threshold = self._score_threshold_override or config["score_threshold"]
        weights = config["weights"]
        thresholds = config["thresholds"]

        entity_ip = _entity_ip(event, features)
        ts = event.timestamp

        # Track DNS query activity from this host (queries, not responses)
        # so we can compute a failure ratio against queries, not double-counting.
        total_key = f"nxdomain:total:{entity_ip}"
        is_response = features.get("is_response", False)
        is_retransmission = features.get("is_retransmission", False)

        if not is_response and not is_retransmission:
            self.state.record(total_key, ts)

        total_recent = self.state.count_recent(
            total_key, ts, window_seconds=window_seconds
        )

        if not features.get("is_nxdomain", False):
            return None

        # For response evaluation, ensure denominator reflects at least observed failures
        total_recent = max(total_recent, 1)

        qname = event.payload.get("qname", "")
        sld, tld, labels = _parse_qname(qname)

        # --- Distinctness bookkeeping (must happen before the count
        # records below, since _first_seen_in_window reads the count
        # prior to this event being added). ---------------------------
        domain_key = f"nxdomain:domain:{entity_ip}:{sld}" if sld else None
        tld_key = f"nxdomain:tld:{entity_ip}:{tld}" if tld else None

        is_new_domain = (
            _first_seen_in_window(self.state, domain_key, ts, window_seconds)
            if domain_key
            else True
        )
        is_new_tld = (
            _first_seen_in_window(self.state, tld_key, ts, window_seconds)
            if tld_key
            else True
        )
        if domain_key:
            self.state.record(domain_key, ts)
        if tld_key:
            self.state.record(tld_key, ts)

        distinct_domain_key = f"nxdomain:distinct_domains:{entity_ip}"
        distinct_tld_key = f"nxdomain:distinct_tlds:{entity_ip}"
        if is_new_domain:
            self.state.record(distinct_domain_key, ts)
        if is_new_tld:
            self.state.record(distinct_tld_key, ts)

        # --- Core NXDOMAIN counters -------------------------------------
        nx_key = f"nxdomain:{entity_ip}"
        self.state.record(nx_key, ts)
        nx_count, nx_count_burst = _count_windows(
            self.state, nx_key, ts, window_seconds, burst_window_seconds
        )
        distinct_domains = self.state.count_recent(
            distinct_domain_key, ts, window_seconds=window_seconds
        )
        distinct_tlds = self.state.count_recent(
            distinct_tld_key, ts, window_seconds=window_seconds
        )

        if nx_count < min_samples:
            return None

        # --- Feature computation -----------------------------------------
        failure_ratio = nx_count / max(total_recent, nx_count, 1)

        # Fraction of the window's NXDOMAIN events concentrated into
        # the short burst sub-window, vs. what a uniform spread would
        # produce. >1 means "clustered", ~1 means "evenly spread".
        expected_uniform = nx_count * (burst_window_seconds / window_seconds)
        burst_concentration_ratio = nx_count_burst / max(expected_uniform, 1e-6)

        domain_distinctness = distinct_domains / max(nx_count, 1)
        tld_diversity = distinct_tlds / max(nx_count, 1)

        if sld:
            entropy, ngram_score = _cached_lexical_features(sld)
            lexical_anomaly = _clip(0.5 * (entropy / 4.5) + 0.5 * (ngram_score / 10.0))
        else:
            entropy = 0.0
            ngram_score = 0.0
            lexical_anomaly = 0.0

        normalized = {
            "burst_volume": _clip(nx_count / config["burst_volume_cap"]),
            "burst_concentration": _clip((burst_concentration_ratio - 1.0) / 4.0),
            "failure_ratio": _clip(failure_ratio),
            "domain_distinctness": _clip(domain_distinctness),
            "tld_diversity": _clip(tld_diversity),
            "lexical_anomaly": lexical_anomaly,
        }

        contributions = {
            key: round(weights.get(key, 0.0) * value, 4)
            for key, value in normalized.items()
        }
        weighted_score = sum(contributions.values())

        # --- Dampening for known-benign generators ------------------------
        benign_domain = _cached_is_benign_suffix(qname) if qname else False
        dga_infra_domain = _cached_is_dga_infra_domain(qname) if qname else False
        trusted_source = entity_ip in config.get("trusted_ip_set", set())
        dampened = benign_domain or dga_infra_domain or trusted_source

        if dampened:
            weighted_score *= config["allowlist_dampening"]

        if weighted_score < score_threshold:
            return None

        tags = []
        if failure_ratio >= thresholds.get("failure_ratio", 0.5):
            tags.append("high_failure_ratio")
        if domain_distinctness >= thresholds.get("domain_distinctness", 0.7):
            tags.append("high_domain_distinctness")
        if burst_concentration_ratio >= thresholds.get("burst_concentration", 0.6) + 1.0:
            tags.append("concentrated_burst")
        if tld_diversity >= 0.5 and distinct_tlds > 1:
            tags.append("multi_tld_cycling")

        top_factors = sorted(contributions, key=contributions.get, reverse=True)[:3]
        severity = _severity_from_score(weighted_score)

        evidence: Dict[str, Any] = {
            "nxdomain_count": nx_count,
            "src_ip": entity_ip,
            "latest_qname": qname,
            "sld": sld,
            "tld": tld,
            "window_seconds": window_seconds,
            "tags": tags,
            "raw_features": {
                "nxdomain_count": nx_count,
                "nxdomain_count_burst_window": nx_count_burst,
                "total_dns_activity": total_recent,
                "distinct_domains": distinct_domains,
                "distinct_tlds": distinct_tlds,
                "failure_ratio": round(failure_ratio, 3),
                "burst_concentration_ratio": round(burst_concentration_ratio, 3),
                "domain_distinctness": round(domain_distinctness, 3),
                "tld_diversity": round(tld_diversity, 3),
                "entropy": round(entropy, 3),
                "ngram_score": round(ngram_score, 3),
            },
            "normalized_features": normalized,
            "weights": weights,
            "weighted_contributions": contributions,
            "top_contributing_factors": top_factors,
            "heuristic_score": round(weighted_score, 4),
            "dampened": dampened,
            "dampening_reason": (
                "benign_suffix" if benign_domain else
                "dga_infra_allowlist" if dga_infra_domain else
                "trusted_source_ip" if trusted_source else None
            ),
        }

        reason = (
            f"NXDOMAIN anomaly (heuristic_score={weighted_score:.2f}, "
            f"severity={severity}): {nx_count} failed lookups from {entity_ip} "
            f"in {window_seconds}s window, top factors "
            f"{', '.join(top_factors)}; latest={qname or 'n/a'}"
        )
        if dampened:
            reason += f" [score dampened: {evidence['dampening_reason']}]"

        return Finding(
            rule_id=self.rule_id,
            timestamp=datetime.utcnow(),
            window_start=ts - timedelta(seconds=window_seconds),
            window_end=ts,
            protocol="DNS",
            severity=severity,
            reason=reason,
            evidence=evidence,
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
            entity_ip=entity_ip,
            # Uncalibrated rule heuristic, consistent with DNSDGARule --
            # `confidence` is intentionally left unset here rather than
            # backfilled from the old ad hoc formula.
            heuristic_score=round(weighted_score, 3),
        )

"""Unusual DNS query behaviour detection rule.

Detects abnormal overall query volume from a single source IP within a
sliding time window. Unlike `nxdomain.py` which specifically targets 
failed lookups (NXDOMAIN), this rule covers all queries and tracks 
distinct domain cardinality, sub-window burst concentration, and resolver 
error bursts. This makes it additive and complementary to NXDOMAIN tracking, explicitly targeting:
- Automated scanning or enumeration (high volume + high distinctness)
- Fast-flux domain probing (high volume + high distinctness)
- Malware C2 check-in behaviour (high volume + low distinctness)
- Bursts of SERVFAIL/REFUSED (indicating spoofing, broken DNSSEC, or resolver probing)

This is a stateful rule using weighted behavioural scoring.
"""

import os
import json
from datetime import datetime
from datetime import timedelta
from typing import Dict, Any, Optional
from snsa.detection.interface import DetectionRule
from snsa.events.schema import NormalizedEvent
from snsa.detection.findings.models import Finding
from .features import (
    clip as _clip,
    severity_from_score as _severity_from_score,
    entity_ip as _entity_ip,
    deep_merge as _deep_merge,
    count_windows as _count_windows,
    first_seen_in_window as _first_seen_in_window,
)


_DEFAULT_CONFIG: Dict[str, Any] = {
    "window_seconds": 60,
    "burst_window_seconds": 10,
    "min_samples": 20,
    "weights": {
        "query_volume": 0.20,
        "burst_concentration": 0.20,
        "domain_distinctness": 0.35,
        "error_rcode_ratio": 0.25,
    },
    "thresholds": {
        "domain_distinctness": 0.7,
        "burst_concentration": 0.6,
        "error_rcode_ratio": 0.5,
    },
    "score_threshold": 0.40,
    "query_volume_cap": 200,
    "allowlist_dampening": 0.30,
    "trusted_source_ips": [],
}
from .features import load_rule_config as _load_rule_config

def _load_config() -> Dict[str, Any]:
    config = _load_rule_config(__file__, "unusual_query_model.json", _DEFAULT_CONFIG)
    config["trusted_ip_set"] = set(config.get("trusted_source_ips", []))
    return config


_CONFIG: Dict[str, Any] = _load_config()





class DNSUnusualQueryRule(DetectionRule):
    """Detect unusual query behaviour via weighted scoring of volume, burst, and distinctness."""

    rule_id = "dns_unusual_query"
    enabled = True

    def __init__(self, threshold: Optional[int] = None, window_seconds: Optional[int] = None):
        self._threshold_override = threshold
        self._window_override = window_seconds

    def evaluate(
        self, event: NormalizedEvent, features: Dict[str, Any]
    ) -> Optional[Finding]:
        if event.protocol != "DNS":
            return None

        entity_ip = _entity_ip(event, features)
        ts = event.timestamp
        qname = event.payload.get("qname", "")
        
        is_response = features.get("is_response", False)
        rcode = features.get("rcode", "")

        window_seconds = self._window_override or _CONFIG["window_seconds"]
        burst_window_seconds = min(_CONFIG["burst_window_seconds"], window_seconds)
        min_samples = self._threshold_override or _CONFIG["min_samples"]

        # 1. State Bookkeeping
        query_key = f"unusual_query:total:{entity_ip}"
        error_key = f"unusual_query:errors:{entity_ip}"
        distinct_domain_key = f"unusual_query:distinct:{entity_ip}"

        is_retransmission = features.get("is_retransmission", False)

        if not is_response:
            if not is_retransmission:
                # Track query distinctness
                domain_key = f"unusual_query:domain:{entity_ip}:{qname}" if qname else None
                is_new_domain = False
                if domain_key:
                    is_new_domain = _first_seen_in_window(self.state, domain_key, ts, window_seconds)
                    self.state.record(domain_key, ts)
                
                if is_new_domain:
                    self.state.record(distinct_domain_key, ts)
                    
                self.state.record(query_key, ts)
        else:
            # Track errors in responses (SERVFAIL/REFUSED) to enrich behavioral error calculation
            if rcode in ("SERVFAIL", "REFUSED"):
                self.state.record(error_key, ts)
            # Responses must not increment query counters or generate independent query-volume alerts
            return None
                
        # 2. Count Retrieval
        query_count, query_count_burst = _count_windows(
            self.state, query_key, ts, window_seconds, burst_window_seconds
        )
        
        if query_count < min_samples:
            return None

        error_count = self.state.count_recent(error_key, ts, window_seconds=window_seconds)
        distinct_count = self.state.count_recent(distinct_domain_key, ts, window_seconds=window_seconds)

        # 3. Feature Computation
        domain_distinctness = distinct_count / max(query_count, 1)
        error_ratio = error_count / max(query_count, 1)
        
        expected_uniform = query_count * (burst_window_seconds / window_seconds)
        burst_concentration_ratio = query_count_burst / max(expected_uniform, 1e-6)

        normalized = {
            "query_volume": _clip(query_count / _CONFIG["query_volume_cap"]),
            "burst_concentration": _clip((burst_concentration_ratio - 1.0) / 4.0),
            "domain_distinctness": _clip(domain_distinctness),
            "error_rcode_ratio": _clip(error_ratio),
        }

        weights = _CONFIG["weights"]
        contributions = {
            key: round(weights.get(key, 0.0) * value, 4)
            for key, value in normalized.items()
        }
        weighted_score = sum(contributions.values())
        
        # 4. Dampening
        trusted_source = entity_ip in _CONFIG["trusted_ip_set"]
        if trusted_source:
            weighted_score *= _CONFIG["allowlist_dampening"]

        effective_score_threshold = 0.0 if self._threshold_override is not None else _CONFIG["score_threshold"]
        if weighted_score < effective_score_threshold:
            return None

        # 5. Findings Generation
        tags = []
        if domain_distinctness >= _CONFIG["thresholds"]["domain_distinctness"]:
            tags.append("high_domain_distinctness")
            tags.append("possible_enumeration")
        if burst_concentration_ratio >= _CONFIG["thresholds"]["burst_concentration"] + 1.0:
            tags.append("concentrated_burst")
        if error_ratio >= _CONFIG["thresholds"]["error_rcode_ratio"]:
            tags.append("high_error_ratio")
            tags.append("possible_resolver_probing")

        top_factors = sorted(contributions, key=contributions.get, reverse=True)[:3]
        severity = _severity_from_score(weighted_score)

        evidence: Dict[str, Any] = {
            "qname": qname,
            "query_count": query_count,
            "src_ip": entity_ip,
            "window_seconds": window_seconds,
            "tags": tags,
            "raw_features": {
                "query_count": query_count,
                "query_count_burst_window": query_count_burst,
                "distinct_domains": distinct_count,
                "error_response_count": error_count,
                "burst_concentration_ratio": round(burst_concentration_ratio, 3),
                "domain_distinctness": round(domain_distinctness, 3),
                "error_ratio": round(error_ratio, 3),
            },
            "normalized_features": normalized,
            "weights": weights,
            "weighted_contributions": contributions,
            "top_contributing_factors": top_factors,
            "heuristic_score": round(weighted_score, 4),
            "dampened": trusted_source,
        }

        reason = (
            f"Unusual query behaviour (heuristic_score={weighted_score:.2f}, "
            f"severity={severity}): {query_count} queries from {entity_ip} in {window_seconds}s "
            f"window (distinct domains: {distinct_count}, errors: {error_count})"
        )
        if trusted_source:
            reason += " [score dampened: trusted source IP]"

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
            heuristic_score=round(weighted_score, 3),
        )

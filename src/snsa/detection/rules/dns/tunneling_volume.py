"""Phase 9: Sequence-Level Tunneling (Stateful Volume Tracking).

This rule complements the stateless `DNSTunnelingRule` by tracking
behavior over a sliding time window per (host, registered_domain).

It explicitly targets:
- High unique-subdomain rates (DNS exfiltration/tunneling like iodine, dnscat2)
- High frequency of TXT/NULL records to a specific domain
- Burst concentration (beaconing or data transfer bursts)

This is a stateful rule using weighted behavioral scoring.
"""

import os
import json
from datetime import datetime, timedelta
from typing import Dict, Any, Optional

from snsa.detection.interface import DetectionRule
from snsa.events.schema import NormalizedEvent
from snsa.detection.findings.models import Finding
from .features import (
    clip as _clip,
    severity_from_score as _severity_from_score,
    entity_ip as _entity_ip,
    get_effective_sld_tld as _get_effective_sld_tld,
    count_windows as _count_windows,
    first_seen_in_window as _first_seen_in_window,
    deep_merge as _deep_merge,
    load_rule_config as _load_rule_config,
)

_DEFAULT_CONFIG: Dict[str, Any] = {
    "window_seconds": 120,
    "burst_window_seconds": 15,
    "min_samples": 10,
    "weights": {
        "subdomain_distinctness": 0.40,
        "txt_null_ratio": 0.35,
        "burst_concentration": 0.25,
    },
    "thresholds": {
        "subdomain_distinctness": 0.8,
        "txt_null_ratio": 0.5,
        "burst_concentration": 0.6,
    },
    "score_threshold": 0.50,
    "allowlisted_domains": [
        "msftncsi.com",
        "msftconnecttest.com",
        "googleapis.com",
        "googleusercontent.com",
    ],
    "allowlist_dampening": 0.20,
}

def _load_config() -> Dict[str, Any]:
    config = _load_rule_config(__file__, "tunneling_volume_model.json", _DEFAULT_CONFIG)
    config["allowlisted_set"] = set(config.get("allowlisted_domains", []))
    return config

_CONFIG: Dict[str, Any] = _load_config()


class DNSTunnelingVolumeRule(DetectionRule):
    """Detect stateful DNS tunneling via subdomain rates and TXT/NULL tracking."""

    rule_id = "dns_tunneling_volume"
    enabled = True

    def __init__(self, threshold: Optional[int] = None, window_seconds: Optional[int] = None):
        self._threshold_override = threshold
        self._window_override = window_seconds

    def evaluate(self, event: NormalizedEvent, features: Dict[str, Any]) -> Optional[Finding]:
        if event.protocol != "DNS":
            return None

        # Only process queries to avoid double-counting with responses
        is_response = features.get("is_response", False)
        if is_response:
            return None
        if features.get("is_retransmission", False):
            return None

        qname = event.payload.get("qname", "").lower()
        if not qname:
            return None

        # Determine the registered domain (SLD)
        sld, _ = _get_effective_sld_tld(qname)
        if not sld:
            # Fallback to full qname if PSL matching fails
            sld = qname
            
        entity_ip = _entity_ip(event, features)
        ts = event.timestamp
        qtype = event.payload.get("qtype", "A")

        window_seconds = self._window_override or _CONFIG["window_seconds"]
        burst_window_seconds = min(_CONFIG["burst_window_seconds"], window_seconds)
        min_samples = self._threshold_override or _CONFIG["min_samples"]

        # 1. State Bookkeeping
        query_key = f"tunvol:q:{entity_ip}:{sld}"
        txt_null_key = f"tunvol:txt:{entity_ip}:{sld}"
        distinct_sub_key = f"tunvol:sub:{entity_ip}:{sld}"
        subdomain_key = f"tunvol:sd:{entity_ip}:{sld}:{qname}"

        # Record total queries
        self.state.record(query_key, ts)

        # Record TXT/NULL queries
        if qtype in ("TXT", "NULL"):
            self.state.record(txt_null_key, ts)

        # Track unique subdomains
        if _first_seen_in_window(self.state, subdomain_key, ts, window_seconds):
            self.state.record(distinct_sub_key, ts)
        self.state.record(subdomain_key, ts)

        # 2. Count Retrieval
        query_count, query_count_burst = _count_windows(
            self.state, query_key, ts, window_seconds, burst_window_seconds
        )

        if query_count < min_samples:
            return None

        txt_null_count = self.state.count_recent(txt_null_key, ts, window_seconds)
        distinct_sub_count = self.state.count_recent(distinct_sub_key, ts, window_seconds)

        # 3. Feature Computation
        subdomain_distinctness = distinct_sub_count / max(query_count, 1)
        txt_null_ratio = txt_null_count / max(query_count, 1)

        expected_uniform = query_count * (burst_window_seconds / window_seconds)
        burst_concentration_ratio = query_count_burst / max(expected_uniform, 1e-6)

        normalized = {
            "subdomain_distinctness": _clip(subdomain_distinctness),
            "txt_null_ratio": _clip(txt_null_ratio),
            "burst_concentration": _clip((burst_concentration_ratio - 1.0) / 4.0),
        }

        weights = _CONFIG["weights"]
        contributions = {
            key: round(weights.get(key, 0.0) * value, 4)
            for key, value in normalized.items()
        }
        weighted_score = sum(contributions.values())

        # 4. Dampening
        dampened = False
        if sld in _CONFIG["allowlisted_set"]:
            weighted_score *= _CONFIG["allowlist_dampening"]
            dampened = True

        if weighted_score < _CONFIG["score_threshold"]:
            return None

        # 5. Findings Generation
        tags = []
        if subdomain_distinctness >= _CONFIG["thresholds"]["subdomain_distinctness"]:
            tags.append("high_subdomain_churn")
        if txt_null_ratio >= _CONFIG["thresholds"]["txt_null_ratio"]:
            tags.append("suspicious_qtype_ratio")
        if burst_concentration_ratio >= _CONFIG["thresholds"]["burst_concentration"] + 1.0:
            tags.append("concentrated_burst")

        top_factors = sorted(contributions, key=contributions.get, reverse=True)[:2]
        severity = _severity_from_score(weighted_score)

        evidence = {
            "src_ip": entity_ip,
            "target_domain": sld,
            "window_seconds": window_seconds,
            "tags": tags,
            "raw_features": {
                "query_count": query_count,
                "query_count_burst_window": query_count_burst,
                "distinct_subdomains": distinct_sub_count,
                "txt_null_count": txt_null_count,
                "burst_concentration_ratio": round(burst_concentration_ratio, 3),
                "subdomain_distinctness": round(subdomain_distinctness, 3),
                "txt_null_ratio": round(txt_null_ratio, 3),
            },
            "normalized_features": normalized,
            "weights": weights,
            "weighted_contributions": contributions,
            "top_contributing_factors": top_factors,
            "heuristic_score": round(weighted_score, 4),
            "dampened": dampened,
        }

        reason = (
            f"Stateful DNS Tunneling (heuristic_score={weighted_score:.2f}, "
            f"severity={severity}): {query_count} queries for {sld} from {entity_ip} "
            f"in {window_seconds}s (distinct subdomains: {distinct_sub_count}, "
            f"TXT/NULL queries: {txt_null_count})"
        )
        if dampened:
            reason += " [score dampened: allowlisted domain]"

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

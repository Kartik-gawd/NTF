"""ICMP Reconnaissance detection rule (icmp_recon).

Detects ping sweeps, traceroute-style mapping, and ICMP-based host
discovery / OS-fingerprinting probes, attributed to the *prober*
(see `features.entity_ip`: error responses such as dest-unreachable
arrive from a router with the prober as destination, so they are
counted against the prober, not the router).

Tier 2 weights/threshold are the plan's priors for `ICMPReconRule`:
- target_sweep_breadth (0.35): distinct destinations probed.
- unreachable_ratio (0.25): destination-unreachable responses received
  relative to probes sent.
- ttl_sequence_pattern (0.25): diversity of IP TTL values used by the
  prober's outgoing probes. A normal host sends from one (occasionally
  two) TTL values; traceroute walks TTL 1..N. NOTE: StateManager stores
  only timestamps, so true *ordering* of TTLs cannot be recovered; this
  is a documented approximation (distinct-TTL count) of "TTL sequence".
- type_code_probing (0.15): fraction of probes that are legacy
  diagnostic ICMP types (timestamp/information/address-mask) -- rare,
  recon-flavoured on modern networks.

State keys (plan): `icmp:recon:targets:{src}`, `icmp:recon:unreach:{src}`.
Auxiliary keys: `icmp:recon:sent:{e}`, `icmp:recon:nonstd:{e}`,
`icmp:recon:target_seen:{e}:{dst}`, `icmp:recon:ttl_distinct:{e}`,
`icmp:recon:ttl_seen:{e}:{ttl}`.

Known prior-driven limitation: with the plan's initial threshold
(0.58) an echo-only sweep that draws no unreachable responses and uses
a single TTL tops out at 0.35 and will NOT fire. That is a property of
the uncalibrated priors, to be revisited by offline calibration.
"""

from datetime import datetime, timedelta
from typing import Any, Dict, Optional

from snsa.detection.interface import DetectionRule
from snsa.events.schema import NormalizedEvent
from snsa.detection.findings.models import Finding

from .features import (
    clip as _clip,
    severity_from_score as _severity_from_score,
    load_rule_config as _load_rule_config,
    first_seen_in_window as _first_seen_in_window,
    entity_ip as _entity_ip,
)

_DEFAULT_CONFIG: Dict[str, Any] = {
    "window_seconds": 120,
    "burst_window_seconds": 10,
    "min_samples": 5,
    "weights": {
        "target_sweep_breadth": 0.35,
        "unreachable_ratio": 0.25,
        "ttl_sequence_pattern": 0.25,
        "type_code_probing": 0.15,
    },
    "thresholds": {
        "target_sweep_breadth": 0.5,
        "unreachable_ratio": 0.3,
        "ttl_sequence_pattern": 0.4,
        "type_code_probing": 0.3,
    },
    "score_threshold": 0.58,
    "target_breadth_cap": 30,
    "ttl_distinct_cap": 8,
    "trusted_source_ips": [],
    "allowlist_dampening": 0.30,
}


def _load_config() -> Dict[str, Any]:
    config = _load_rule_config(__file__, "recon_model.json", _DEFAULT_CONFIG)
    config["trusted_ip_set"] = set(config.get("trusted_source_ips", []))
    return config


_CONFIG: Dict[str, Any] = _load_config()


class ICMPReconRule(DetectionRule):
    """Detect ICMP sweeps / traceroute mapping / type-code probing."""

    rule_id = "icmp_recon"
    enabled = True

    def __init__(
        self,
        window_seconds: Optional[int] = None,
        score_threshold: Optional[float] = None,
    ):
        self._window_override = window_seconds
        self._score_threshold_override = score_threshold

    def evaluate(
        self, event: NormalizedEvent, features: Dict[str, Any]
    ) -> Optional[Finding]:
        if event.protocol != "ICMP":
            return None

        is_probe = (
            event.event_type == "echo_request"
            or (
                event.event_type == "other"
                and features.get("is_legacy_diagnostic_type", False)
                and not features.get("is_response", False)
            )
        )
        is_unreach = event.event_type == "dest_unreachable"
        if not (is_probe or is_unreach):
            return None

        entity = _entity_ip(event, features)
        ts = event.timestamp
        window_seconds = (self._window_override if self._window_override is not None else _CONFIG["window_seconds"])
        score_threshold = (self._score_threshold_override if self._score_threshold_override is not None else _CONFIG["score_threshold"])
        weights = _CONFIG["weights"]
        thresholds = _CONFIG["thresholds"]

        sent_key = f"icmp:recon:sent:{entity}"
        targets_key = f"icmp:recon:targets:{entity}"
        unreach_key = f"icmp:recon:unreach:{entity}"
        nonstd_key = f"icmp:recon:nonstd:{entity}"
        ttl_distinct_key = f"icmp:recon:ttl_distinct:{entity}"

        if is_probe:
            dst_ip = event.dst_ip or "unknown"
            ttl = features.get("ttl", 0)
            target_seen_key = f"icmp:recon:target_seen:{entity}:{dst_ip}"
            ttl_seen_key = f"icmp:recon:ttl_seen:{entity}:{ttl}"
            if _first_seen_in_window(self.state, target_seen_key, ts, window_seconds):
                self.state.record(targets_key, ts)
            self.state.record(target_seen_key, ts)
            if _first_seen_in_window(self.state, ttl_seen_key, ts, window_seconds):
                self.state.record(ttl_distinct_key, ts)
            self.state.record(ttl_seen_key, ts)
            if features.get("is_legacy_diagnostic_type", False):
                self.state.record(nonstd_key, ts)
            self.state.record(sent_key, ts)
        else:
            self.state.record(unreach_key, ts)

        sent = self.state.count_recent(sent_key, ts, window_seconds=window_seconds)
        if sent < _CONFIG["min_samples"]:
            return None
        distinct_targets = self.state.count_recent(targets_key, ts, window_seconds=window_seconds)
        unreach = self.state.count_recent(unreach_key, ts, window_seconds=window_seconds)
        nonstd = self.state.count_recent(nonstd_key, ts, window_seconds=window_seconds)
        distinct_ttls = self.state.count_recent(ttl_distinct_key, ts, window_seconds=window_seconds)

        unreachable_ratio = unreach / max(sent, 1)
        nonstd_ratio = nonstd / max(sent, 1)
        ttl_cap = _CONFIG["ttl_distinct_cap"]
        normalized = {
            "target_sweep_breadth": _clip(distinct_targets / _CONFIG["target_breadth_cap"]),
            "unreachable_ratio": _clip(unreachable_ratio),
            "ttl_sequence_pattern": _clip((distinct_ttls - 1) / max(ttl_cap - 1, 1)),
            "type_code_probing": _clip(nonstd_ratio),
        }
        contributions = {
            k: round(weights.get(k, 0.0) * v, 4) for k, v in normalized.items()
        }
        weighted_score = sum(contributions.values())

        trusted = entity in _CONFIG["trusted_ip_set"]
        if trusted:
            weighted_score *= _CONFIG["allowlist_dampening"]
        if weighted_score < score_threshold:
            return None

        tags = []
        for name, tag in (
            ("target_sweep_breadth", "host_sweep"),
            ("unreachable_ratio", "high_unreachable_ratio"),
            ("ttl_sequence_pattern", "ttl_walk_traceroute_like"),
            ("type_code_probing", "legacy_icmp_type_probing"),
        ):
            if normalized[name] >= thresholds[name]:
                tags.append(tag)

        top_factors = sorted(contributions, key=contributions.get, reverse=True)[:3]
        severity = _severity_from_score(weighted_score)
        evidence: Dict[str, Any] = {
            "src_ip": entity,
            "window_seconds": window_seconds,
            "tags": tags,
            "raw_features": {
                "probes_sent": sent,
                "distinct_targets": distinct_targets,
                "unreachable_responses": unreach,
                "distinct_ttl_values": distinct_ttls,
                "legacy_type_probes": nonstd,
                "unreachable_ratio": round(unreachable_ratio, 3),
            },
            "normalized_features": normalized,
            "weights": weights,
            "weighted_contributions": contributions,
            "top_contributing_factors": top_factors,
            "heuristic_score": round(weighted_score, 4),
            "dampened": trusted,
        }
        reason = (
            f"ICMP reconnaissance (heuristic_score={weighted_score:.2f}, "
            f"severity={severity}): {sent} probes from {entity} to "
            f"{distinct_targets} targets in {window_seconds}s"
        )
        if trusted:
            reason += " [score dampened: trusted source IP]"
        return Finding(
            rule_id=self.rule_id,
            timestamp=datetime.utcnow(),
            window_start=ts - timedelta(seconds=window_seconds),
            window_end=ts,
            protocol="ICMP",
            severity=severity,
            reason=reason,
            evidence=evidence,
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
            entity_ip=entity,
            heuristic_score=round(weighted_score, 3),
        )

"""ICMP Redirect detection rule (icmp_redirect).

Detects unauthorized ICMP Type 5 route-injection attempts. Redirects
are rare on healthy networks (and often disabled), so even a single
one from an unrecognized origin is evidence; repeated or diverse
redirects, and redirects that point victims at the sender itself, are
stronger evidence of a MITM attempt.

Tier 1 (fixed, never learned): Type 5 semantics, and the
administrator-supplied `trusted_gateway_ips` allowlist (an operational
fact about the network, not a learned parameter -- empty by default,
which means *every* redirect counts as non-router-origin until an
operator lists their real gateways).

Tier 2 weights/threshold are the plan's priors for `ICMPRedirectRule`:
- redirect_frequency (0.40): redirects from this source in the window.
- non_router_origin (0.30): 1.0 if the source is not a trusted gateway.
- target_diversity (0.20): distinct original destinations redirected.
- redirect_to_origin (0.10): fraction of redirects whose new gateway
  is the sender itself (classic attacker-as-gateway MITM).

State key (plan): `icmp:redir:{src}`. Auxiliary keys:
`icmp:redir:targets:{src}` / `icmp:redir:target_seen:{src}:{target}`
for distinct targets and `icmp:redir:self:{src}` for self-redirects.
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
)

_DEFAULT_CONFIG: Dict[str, Any] = {
    "window_seconds": 120,
    "burst_window_seconds": 10,
    "min_samples": 1,
    "weights": {
        "redirect_frequency": 0.40,
        "non_router_origin": 0.30,
        "target_diversity": 0.20,
        "redirect_to_origin": 0.10,
    },
    "thresholds": {"redirect_frequency": 0.5, "target_diversity": 0.5},
    "score_threshold": 0.42,
    "redirect_frequency_cap": 4,
    "target_diversity_cap": 4,
    "trusted_gateway_ips": [],
}


def _load_config() -> Dict[str, Any]:
    config = _load_rule_config(__file__, "redirect_model.json", _DEFAULT_CONFIG)
    config["trusted_gateway_set"] = set(config.get("trusted_gateway_ips", []))
    return config


_CONFIG: Dict[str, Any] = _load_config()


class ICMPRedirectRule(DetectionRule):
    """Detect unauthorized ICMP redirect (Type 5) route injection."""

    rule_id = "icmp_redirect"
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
        if features.get("type") != 5:  # Tier 1: Type 5 validation
            return None

        src_ip = event.src_ip or "unknown"
        ts = event.timestamp
        window_seconds = (self._window_override if self._window_override is not None else _CONFIG["window_seconds"])
        score_threshold = (self._score_threshold_override if self._score_threshold_override is not None else _CONFIG["score_threshold"])
        weights = _CONFIG["weights"]
        thresholds = _CONFIG["thresholds"]

        redirect_gw = features.get("redirect_gw")
        target = features.get("embedded_dst_ip") or "unknown"

        redir_key = f"icmp:redir:{src_ip}"
        targets_key = f"icmp:redir:targets:{src_ip}"
        target_seen_key = f"icmp:redir:target_seen:{src_ip}:{target}"
        self_key = f"icmp:redir:self:{src_ip}"

        if _first_seen_in_window(self.state, target_seen_key, ts, window_seconds):
            self.state.record(targets_key, ts)
        self.state.record(target_seen_key, ts)
        redirect_to_origin_now = redirect_gw is not None and redirect_gw == src_ip
        if redirect_to_origin_now:
            self.state.record(self_key, ts)
        self.state.record(redir_key, ts)

        count = self.state.count_recent(redir_key, ts, window_seconds=window_seconds)
        if count < _CONFIG["min_samples"]:
            return None
        distinct_targets = self.state.count_recent(targets_key, ts, window_seconds=window_seconds)
        self_count = self.state.count_recent(self_key, ts, window_seconds=window_seconds)

        trusted_gateway = src_ip in _CONFIG["trusted_gateway_set"]
        normalized = {
            "redirect_frequency": _clip(count / _CONFIG["redirect_frequency_cap"]),
            "non_router_origin": 0.0 if trusted_gateway else 1.0,
            "target_diversity": _clip(distinct_targets / _CONFIG["target_diversity_cap"]),
            "redirect_to_origin": _clip(self_count / max(count, 1)),
        }
        contributions = {
            k: round(weights.get(k, 0.0) * v, 4) for k, v in normalized.items()
        }
        weighted_score = sum(contributions.values())
        if weighted_score < score_threshold:
            return None

        tags = []
        if not trusted_gateway:
            tags.append("non_router_origin")
        if normalized["redirect_frequency"] >= thresholds["redirect_frequency"]:
            tags.append("repeated_redirects")
        if normalized["target_diversity"] >= thresholds["target_diversity"]:
            tags.append("diverse_redirect_targets")
        if self_count > 0:
            tags.append("redirect_to_sender")

        top_factors = sorted(contributions, key=contributions.get, reverse=True)[:3]
        severity = _severity_from_score(weighted_score)
        evidence: Dict[str, Any] = {
            "src_ip": src_ip,
            "redirect_gw": redirect_gw,
            "latest_redirected_target": target,
            "window_seconds": window_seconds,
            "tags": tags,
            "raw_features": {
                "redirect_count": count,
                "distinct_targets": distinct_targets,
                "redirect_to_origin_count": self_count,
                "trusted_gateway": trusted_gateway,
            },
            "normalized_features": normalized,
            "weights": weights,
            "weighted_contributions": contributions,
            "top_contributing_factors": top_factors,
            "heuristic_score": round(weighted_score, 4),
        }
        reason = (
            f"Unauthorized ICMP redirect (heuristic_score={weighted_score:.2f}, "
            f"severity={severity}): {count} redirect(s) from {src_ip} in "
            f"{window_seconds}s to gateway {redirect_gw}"
        )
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
            entity_ip=src_ip,
            heuristic_score=round(weighted_score, 3),
        )

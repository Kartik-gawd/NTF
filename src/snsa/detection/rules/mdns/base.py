"""Shared scoring/Finding machinery for the five mDNS rules.

Runtime is deterministic: a rule computes normalised features in [0,1], takes
the weighted sum with calibrated weights, applies the allowlist dampener, and
compares to a calibrated threshold.  No inference of any kind.

Engine contract (``snsa/detection/engine.py``): the engine calls
``rule.set_state(engine.state)`` at ``add_rule``.  That is the engine's
timestamp-only ``StateManager``; it is kept as ``self.state`` (base-class
behaviour).  The richer relational mDNS state is a separate ``MDNSState``
(``self.mdns_state``) shared by the five rules and kept in sync with the
engine's lifecycle via ``sync_engine_state``.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Union

from snsa.detection.findings.models import Finding
from snsa.detection.interface import DetectionRule
from snsa.features.mdns_features import MDNSFeatureExtractor

from .constants import PROTOCOL, is_mdns_protocol, severity_from_score
from .model import get_model
from .state import MDNSState, Observation
from .util import shift_ts, to_epoch, utcnow

_EXTRACTOR = MDNSFeatureExtractor()
_SHARED_STATE = MDNSState(get_model())   # eager, like the model (no lazy race)


def get_shared_state() -> MDNSState:
    return _SHARED_STATE


def get_mdns_features(event: Any, features: Any) -> Dict[str, Any]:
    """Return the mDNS feature mapping, computing it when the pipeline did not
    already supply it (mirrors the DGA rule's fallbacks)."""
    if isinstance(features, dict) and "mdns_is_response" in features:
        return features
    fx = _EXTRACTOR.extract(event)
    if isinstance(features, dict):
        try:
            features.update(fx)
            return features
        except TypeError:
            pass
    return fx


@dataclass
class Candidate:
    normalized: Dict[str, float]
    raw: Dict[str, Any]
    entity_ip: str
    cooldown_key: str
    service_instance: Optional[str] = None
    tags: List[str] = field(default_factory=list)
    allowlisted: bool = False
    context: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ScoredCandidate:
    rule_id: str
    candidate: Candidate
    weights: Dict[str, float]
    contributions: Dict[str, float]
    pre_dampening_score: float
    weighted_score: float
    dampening: Optional[float]


class MDNSRuleBase(DetectionRule):
    rule_id = ""
    enabled = True
    reason_prefix = "mDNS anomaly"

    def __init__(self, model: Optional[Dict[str, Any]] = None,
                 mdns_state: Optional[MDNSState] = None):
        self._model = model
        if mdns_state is not None:
            self._mdns_state = mdns_state
        elif model is not None:
            self._mdns_state = MDNSState(model)
        else:
            self._mdns_state = get_shared_state()
        sec = self.section
        self._trusted_ips = frozenset(sec.get("trusted_source_ips", []))
        self._trusted_suffixes = tuple(s.lower() for s in sec.get("trusted_instance_suffixes", []))

    # -- engine integration -------------------------------------------------
    def set_state(self, state: Any) -> None:
        """Engine hook; ``self.state`` stays the engine's StateManager."""
        super().set_state(state)

    # -- accessors ----------------------------------------------------------
    @property
    def model(self) -> Dict[str, Any]:
        return self._model if self._model is not None else get_model()

    @property
    def mdns_state(self) -> MDNSState:
        return self._mdns_state

    @property
    def section(self) -> Dict[str, Any]:
        return self.model["rules"][self.rule_id]

    @property
    def window(self) -> float:
        return float(self.section["window_seconds"])

    @property
    def burst_window(self) -> float:
        return float(self.section["burst_window_seconds"])

    # -- to be implemented ----------------------------------------------------
    def candidates(self, event: Any, fx: Dict[str, Any], obs: Observation) -> List[Candidate]:
        raise NotImplementedError

    # -- scoring ----------------------------------------------------------
    def score(self, event: Any, features: Any) -> Optional[ScoredCandidate]:
        """Best candidate for this event with its weighted score, *before* the
        threshold/cooldown gate.  This is also the offline-calibration hook."""
        if not is_mdns_protocol(event.protocol):
            return None
        fx = get_mdns_features(event, features)
        engine_state = getattr(self, "_state", None)   # set by DetectionEngine.add_rule
        if engine_state is not None and isinstance(event.timestamp, datetime):
            self._mdns_state.sync_engine_state(engine_state, event.timestamp)
        obs = self._mdns_state.observe(event, fx)   # idempotent per event
        sec = self.section
        weights = sec["weights"]
        damp = sec["allowlist_dampening"]
        best: Optional[ScoredCandidate] = None
        for cand in self.candidates(event, fx, obs):
            contributions = {k: round(weights.get(k, 0.0) * v, 4)
                             for k, v in cand.normalized.items()}
            pre = sum(contributions.values())
            final = pre * damp if cand.allowlisted else pre
            if best is None or final > best.weighted_score:
                best = ScoredCandidate(self.rule_id, cand, dict(weights), contributions,
                                       pre, final, damp if cand.allowlisted else None)
        return best

    def evaluate(self, event: Any, features: Dict[str, Any]) -> Optional[Union[Finding, List[Finding]]]:
        sc = self.score(event, features)
        if sc is None:
            return None
        sec = self.section
        if sc.weighted_score < sec["score_threshold"]:
            return None
        ts = to_epoch(event.timestamp)
        if not self._mdns_state.may_emit(self.rule_id, sc.candidate.cooldown_key, ts,
                                         float(sec["finding_cooldown_seconds"])):
            return None
        return self._finding(event, sc)

    # -- finding ------------------------------------------------------------
    def _finding(self, event: Any, sc: ScoredCandidate) -> Finding:
        c = sc.candidate
        severity = severity_from_score(sc.weighted_score)
        top = sorted(sc.contributions, key=sc.contributions.get, reverse=True)[:3]
        evidence: Dict[str, Any] = {
            "entity": {"announcer_ip": c.entity_ip, "service_instance": c.service_instance},
            "tags": c.tags,
            "raw_features": c.raw,
            "normalized_features": c.normalized,
            "weights": sc.weights,
            "weighted_contributions": sc.contributions,
            "top_contributing_factors": top,
            "context": c.context,
            "score_threshold": self.section["score_threshold"],
            "heuristic_score": round(sc.weighted_score, 4),
            "allowlisted": c.allowlisted,
            "allowlist_dampening_applied": sc.dampening,
        }
        target = c.service_instance or c.entity_ip
        reason = (f"{self.reason_prefix} (heuristic_score={sc.weighted_score:.2f}, "
                  f"severity={severity}): top factors {', '.join(top)} for {target}")
        if c.allowlisted:
            reason += " [score dampened: matched allowlist]"
        return Finding(
            rule_id=self.rule_id,
            timestamp=utcnow(),            # same convention as the DNS rules
            window_start=shift_ts(event.timestamp, -self.window),
            window_end=event.timestamp,
            protocol=PROTOCOL,
            severity=severity,
            reason=reason,
            evidence=evidence,
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
            entity_ip=c.entity_ip,
            # Uncalibrated heuristic, not a probability (see Finding docstring);
            # `confidence` stays None until this rule is calibrated.
            heuristic_score=round(sc.weighted_score, 3),
        )

    # -- shared helpers -----------------------------------------------------
    def _is_trusted(self, ip: str, name: Optional[str] = None) -> bool:
        if ip in self._trusted_ips:
            return True
        return bool(name and self._trusted_suffixes and name.lower().endswith(self._trusted_suffixes))


def conflict_strength(co: Any, table: Dict[str, float], identical_factor: float, window: float,
                      flip_bonus: float = 0.0, flip_bonus_max: float = 0.0) -> float:
    """Strength of an ownership conflict: is another source's record for this
    subject still live, how established is it, and is the new claim the same
    mapping (reflection/proxy) or a different one?"""
    if not co.owner_live:
        return 0.0
    if co.claimant_is_known_owner:
        # The first-established identity re-asserting its own record is the
        # victim side of a conflict, never the offender (attribution rule).
        return 0.0
    key = ("established" if co.owner_established else "fresh") + \
          ("_recent" if co.owner_recent(window) else "_silent")
    s = table[key]
    if co.identical_rdata:
        s *= identical_factor
    if s > 0:
        # the first ownership change IS the conflict; only repeated alternation adds more
        s += min(flip_bonus_max, flip_bonus * max(0, co.owner_flips(window) - 1))
    return min(1.0, s)

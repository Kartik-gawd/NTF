"""Offline-calibration and model-loading interfaces for mDNS.

Models are exported as one ``<rule_id>_model.json`` per rule plus
``mdns_state_model.json`` under ``helper function/`` (plan s6 M5, repo
convention).  ``calibration_metadata`` ({benign_findings, malicious_findings,
target_fpr}) is written into each rule file like the DNS models.

This module holds *interfaces and deterministic utilities only*.  The fitting
itself (regularised logistic fit of weights, grid search of Tier 3 horizons)
runs offline in the replay harness and is not part of runtime detection.

Parameter tiers (plan s2):
  Tier 1  protocol semantics / wire invariants   -> constants.py, never in JSON
  Tier 2  weights, thresholds, strength tables   -> calibrated
  Tier 3  windows, caps, min_samples, baselines  -> calibrated only if the data
                                                    supports it (see Tier3Support)
"""

import json
import math
import os
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence

from snsa.features.mdns_features import MDNSFeatureExtractor

from .constants import RULE_FEATURES
from .model import (DEFAULT_MODEL, MDNSModelError, STATE_FILENAME, get_model, load_model,
                    rule_filename, validate_model)
from .state import MDNSState
from .util import deep_merge, to_epoch

__all__ = ["tunable_parameters", "derive_threshold", "project_to_simplex",
           "build_model", "dump_model", "write_default_models", "load_model",
           "replay_samples", "ReplaySample",
           "Tier3Support", "tier3_update_allowed", "TIER1_FIXED"]

TIER1_FIXED = (
    "UDP port 5353; groups 224.0.0.251 / ff02::fb; meta-query name",
    "TTL=0 is a goodbye / cache-flush (RFC 6762 s10.1)",
    "1 s minimum interval between multicasts of a unique record (RFC 6762 s6)",
    "severity cutoffs Low<0.46<=Medium<0.73<=High<0.91<=Critical",
    "per-rule feature names (only their weights are calibratable)",
    "service-instance identity = full case-folded instance name, independent of IP",
)

_T3_SUFFIXES = ("_cap", "_cap_ratio", "_seconds")
_T3_NAMES = {"min_samples", "reannounce_baseline", "fanout_baseline", "ttl_min_ratio",
             "txt_min_len", "randomness_min_len", "novelty_min_service_types",
             "established_min_count", "max_subjects", "max_sources", "max_events_per_source"}
_SKIP_KEYS = {"calibration_metadata"}


def _flatten(prefix: str, d: Dict[str, Any], out: Dict[str, Any]) -> None:
    for k, v in d.items():
        if k in _SKIP_KEYS:
            continue
        path = f"{prefix}.{k}" if prefix else k
        if isinstance(v, dict):
            _flatten(path, v, out)
        elif isinstance(v, (int, float)) and not isinstance(v, bool):
            out[path] = v


def tunable_parameters(model: Optional[Dict[str, Any]] = None) -> Dict[str, Dict[str, Any]]:
    """Dotted-path -> current value, split into tier2 / tier3.  Lists (trusted
    IPs, reference tables, regexes) are administrative policy, not tunable."""
    model = model or get_model()
    flat: Dict[str, Any] = {}
    _flatten("", model, flat)
    tier2: Dict[str, Any] = {}
    tier3: Dict[str, Any] = {}
    for path, val in flat.items():
        leaf = path.rsplit(".", 1)[-1]
        if path.startswith("state.") or leaf in _T3_NAMES or leaf.endswith(_T3_SUFFIXES):
            tier3[path] = val
        else:
            tier2[path] = val
    return {"tier2": tier2, "tier3": tier3}


@dataclass
class Tier3Support:
    """Data-sufficiency evidence required before Tier 3 parameters are
    re-fitted.  Defaults are conservative *policy placeholders*."""
    benign_captures: int = 0
    benign_hours: float = 0.0
    attack_families: int = 0
    min_benign_captures: int = 20
    min_benign_hours: float = 24.0
    min_attack_families: int = 2


def tier3_update_allowed(s: Tier3Support) -> bool:
    return (s.benign_captures >= s.min_benign_captures
            and s.benign_hours >= s.min_benign_hours
            and s.attack_families >= s.min_attack_families)


def derive_threshold(benign_scores: Sequence[float], fpr_target: float = 0.05) -> float:
    """Plan s3.3: tau = F_benign^-1(1 - FPR_target).

    Rules fire on ``score >= tau``; to guarantee the empirical FPR is <=
    target even with ties, tau is the smallest float strictly above the
    (1-FPR) quantile value.
    """
    if not benign_scores:
        raise ValueError("benign_scores is empty")
    if not 0.0 <= fpr_target < 1.0:
        raise ValueError("fpr_target must be in [0, 1)")
    xs = sorted(benign_scores)
    idx = min(len(xs) - 1, max(0, math.ceil((1.0 - fpr_target) * len(xs)) - 1))
    return min(1.0, math.nextafter(xs[idx], math.inf))


def project_to_simplex(weights: Dict[str, float]) -> Dict[str, float]:
    """Euclidean projection onto {w >= 0, sum w = 1} (plan s3.2 constraints),
    for post-processing an optimiser's output."""
    keys = list(weights)
    v = [float(weights[k]) for k in keys]
    n = len(v)
    u = sorted(v, reverse=True)
    css, rho, theta = 0.0, 0, 0.0
    for i, ui in enumerate(u, 1):
        css += ui
        t = (css - 1.0) / i
        if ui - t > 0:
            rho, theta = i, t
    out = [max(x - theta, 0.0) for x in v]
    s = sum(out)
    out = [x / s for x in out] if s > 0 else [1.0 / n] * n
    return dict(zip(keys, out))


def build_model(overrides: Optional[Dict[str, Any]] = None,
                base: Optional[Dict[str, Any]] = None,
                metadata: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Defaults/base deep-merged with calibrated overrides, validated.

    *metadata* (e.g. ``{"benign_findings": N, "malicious_findings": M,
    "target_fpr": 0.05}``) is attached to every rule as ``calibration_metadata``.
    """
    model = deep_merge(json.loads(json.dumps(base or DEFAULT_MODEL)), overrides or {})
    if metadata:
        for rule in model["rules"].values():
            rule["calibration_metadata"] = dict(metadata)
    validate_model(model)
    return model


def dump_model(model: Dict[str, Any], directory: str) -> List[str]:
    """Write ``mdns_state_model.json`` + one ``<rule_id>_model.json`` per rule."""
    validate_model(model)
    os.makedirs(directory, exist_ok=True)
    written = []
    parts = [(STATE_FILENAME, model["state"])] + [
        (rule_filename(rid), sec) for rid, sec in model["rules"].items()]
    for name, obj in parts:
        path = os.path.join(directory, name)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, indent=2, sort_keys=True)
            fh.write("\n")
        written.append(path)
    return written


def write_default_models(directory: str) -> List[str]:
    """(Re)generate the prior model files shipped in ``helper function/``."""
    return dump_model(json.loads(json.dumps(DEFAULT_MODEL)), directory)


@dataclass
class ReplaySample:
    rule_id: str
    timestamp: float
    entity_ip: str
    service_instance: Optional[str]
    normalized: Dict[str, float]
    pre_dampening_score: float
    weighted_score: float
    allowlisted: bool
    tags: List[str] = field(default_factory=list)


def replay_samples(events: Iterable[Any], *, model: Optional[Dict[str, Any]] = None,
                   rule_ids: Optional[Iterable[str]] = None) -> List[ReplaySample]:
    """Run events (in capture order) through the PRODUCTION extractor, state
    and rules with a fresh state, recording every candidate's normalised
    feature vector *before* any threshold/cooldown.  This is the feature
    matrix the offline fitter consumes (runtime-code parity, plan s1)."""
    from . import get_mdns_rules
    model = model or get_model()
    state = MDNSState(model)
    wanted = set(rule_ids) if rule_ids else None
    rules = [r for r in get_mdns_rules(model=model, state=state)
             if wanted is None or r.rule_id in wanted]
    ex = MDNSFeatureExtractor()
    out: List[ReplaySample] = []
    for ev in events:
        fx = ex.extract(ev)
        for rule in rules:
            sc = rule.score(ev, fx)
            if sc is None:
                continue
            c = sc.candidate
            out.append(ReplaySample(rule.rule_id, to_epoch(ev.timestamp), c.entity_ip,
                                    c.service_instance, dict(c.normalized),
                                    sc.pre_dampening_score, sc.weighted_score,
                                    c.allowlisted, list(c.tags)))
    return out

"""mDNS model configuration: defaults, per-rule JSON loading, validation.

Layout follows the repo convention (see ``dns/features.py::load_rule_config``):
one ``<rule_id>_model.json`` per rule under ``helper function/``, each with
top-level ``window_seconds``, ``burst_window_seconds``, ``weights``,
``score_threshold``, ``allowlist_dampening`` and ``trusted_source_ips``,
deep-merged over the defaults below.  Shared, non-rule tracking parameters
(retention, identity horizon, reflector allowlist) live in
``mdns_state_model.json``.

Like the DNS loader, a missing or unparsable file raises -- there is no silent
fallback to defaults.  Every numeric value that is not Tier 1 is an initial
engineering prior (plan s5) to be replaced by offline calibration.
"""

import json
import math
import os
from typing import Any, Dict, Optional

from .constants import (
    RULE_CACHE_POISONING, RULE_FEATURES, RULE_FLOOD, RULE_RECON,
    RULE_SERVICE_ANOMALY, RULE_SPOOFING,
)
from .util import deep_merge

try:  # one exception type for all rule-config failures when running in the repo
    from snsa.detection.rules.dns.features import ConfigValidationError as _Base
except ImportError:  # pragma: no cover - DNS package absent
    _Base = ValueError

MODEL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "helper function")
STATE_FILENAME = "mdns_state_model.json"
_WEIGHT_TOL = 0.01   # same tolerance as the DNS loader


def rule_filename(rule_id: str) -> str:
    return f"{rule_id}_model.json"


class MDNSModelError(_Base):
    """Raised when a model file/dict violates the mDNS model contract."""


_CONFLICT_STRENGTHS = {
    "established_recent": 1.0, "established_silent": 0.7,
    "fresh_recent": 0.6, "fresh_silent": 0.4,
}


def _common(weights: Dict[str, float], threshold: float) -> Dict[str, Any]:
    return {
        "window_seconds": 120, "burst_window_seconds": 15,
        "weights": weights, "score_threshold": threshold,
        "allowlist_dampening": 0.25, "trusted_source_ips": [],
        "finding_cooldown_seconds": 10.0,
    }


DEFAULT_MODEL: Dict[str, Any] = {
    # Shared tracking parameters (Tier 3: environmental / retention).
    "state": {
        "retention_window_seconds": 300.0,
        "flush_retention_seconds": 60.0,
        "identity_ttl_seconds": 3600.0,
        "max_ttl_horizon_seconds": 86400.0,
        "established_age_seconds": 30.0,
        "established_min_count": 5,
        "solicit_window_seconds": 5.0,
        "query_match_window_seconds": 10.0,
        "prune_interval_seconds": 30.0,
        "max_subjects": 20000,
        "max_sources": 10000,
        "max_events_per_source": 4096,
        # Claimant identity for ownership/conflict logic: "mac" = L2 source MAC
        # when the capture has one (so one NIC's IPv4 and IPv6 addresses are one
        # claimant), falling back to the IP; "ip" = always the IP.
        "claimant_identity": "mac",
        # Same-NIC IPv4+IPv6 copies of one message arrive within ms; collapse them.
        "sibling_dedupe_seconds": 0.25,
        # An incumbent identity is only replaced after this much silence.
        "incumbent_handover_seconds": 300.0,
        # Administrative policy: relays/gateways that legitimately re-emit
        # other hosts' announcements.  Their claims are not tracked.
        "trusted_reflectors": [],
    },
    "rules": {
        RULE_SPOOFING: {
            **_common({
                "service_instance_conflict": 0.35, "rapid_reannouncement_rate": 0.25,
                "ip_divergence_for_known_svc": 0.25, "goodbye_cache_flush_abuse": 0.15,
            }, 0.48),
            "trusted_instance_suffixes": [],
            "flush_claim_window_seconds": 10.0,
            "conflict_strengths": dict(_CONFLICT_STRENGTHS),
            "identical_rdata_factor": 0.25,
            "flip_bonus": 0.1, "flip_bonus_max": 0.3,
            "divergence_strengths": {
                "addr_disjoint_live": 1.0, "addr_disjoint_idle": 0.7,
                "target_changed_live": 0.5, "target_changed_idle": 0.35,
            },
            "reannounce_baseline": 3, "reannounce_cap": 30, "flap_cap": 5,
            "third_party_goodbye": {"established": 1.0, "fresh": 0.7},
        },
        RULE_RECON: {
            **_common({
                "meta_service_query_volume": 0.35, "service_type_sweep_breadth": 0.30,
                "ptr_enumeration_rate": 0.20, "burst_clustering": 0.15,
            }, 0.59),
            "min_samples": 5, "meta_cap": 10, "breadth_cap": 15, "ptr_names_cap": 30,
        },
        RULE_CACHE_POISONING: {
            **_common({
                "duplicate_a_record_conflict": 0.35, "ttl_override_escalation": 0.25,
                "flush_then_claim_latency": 0.25, "unsolicited_unicast_answer": 0.15,
            }, 0.51),
            "flush_claim_window_seconds": 10.0,
            "conflict_strengths": dict(_CONFLICT_STRENGTHS),
            "identical_rdata_factor": 0.0,
            "ttl_min_ratio": 2.0, "ttl_cap_ratio": 32.0,
        },
        RULE_FLOOD: {
            **_common({
                "packet_rate_volume": 0.35, "announcement_burst_rate": 0.30,
                "response_amplification_ratio": 0.20, "unique_names_announced": 0.15,
            }, 0.63),
            "min_samples": 20, "volume_cap": 400, "announce_burst_cap": 60,
            "amplification_cap_ratio": 10.0, "names_cap": 100,
        },
        RULE_SERVICE_ANOMALY: {
            **_common({
                "unusual_service_signature": 0.35, "sensitive_port_advertisement": 0.25,
                "txt_attribute_entropy": 0.25, "instance_randomness": 0.15,
            }, 0.53),
            "trusted_instance_suffixes": [],
            "mismatch_strength": 0.8, "novel_type_strength": 0.5,
            "novelty_warmup_seconds": 120.0, "novelty_min_service_types": 5,
            "fanout_baseline": 8, "fanout_cap": 20,
            "sensitive_strengths": {"type_and_port": 1.0, "type_only": 0.8, "port_only": 0.6},
            "txt_min_len": 16, "txt_entropy_lo": 3.5, "txt_entropy_hi": 5.5,
            "randomness_min_len": 8, "rand_entropy_lo": 2.5, "rand_entropy_hi": 3.5,
            "hexlike_strength": 0.8,
            # Reference data / policy lists (NOT learned).
            "service_ports": {
                "_ssh._tcp": [22], "_sftp-ssh._tcp": [22], "_telnet._tcp": [23],
                "_ftp._tcp": [21], "_smb._tcp": [445], "_afpovertcp._tcp": [548],
                "_rfb._tcp": [5900], "_nfs._tcp": [2049], "_ipp._tcp": [631],
                "_ipps._tcp": [631], "_printer._tcp": [515],
                "_pdl-datastream._tcp": [9100], "_airplay._tcp": [7000],
            },
            "sensitive_service_types": [
                "_ssh._tcp", "_sftp-ssh._tcp", "_telnet._tcp", "_rfb._tcp",
                "_ftp._tcp", "_smb._tcp",
            ],
            "sensitive_ports": [21, 22, 23, 139, 445, 1080, 3128, 3389, 5900, 5985, 5986],
            "benign_instance_regexes": [
                "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
                "^([0-9a-f]{2}:){5}[0-9a-f]{2}@",
                "^[0-9a-f]{12}@",                    # AirPlay/RAOP: <12-hex MAC>@<name>
                "^itunes_ctrl_[0-9a-f]{16}$",        # iTunes/Music remote (_dacp._tcp)
            ],
        },
    },
}


def validate_model(model: Dict[str, Any]) -> None:
    st = model.get("state")
    rules = model.get("rules")
    if not isinstance(st, dict) or not isinstance(rules, dict):
        raise MDNSModelError("model needs 'state' and 'rules' sections")
    for k in ("retention_window_seconds", "flush_retention_seconds", "identity_ttl_seconds",
              "solicit_window_seconds", "query_match_window_seconds", "prune_interval_seconds",
              "established_age_seconds", "incumbent_handover_seconds"):
        if not isinstance(st.get(k), (int, float)) or st[k] <= 0:
            raise MDNSModelError(f"state.{k} must be > 0")
    if st.get("claimant_identity", "mac") not in ("mac", "ip"):
        raise MDNSModelError("state.claimant_identity must be 'mac' or 'ip'")
    if not isinstance(st.get("sibling_dedupe_seconds", 0.25), (int, float)) or st.get("sibling_dedupe_seconds", 0.25) < 0:
        raise MDNSModelError("state.sibling_dedupe_seconds must be >= 0")
    for k in ("max_subjects", "max_sources", "max_events_per_source", "established_min_count"):
        if not isinstance(st.get(k), int) or st[k] < 1:
            raise MDNSModelError(f"state.{k} must be an integer >= 1")
    for rule_id, features in RULE_FEATURES.items():
        r = rules.get(rule_id)
        if not isinstance(r, dict):
            raise MDNSModelError(f"missing rule section {rule_id}")
        w = r.get("weights")
        if not isinstance(w, dict) or set(w) != set(features):
            raise MDNSModelError(f"{rule_id}: weights must have exactly keys {sorted(features)}")
        if any((not isinstance(v, (int, float))) or v < 0 for v in w.values()):
            raise MDNSModelError(f"{rule_id}: weights must be non-negative numbers")
        if not math.isclose(sum(w.values()), 1.0, abs_tol=_WEIGHT_TOL):
            raise MDNSModelError(f"{rule_id}: weights do not sum to 1.0 (sum={sum(w.values())})")
        thr = r.get("score_threshold")
        if not isinstance(thr, (int, float)) or not 0.0 <= thr <= 1.0:
            raise MDNSModelError(f"{rule_id}: score_threshold must be in [0,1]")
        win, burst = r.get("window_seconds"), r.get("burst_window_seconds")
        if not all(isinstance(x, (int, float)) and x > 0 for x in (win, burst)):
            raise MDNSModelError(f"{rule_id}: window_seconds/burst_window_seconds must be > 0")
        if burst >= win:
            raise MDNSModelError(f"{rule_id}: burst_window_seconds must be < window_seconds")
        if win > st["retention_window_seconds"]:
            raise MDNSModelError(f"{rule_id}: window_seconds exceeds state.retention_window_seconds")
        fw = r.get("flush_claim_window_seconds")
        if fw is not None and (not isinstance(fw, (int, float)) or not 0 < fw <= st["flush_retention_seconds"]):
            raise MDNSModelError(f"{rule_id}: flush_claim_window_seconds must be in (0, state.flush_retention_seconds]")
        d = r.get("allowlist_dampening")
        if not isinstance(d, (int, float)) or not 0.0 <= d <= 1.0:
            raise MDNSModelError(f"{rule_id}: allowlist_dampening must be in [0,1]")
        if not isinstance(r.get("trusted_source_ips"), list):
            raise MDNSModelError(f"{rule_id}: trusted_source_ips must be a list")
        for k, v in r.items():
            if (k.endswith("_cap") or k.endswith("_cap_ratio") or k == "min_samples") and \
                    (not isinstance(v, (int, float)) or v <= 0):
                raise MDNSModelError(f"{rule_id}.{k} must be > 0")


def _read(path: str) -> Dict[str, Any]:
    if not os.path.exists(path):
        raise MDNSModelError(f"Configuration file not found: {path}")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except json.JSONDecodeError as exc:
        raise MDNSModelError(f"Invalid JSON in {path}: {exc}") from exc


def load_model(directory: Optional[str] = None,
               defaults: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Load ``mdns_state_model.json`` + the five ``<rule_id>_model.json``
    files from *directory* (default: ``helper function/``), deep-merged over
    *defaults*, then validated.  Missing/corrupt/invalid files raise."""
    base = json.loads(json.dumps(defaults if defaults is not None else DEFAULT_MODEL))
    directory = directory or MODEL_DIR
    model: Dict[str, Any] = {
        "state": deep_merge(base["state"], _read(os.path.join(directory, STATE_FILENAME))),
        "rules": {},
    }
    for rule_id in RULE_FEATURES:
        model["rules"][rule_id] = deep_merge(
            base["rules"][rule_id], _read(os.path.join(directory, rule_filename(rule_id))))
    validate_model(model)
    return model


# Loaded once at import (engine start-up), mirroring dns/dga.py: eager load
# removes the check-then-act race of a lazy singleton.
_MODEL_CACHE: Dict[str, Any] = {}


def get_model() -> Dict[str, Any]:
    return _MODEL_CACHE


def _init_cache() -> None:
    _MODEL_CACHE.update(load_model())


_init_cache()

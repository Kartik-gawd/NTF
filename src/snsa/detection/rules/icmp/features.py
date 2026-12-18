"""Shared pure feature functions for ICMP detection rules.

This module centralizes stateless mathematical, state-window, and
config-loading utilities used by the ICMP detection rules
(tunneling.py, flood.py, redirect.py, recon.py, covert_channel.py).

Both the live runtime engine and any future offline training pipeline
import from this module, guaranteeing feature parity between training
and inference -- the same pattern used by
``snsa/detection/rules/dns/features.py``.

Architectural note -- why this is a SEPARATE module from the DNS one:
Per the multi-protocol calibration plan, each protocol is a fully
decoupled behavioral domain with its own offline calibration pipeline
(dga_model.json vs icmp_model.json, etc.). Several of the functions
below (``clip``, ``deep_merge``, ``severity_from_score``,
``load_rule_config``, ``count_windows``, ``first_seen_in_window``) are
*structurally* identical to their DNS counterparts because they are
generic, protocol-agnostic infrastructure (JSON config loading,
windowed counting against the shared ``StateManager``) -- not because
ICMP logic was copied from DNS. Importing them from
``snsa.detection.rules.dns.features`` would make the ICMP rule
package depend on the DNS rule package, which breaks the "decoupled
per-protocol pipeline" architecture the plan requires (ICMP must
remain installable/calibratable/testable with zero DNS code present).
So ICMP keeps its own copy of this generic infrastructure, exactly as
DNS's copy is not shared with ARP/DHCP/etc. either.

Functions in this module MUST be:
  - Pure: output depends only on inputs, no side effects
  - Stateless: no module-level mutable config singletons (state
    *window* helpers take the StateManager as an explicit parameter)
  - Model-parameterized: if a function needs model/config data, it
    takes it as an explicit parameter

Naming convention: public names (no underscore prefix) since this
module is explicitly designed for cross-module import within the
``icmp`` rules package.
"""

import math
import os
import json
from collections import Counter
from datetime import timedelta
from typing import Any, Dict, List, Tuple

from snsa.events.schema import NormalizedEvent

# =====================================================================
# Config loading (generic infrastructure -- see module docstring)
# =====================================================================


class ConfigValidationError(Exception):
    """Raised when a rule configuration is invalid."""
    pass


def load_rule_config(
    rule_file_path: str, model_filename: str, default_config: Dict[str, Any]
) -> Dict[str, Any]:
    """Loads and validates a JSON model configuration for a rule.

    Validates that:
    1. The JSON file exists and is parsable.
    2. Missing or corrupted configs raise an explicit
       ConfigValidationError (no silent fallback).
    3. The weights defined in the config sum to ~1.0.
    """
    config_path = os.path.join(
        os.path.dirname(rule_file_path), "helper function", model_filename
    )

    if not os.path.exists(config_path):
        raise ConfigValidationError(f"Configuration file not found: {config_path}")

    try:
        with open(config_path, "r", encoding="utf-8") as f:
            overrides = json.load(f)
    except json.JSONDecodeError as e:
        raise ConfigValidationError(f"Invalid JSON in {config_path}: {e}")

    config = deep_merge(default_config, overrides)

    # Validate weights sum to 1.0
    if "weights" in config:
        weights_sum = sum(config["weights"].values())
        if not math.isclose(weights_sum, 1.0, abs_tol=0.01):
            raise ConfigValidationError(
                f"Weights in {model_filename} do not sum to 1.0 (sum={weights_sum})"
            )

    # Validate score_threshold exists
    if "score_threshold" not in config:
        raise ConfigValidationError(f"Missing score_threshold in {model_filename}")

    return config


def deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    """Recursively merge *override* into *base*, returning a new dict."""
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


# =====================================================================
# Scoring primitives (generic infrastructure -- see module docstring)
# =====================================================================


def clip(x: float) -> float:
    """Clamp *x* into [0.0, 1.0]."""
    return max(0.0, min(1.0, x))


def severity_from_score(score: float) -> str:
    """Map a [0,1] heuristic score to a severity label.

    Bucket boundaries (0.46 / 0.73 / 0.91) are the plan's "Universal
    Policy" (Tier 1, never learned) and are shared across *all*
    protocols so that a "Medium" from an ICMP rule means the same
    thing as a "Medium" from a DNS rule.
    """
    if score >= 0.91:
        return "Critical"
    if score >= 0.73:
        return "High"
    if score >= 0.46:
        return "Medium"
    return "Low"


# =====================================================================
# Entity attribution
# =====================================================================


def entity_ip(event: NormalizedEvent, features: Dict[str, Any]) -> str:
    """Return the logical entity IP to track state and group incidents.

    Mirrors the architectural *idea* behind the DNS rules' entity_ip
    swap (attribute a conversation to whoever initiated it, not to
    whichever side happens to be ``event.src_ip`` for a given packet)
    but is derived from ICMP's own semantics, not copied from DNS:

    - For response-type ICMP messages (echo reply, destination
      unreachable, time exceeded, ...), ``event.src_ip`` is the
      *responder* (e.g. a router or the pinged host), not the host
      that is actually doing the probing/sweeping/tunneling.
      ``event.dst_ip`` is the original requester, so that's what
      per-actor state should be keyed on.
    - For request-type messages (echo request, timestamp/info/mask
      request) and for redirects (an unsolicited router control
      message), ``event.src_ip`` already *is* the acting party.
    """
    ip = event.dst_ip if features.get("is_response", False) else event.src_ip
    return ip or "unknown"


# =====================================================================
# Byte-level signal primitives
# =====================================================================


def shannon_entropy_bytes(data: bytes) -> float:
    """Shannon entropy (bits) of a byte string. 0.0 for empty input."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def printable_ascii_ratio(data: bytes) -> float:
    """Fraction of bytes in the printable ASCII range (0x20-0x7e)."""
    if not data:
        return 0.0
    printable = sum(1 for b in data if 0x20 <= b <= 0x7E)
    return printable / len(data)


_BASE64_CHARSET = set(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
)


def base64_charset_ratio(data: bytes) -> float:
    """Fraction of bytes that fall within the base64 alphabet.

    A high ratio on a payload that *also* diverges from the known OS
    ping byte patterns (see ``os_pattern_similarity``) is a stronger,
    more specific signal of encoded exfil data than raw printable-
    ASCII ratio alone (OS ping payloads are themselves often
    printable, e.g. Windows' "abcdefghi...").
    """
    if not data:
        return 0.0
    matches = sum(1 for b in data if b in _BASE64_CHARSET)
    return matches / len(data)


# Reference OS ping payload signature used to flag payloads that do
# NOT look like a stock OS ping body (a strong indicator of
# tunneling/covert-channel tooling, which typically fills the ICMP
# body with attacker-controlled data instead).
#
# "abcdefghijklmnopqrstuvwabcdefghi" (ASCII 'a' cycling through a
# 23-letter window) is a well-known, widely-reproduced ping payload
# literal (Windows' ping.exe and several *BSD/embedded pingers use
# it verbatim) -- reliable enough to match byte-for-byte. Linux
# iputils-style pings instead fill the body with a monotonically
# incrementing byte sequence, but the *starting* byte value is not
# a fixed, portable constant across kernel/libc versions, so matching
# it as a fixed literal would be fragile and could not be verified
# against a real capture in this environment. Instead
# ``_incrementing_run_ratio`` below detects the *structural* pattern
# (consecutive bytes each one greater than the last, mod 256) which
# is offset-independent and far more robust -- this is flagged as an
# explicit assumption pending validation against real ptunnel/icmpsh/
# hans captures during calibration (see ASSUMPTIONS in the rule's
# docstring).
WINDOWS_PING_PATTERN = bytes(
    (ord("a") + (i % 23)) for i in range(32)
)  # "abcdefghijklmnopqrstuvwabcdefghi"


def _windows_literal_match_ratio(data: bytes) -> float:
    """Fraction of bytes matching the tiled Windows ping literal."""
    pattern = WINDOWS_PING_PATTERN
    length = len(data)
    if length <= len(pattern):
        ref = pattern[:length]
    else:
        reps = (length // len(pattern)) + 1
        ref = (pattern * reps)[:length]
    return sum(1 for a, b in zip(data, ref) if a == b) / length


def _incrementing_run_ratio(data: bytes) -> float:
    """Fraction of consecutive byte pairs forming a +1 (mod 256) run.

    Offset-independent structural detector for Linux/iputils-style
    incrementing-fill ping payloads: it does not assume any particular
    starting byte value, only that consecutive bytes step up by
    exactly one (wrapping at 256), which is the defining structural
    property of that fill pattern.
    """
    if len(data) < 2:
        return 0.0
    steps = sum(1 for a, b in zip(data, data[1:]) if (b - a) % 256 == 1)
    return steps / (len(data) - 1)


def os_pattern_similarity(data: bytes) -> float:
    """Best-match similarity in [0, 1] against known OS ping payloads.

    Returns the higher of:
    - an exact tiled match against the well-known Windows ping ASCII
      literal, and
    - the fraction of the payload that forms a monotonically
      incrementing (mod 256) byte run, the structural signature of
      Linux/iputils-style ping fills.
    Returns 0.0 for empty payloads (nothing to match).
    """
    if not data:
        return 0.0
    return max(_windows_literal_match_ratio(data), _incrementing_run_ratio(data))


# =====================================================================
# Address helpers
# =====================================================================


def is_broadcast_dst(dst_ip: str) -> bool:
    """Heuristic broadcast-destination check.

    True for the global broadcast address or an address whose last
    octet is 255 (the conventional subnet-broadcast convention used
    throughout the plan's "Smurf broadcast reflection" threat
    description). This is a heuristic, not an authoritative subnet
    calculation -- the parser has no netmask context to compute a
    real subnet broadcast address from a single packet.
    """
    if not dst_ip:
        return False
    if dst_ip == "255.255.255.255":
        return True
    parts = dst_ip.split(".")
    return len(parts) == 4 and parts[3] == "255"


# =====================================================================
# Stateful window utilities (take state manager as parameter)
#
# Identical in shape to the DNS package's versions -- see module
# docstring for why this is not a cross-package import.
# =====================================================================


def count_windows(
    state: Any,
    key: str,
    timestamp: Any,
    window_seconds: int,
    burst_window_seconds: int,
) -> Tuple[int, int]:
    """Count observations in two nested windows in a single traversal.

    Returns (full_window_count, burst_window_count).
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


def first_seen_in_window(
    state: Any, key: str, timestamp: Any, window_seconds: int
) -> bool:
    """True if *key* has no prior events in-window.

    Must be called BEFORE state.record(key, timestamp) for this event.
    """
    return state.count_recent(key, timestamp, window_seconds=window_seconds) == 0

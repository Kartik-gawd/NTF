"""Shared pure feature functions for DHCP detection rules.

ARCHITECTURE NOTE (same debt flagged during ARP, not re-resolved
here): `clip`, `severity_from_score`, `deep_merge`, `load_rule_config`,
`count_windows`, `first_seen_in_window`, `shannon_entropy`, and
`ConfigValidationError` are protocol-agnostic utilities that live in
`snsa.detection.rules.dns.features`. Reimplementing them here risks
drift; importing them is the pragmatic choice given this task may not
touch DNS code. Everything below this import block is DHCP-specific.

ENTITY RESOLUTION -- genuinely different from both ARP and DNS:
- ARP: the sender is always the suspect (no direction ambiguity).
- DNS: direction-dependent swap (entity_ip swaps src/dst on responses).
- DHCP: BOOTP's chaddr field identifies "which client this
  transaction concerns" on EVERY message type, including ones the
  *server* sends (offer/ack/nak echo the client's chaddr back). So
  entity_client_mac() is uniform across all message types -- no swap
  needed. But DHCP also has a second entity dimension ARP/DNS don't:
  the SERVER's own identity (server_id/siaddr), which matters
  independently for dhcp_rogue_server/dhcp_spoofing. Both entities
  can matter for the same event; callers pick whichever their rule
  cares about.
"""

import math
from typing import Any, Dict, List, Optional, Tuple

from snsa.detection.rules.dns.features import (
    deep_merge,
    clip,
    severity_from_score,
    load_rule_config,
    count_windows,
    first_seen_in_window,
    shannon_entropy,
    ConfigValidationError,
)
from snsa.events.schema import NormalizedEvent

__all__ = [
    "deep_merge", "clip", "severity_from_score", "load_rule_config",
    "count_windows", "first_seen_in_window", "shannon_entropy",
    "ConfigValidationError",
    "entity_client_mac", "entity_server_ip", "is_client_message",
    "is_server_message", "subnet_of", "sequence_divergence",
    "jaccard_similarity", "vendor_profile_match",
]

_CLIENT_MESSAGE_TYPES = {"discover", "request", "decline", "release", "inform"}
_SERVER_MESSAGE_TYPES = {"offer", "ack", "nak"}


def entity_client_mac(event: NormalizedEvent) -> str:
    """BOOTP chaddr identifies the client the transaction concerns on
    every message type, server-sent or client-sent -- unlike ARP/DNS,
    no direction-dependent logic is needed."""
    return event.payload.get("client_mac", "")


_NULL_IP = "0.0.0.0"


def entity_server_ip(event: NormalizedEvent) -> str:
    """The server's own identity for a server-sent message: prefer
    the explicit server_id option (Tier 1, RFC 2131 option 54), fall
    back to siaddr, then to the packet's real IP-layer source (DHCP,
    unlike ARP, rides over real UDP/IP so this is always meaningful).
    "0.0.0.0" is RFC-standard for "no address" -- a truthy non-empty
    Python string, so it must be explicitly excluded or a plain `or`
    chain never falls through to the next candidate."""
    p = event.payload
    for candidate in (p.get("server_id"), p.get("siaddr"), event.src_ip):
        if candidate and candidate != _NULL_IP:
            return candidate
    return ""


def is_client_message(event: NormalizedEvent) -> bool:
    return event.event_type in _CLIENT_MESSAGE_TYPES


def is_server_message(event: NormalizedEvent) -> bool:
    return event.event_type in _SERVER_MESSAGE_TYPES


def subnet_of(ip: str) -> str:
    """First three octets as a /24-style subnet key. A simplification
    (the real subnet mask may not be /24), used only for state-key
    grouping, not for any correctness-critical routing decision --
    documented assumption, see the rule files' module docstrings."""
    if not ip:
        return "unknown"
    parts = ip.split(".")
    return ".".join(parts[:3]) if len(parts) == 4 else ip


def jaccard_similarity(a: List[int], b: List[int]) -> float:
    """Set-overlap similarity, ignoring order. 1.0 for identical sets,
    0.0 for disjoint sets or two empty lists (no information)."""
    sa, sb = set(a), set(b)
    if not sa and not sb:
        return 0.0
    union = sa | sb
    if not union:
        return 0.0
    return len(sa & sb) / len(union)


def sequence_divergence(a: List[int], b: List[int]) -> float:
    """Order-sensitive divergence in [0, 1]: fraction of
    position-aligned mismatches (up to the shorter list's length),
    plus a penalty for length difference. 0.0 for identical sequences;
    0.0 also when either sequence is empty (no baseline to diverge
    from yet -- graceful insufficient-data handling, not a guess)."""
    if not a or not b:
        return 0.0
    n = min(len(a), len(b))
    mismatches = sum(1 for x, y in zip(a[:n], b[:n]) if x != y)
    position_divergence = mismatches / n
    length_penalty = abs(len(a) - len(b)) / max(len(a), len(b))
    return clip(0.7 * position_divergence + 0.3 * length_penalty)


# Small, illustrative, non-exhaustive vendor/OS option-set profiles --
# same convention as DGA's TLD-frequency table or ARP's OUI vendor
# table. Matched by substring against the declared vendor_class_id
# (option 60), which is attacker-controlled and freely spoofable on
# its own; this is one weak, supporting signal, not a strong claim.
_DEFAULT_VENDOR_PROFILES = {
    "msft": [1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252],
    "android": [1, 3, 6, 15, 26, 28, 51, 58, 59, 43],
    "dhcpcd": [1, 3, 6, 12, 15, 28, 42, 72, 121, 33, 119, 252],
    "udhcp": [1, 3, 6, 12, 15, 28, 42],
}


def vendor_profile_match(vendor_class_id: Optional[str], param_request_list: List[int],
                          profiles: Optional[Dict[str, List[int]]] = None) -> Optional[float]:
    """Jaccard similarity between the actual param_request_list and
    the best-matching known profile for the declared vendor_class_id.
    Returns None (not 0.0) when vendor_class_id is absent or matches
    no known keyword -- callers must treat "no data" differently from
    "data that scored zero similarity", the same graceful-degradation
    distinction used throughout this codebase."""
    if not vendor_class_id or not param_request_list:
        return None
    profiles = profiles or _DEFAULT_VENDOR_PROFILES
    vendor_lower = vendor_class_id.lower()
    best = None
    for keyword, expected in profiles.items():
        if keyword in vendor_lower:
            score = jaccard_similarity(param_request_list, expected)
            best = score if best is None else max(best, score)
    return best

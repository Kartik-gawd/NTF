"""Shared pure feature functions for ARP detection rules.

ARCHITECTURE NOTE (flagged, not silently resolved): `clip`,
`severity_from_score`, `deep_merge`, `load_rule_config`,
`count_windows`, `first_seen_in_window`, and `ConfigValidationError`
are protocol-agnostic utilities that currently live in
`snsa.detection.rules.dns.features`, a module whose own docstring
scopes it to DNS. Re-implementing them here would risk silent drift
(e.g. two non-identical `ConfigValidationError` types). Importing them
is the lesser of two evils given this task may not modify DNS code;
the clean fix is extracting them to a protocol-agnostic module (e.g.
`snsa.detection.rules.common`) before a third protocol needs them
again. Everything below this import block is ARP-specific and has no
DNS equivalent.
"""

from typing import Any, Dict, Optional, Tuple

from snsa.detection.rules.dns.features import (
    deep_merge,
    clip,
    severity_from_score,
    load_rule_config,
    count_windows,
    first_seen_in_window,
    ConfigValidationError,
)
from snsa.events.schema import NormalizedEvent

__all__ = [
    "deep_merge", "clip", "severity_from_score", "load_rule_config",
    "count_windows", "first_seen_in_window", "ConfigValidationError",
    "entity_mac", "entity_claimed_ip", "is_allowlisted", "is_gateway_ip",
    "is_locally_administered_mac", "oui_prefix", "oui_vendor",
    "ip_last_octet_distance", "is_transient_dhcp_address",
    "is_redundancy_protocol_mac",
]


# VRRP (IANA-assigned, RFC 5798) and HSRP (Cisco-documented) virtual
# router MAC prefixes. Standardized constants, not calibrated values
# -- same category as is_locally_administered_mac's IEEE 802 bit
# check. A MAC under these prefixes legitimately "owns" a gateway IP
# via a redundancy protocol, and legitimately migrates between the
# active group members' real MACs on failover.
_VRRP_PREFIX = "00:00:5e:00:01:"
_HSRP_PREFIX = "00:00:0c:07:ac:"


def is_redundancy_protocol_mac(mac: str) -> bool:
    mac = (mac or "").lower()
    return mac.startswith(_VRRP_PREFIX) or mac.startswith(_HSRP_PREFIX)


def entity_mac(event: NormalizedEvent) -> str:
    """The entity under investigation for ARP is always the sender
    hardware address. Unlike DNS, there is no query/response direction
    ambiguity to resolve here: the party making an ARP claim (request
    or reply) is always the sender, never the party being asked about.
    """
    return event.payload.get("src_mac", "")


def entity_claimed_ip(event: NormalizedEvent) -> str:
    """The IP address this event's sender is claiming/asking about (psrc)."""
    return event.payload.get("psrc", "")


def is_allowlisted(value: str, allowlist_set: set) -> bool:
    """Generic membership check for MAC or IP allowlists (mirrors
    `is_domain_allowlisted`'s role for DNS, but ARP allowlists are
    exact-match sets, not domain suffixes -- there is no analogous
    'subdomain of' relationship for a MAC or a single host IP)."""
    return value.lower() in {v.lower() for v in allowlist_set} if allowlist_set else False


def is_gateway_ip(ip: str, gateway_set: set) -> bool:
    return ip in (gateway_set or set())


# Locally-administered bit (bit 1 of the first octet). A MAC with this
# bit set is software-assigned (VM, container, randomized, spoofing
# tool) rather than burned into hardware by a registered vendor.
# This is a protocol/standard fact (IEEE 802), not a calibrated value.
def is_locally_administered_mac(mac: str) -> bool:
    try:
        first_octet = int(mac.split(":")[0], 16)
    except (ValueError, IndexError):
        return False
    return bool(first_octet & 0b00000010)


def oui_prefix(mac: str) -> str:
    parts = mac.lower().split(":")
    return ":".join(parts[:3]) if len(parts) >= 3 else ""


def oui_vendor(mac: str, model: Dict[str, Any]) -> Optional[str]:
    """Look up the vendor for a MAC's OUI prefix in the model's small,
    illustrative vendor table (not exhaustive -- same convention as
    this codebase's other small reference tables, e.g. DGA's TLD
    frequency table). Returns None for unknown/locally-administered
    prefixes, which callers treat as a (weak) mismatch signal."""
    if is_locally_administered_mac(mac):
        return None
    return model.get("oui_vendors", {}).get(oui_prefix(mac))


def is_transient_dhcp_address(ip: str) -> bool:
    """True for addresses that legitimately appear briefly during a
    normal DHCP acquisition sequence (ARP probe to 0.0.0.0, or an
    RFC 3927 link-local/APIPA fallback address while waiting for a
    lease) rather than a stable claim worth counting as "this MAC
    owns this IP". Standardized special-use ranges, not a guess:
    observed directly in benign capture data as the cause of a false
    positive in arp_mac_cloning (one MAC legitimately cycling through
    0.0.0.0 -> 169.254.x.x -> its real DHCP lease within seconds)."""
    if not ip or ip == "0.0.0.0":
        return True
    return ip.startswith("169.254.")


def ip_last_octet_distance(ip_a: str, ip_b: str) -> Optional[int]:
    """Absolute distance between the last octets of two IPv4 addresses
    in the same /24, used for sequential-sweep detection (e.g.
    192.168.1.5 -> 192.168.1.6). Returns None if the addresses aren't
    directly comparable (different /24, malformed, or either is empty)."""
    if not ip_a or not ip_b:
        return None
    pa, pb = ip_a.split("."), ip_b.split(".")
    if len(pa) != 4 or len(pb) != 4 or pa[:3] != pb[:3]:
        return None
    try:
        return abs(int(pa[3]) - int(pb[3]))
    except ValueError:
        return None

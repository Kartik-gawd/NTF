"""ICMP protocol parser -- converts raw Scapy packets to NormalizedEvents.

This parser extracts security-relevant ICMP fields from echo
requests/replies, destination-unreachable, redirect, and
time-exceeded messages (plus a small set of legacy/diagnostic ICMP
types used for OS-fingerprinting-style recon). It is stateless;
cross-packet analysis (flow tracking, burst detection, correlation)
belongs in the feature or detection layers, exactly as for the DNS
parser.

Protocol semantics (Tier 1 -- never learned, per the calibration
plan): ICMP type/code numbers are RFC wire-format constants, so the
name tables below are hardcoded and immutable, mirroring how
``protocols/dns/parser.py`` hardcodes its rcode/qtype name tables.
"""

import math
from collections import Counter
from typing import Any, Optional
from datetime import datetime

from scapy.layers.inet import IP, ICMP
from scapy.layers.inet6 import IPv6, _ICMPv6
from scapy.packet import Raw

from snsa.protocols.interface import ProtocolParser
from snsa.events.schema import NormalizedEvent

# NOTE on layering: these two helpers are intentionally duplicated
# (not imported) from snsa.detection.rules.icmp.features. The
# protocols layer must not depend on the detection layer (parsers are
# upstream of -- and reusable without -- any particular detection
# rule set, exactly like protocols/dns/parser.py has zero imports
# from detection/rules/dns/). Both are tiny, stable, generic byte
# utilities, so keeping a second copy here costs far less than an
# improper cross-layer dependency would.


def _shannon_entropy_bytes(data: bytes) -> float:
    """Shannon entropy (bits) of a byte string. 0.0 for empty input."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_broadcast_dst(dst_ip: str) -> bool:
    """Heuristic broadcast-destination check (see features.py for the
    full rationale -- no netmask context is available here to compute
    a real subnet broadcast address from a single packet).
    """
    if not dst_ip:
        return False
    if dst_ip == "255.255.255.255":
        return True
    parts = dst_ip.split(".")
    return len(parts) == 4 and parts[3] == "255"


# --- Tier 1: ICMP type semantics (RFC 792 / RFC 950 / RFC 1256) ------
#
# Only the types the plan's pre-flight dossier calls out as in-scope
# event types get their own ``event_type`` bucket; everything else
# (timestamp/info/address-mask request-reply pairs, parameter
# problem, etc.) is still parsed -- with its numeric type/code
# preserved in the payload -- but bucketed as "other" so the recon
# rule's "non-standard ICMP type probing" signal can see it without
# every rule needing to special-case a dozen rarely-used types.
_EVENT_TYPE_NAMES = {
    0: "echo_reply",
    3: "dest_unreachable",
    5: "redirect",
    8: "echo_request",
    11: "time_exceeded",
}

_ICMPV6_EVENT_TYPE_NAMES = {
    1: "dest_unreachable",
    3: "time_exceeded",
    128: "echo_request",
    129: "echo_reply",
    137: "redirect",
}

# ICMP types that are inherently *responses* to something (an echo,
# a routed packet, a TTL expiry, a timestamp/info/mask query) versus
# types that *originate* an exchange. A redirect is neither -- it is
# an unsolicited router control message -- and is treated as
# originator-attributed (not a response) by the feature layer.
_RESPONSE_TYPES = {0, 3, 11, 12, 14, 16, 18}
_ICMPV6_RESPONSE_TYPES = {1, 2, 3, 4, 129, 134, 136}

# Cap on how much of the payload is hex-encoded into the event for
# forensic/evidence purposes. The full (untruncated) payload is still
# used for entropy/size calculations below -- this cap only bounds
# the stored hex preview so a multi-KB covert-channel payload doesn't
# bloat every downstream Finding/event record.
_PAYLOAD_HEAD_CAP_BYTES = 128


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _embedded_dst_ip(icmp_layer: ICMP) -> Optional[str]:
    """Destination IP of the original packet embedded in an ICMP error.

    Destination-unreachable, time-exceeded, and redirect messages
    encapsulate the IP header (and a few bytes of payload) of the
    packet that triggered them. That embedded destination is the
    *actual* host/service being probed/traced/redirected -- not the
    ICMP message's own ``dst_ip`` (which is just "back to the
    prober"). Returns None if no embedded IP layer is present (e.g.
    a plain echo request/reply, which carries no such header).
    """
    inner = icmp_layer.payload
    if isinstance(inner, IP):
        try:
            return inner.dst
        except Exception:
            return None
    return None


class ICMPParser(ProtocolParser):
    """Parse ICMP packets into NormalizedEvents.

    Handles echo request/reply, destination unreachable, redirect,
    and time exceeded explicitly (per the calibration plan's parser
    contract), and falls back to a generic "other" event type for any
    other ICMP type/code so recon-style type/code probing is still
    visible to feature extraction and detection.

    Packets that do not contain an ICMP layer are silently skipped.
    Malformed ICMP packets are caught and skipped with None.
    """

    def parse(self, packet: Any) -> Optional[NormalizedEvent]:
        """Extract ICMP fields from *packet*.

        Returns None if the packet:
        - has no ICMP layer
        - is malformed or unreadable
        """
        try:
            return self._parse_inner(packet)
        except Exception:
            # Malformed / truncated packets should not crash the pipeline
            return None

    def _parse_inner(self, packet: Any) -> Optional[NormalizedEvent]:
        """Core parsing logic, separated for testability."""
        if not hasattr(packet, "haslayer"):
            return None

        if packet.haslayer(ICMP):
            return self._parse_icmpv4(packet)

        ic6 = self._find_icmpv6_layer(packet)
        if ic6 is not None:
            return self._parse_icmpv6(packet, ic6)

        return None

    @staticmethod
    def _find_icmpv6_layer(packet: Any) -> Optional[Any]:
        try:
            for lyr in packet.layers():
                if isinstance(lyr, type) and issubclass(lyr, _ICMPv6):
                    return packet[lyr]
        except Exception:
            pass
        return None

    def _parse_icmpv6(self, packet: Any, ic6: Any) -> Optional[NormalizedEvent]:
        src_ip = dst_ip = None
        ttl = 0
        if packet.haslayer(IPv6):
            ip6 = packet[IPv6]
            src_ip = str(ip6.src)
            dst_ip = str(ip6.dst)
            ttl = _safe_int(ip6.hlim, 0)

        icmp_type = _safe_int(getattr(ic6, "type", 0), 0)
        icmp_code = _safe_int(getattr(ic6, "code", 0), 0)
        event_type = _ICMPV6_EVENT_TYPE_NAMES.get(icmp_type, "other")
        is_response = icmp_type in _ICMPV6_RESPONSE_TYPES

        _raw_id = getattr(ic6, "id", None)
        _raw_seq = getattr(ic6, "seq", None)
        icmp_id = int(_raw_id) if _raw_id is not None else None
        icmp_seq = int(_raw_seq) if _raw_seq is not None else None

        redirect_gw = None
        if icmp_type == 137:
            _raw_tgt = getattr(ic6, "tgt", None)
            redirect_gw = str(_raw_tgt) if _raw_tgt is not None else None

        embedded_dst_ip = None
        if icmp_type in (1, 2, 3, 4) and getattr(ic6, "payload", None) is not None:
            inner = ic6.payload
            if isinstance(inner, IPv6):
                try:
                    embedded_dst_ip = str(inner.dst)
                except Exception:
                    embedded_dst_ip = None

        raw_bytes = b""
        if ic6.haslayer(Raw):
            raw_bytes = bytes(ic6[Raw].load)
        elif hasattr(ic6, "data") and isinstance(getattr(ic6, "data", None), (bytes, bytearray)):
            raw_bytes = bytes(ic6.data)

        payload_size = len(raw_bytes)
        payload_entropy = round(_shannon_entropy_bytes(raw_bytes), 4)
        payload_head_hex = raw_bytes[:_PAYLOAD_HEAD_CAP_BYTES].hex()

        payload = {
            "type": icmp_type,
            "code": icmp_code,
            "icmp_id": icmp_id,
            "icmp_seq": icmp_seq,
            "payload_size": payload_size,
            "payload_entropy": payload_entropy,
            "payload_head_hex": payload_head_hex,
            "redirect_gw": redirect_gw,
            "is_response": is_response,
            "ttl": ttl,
            "is_broadcast_dst": bool(dst_ip and dst_ip.lower().startswith("ff")),
            "embedded_dst_ip": embedded_dst_ip,
            "ip_version": 6,
        }

        pkt_time = float(getattr(packet, "time", 0.0))
        timestamp = datetime.fromtimestamp(pkt_time) if pkt_time > 0 else datetime.now()

        return NormalizedEvent(
            timestamp=timestamp,
            protocol="ICMP",
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=None,
            dst_port=None,
            event_type=event_type,
            payload=payload,
        )

    def _parse_icmpv4(self, packet: Any) -> Optional[NormalizedEvent]:
        if not packet.haslayer(ICMP):
            return None

        icmp = packet[ICMP]

        # --- IP layer ---
        src_ip = dst_ip = None
        ttl = 0
        if packet.haslayer(IP):
            ip_layer = packet[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            ttl = _safe_int(ip_layer.ttl, 0)

        # --- Type / code ---
        icmp_type = _safe_int(icmp.type, 0)
        icmp_code = _safe_int(icmp.code, 0)
        event_type = _EVENT_TYPE_NAMES.get(icmp_type, "other")
        is_response = icmp_type in _RESPONSE_TYPES

        # --- Identification fields (echo-style messages only) ---
        # Scapy models id/seq/gw as ConditionalFields: the attribute
        # is always present on the class, but evaluates to None at
        # runtime for ICMP types where it doesn't apply (e.g. a plain
        # dest-unreachable has no id/seq). hasattr() alone is not
        # enough to tell "field not applicable" from "field is zero".
        _raw_id = getattr(icmp, "id", None)
        _raw_seq = getattr(icmp, "seq", None)
        icmp_id = int(_raw_id) if _raw_id is not None else None
        icmp_seq = int(_raw_seq) if _raw_seq is not None else None

        # --- Redirect gateway ---
        _raw_gw = getattr(icmp, "gw", None)
        redirect_gw = str(_raw_gw) if _raw_gw is not None else None

        # --- Embedded original destination (error-type messages) ---
        embedded_dst_ip = _embedded_dst_ip(icmp) if icmp_type in (3, 5, 11, 12) else None

        # --- Payload (data carried after the ICMP header) ---
        # For echo request/reply this is attacker/OS-controlled body
        # data; for error-type messages this is usually the start of
        # the embedded original packet (handled above via
        # `_embedded_dst_ip`), so Raw here only appears for plain
        # echo-style messages in practice. We compute payload
        # features over the FULL payload (not the capped hex preview)
        # so entropy/size signals stay accurate even for large bodies.
        raw_bytes = b""
        if icmp.haslayer(Raw):
            raw_bytes = bytes(icmp[Raw].load)
        payload_size = len(raw_bytes)
        payload_entropy = round(_shannon_entropy_bytes(raw_bytes), 4)
        payload_head_hex = raw_bytes[:_PAYLOAD_HEAD_CAP_BYTES].hex()

        # --- Build payload ---
        payload = {
            "type": icmp_type,
            "code": icmp_code,
            "icmp_id": icmp_id,
            "icmp_seq": icmp_seq,
            "payload_size": payload_size,
            "payload_entropy": payload_entropy,
            "payload_head_hex": payload_head_hex,
            "redirect_gw": redirect_gw,
            "is_response": is_response,
            # --- Extensions beyond the plan's illustrative schema ---
            # (documented in ASSUMPTIONS.md / the final delivery
            # summary): needed by icmp_recon's TTL-based signal and
            # icmp_flood's broadcast-reflection signal respectively.
            "ttl": ttl,
            "is_broadcast_dst": _is_broadcast_dst(dst_ip) if dst_ip else False,
            "embedded_dst_ip": embedded_dst_ip,
        }

        # --- Timestamp ---
        # Scapy packets carry a float epoch timestamp
        pkt_time = float(getattr(packet, "time", 0.0))
        if pkt_time > 0:
            timestamp = datetime.fromtimestamp(pkt_time)
        else:
            timestamp = datetime.now()

        return NormalizedEvent(
            timestamp=timestamp,
            protocol="ICMP",
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=None,
            dst_port=None,
            event_type=event_type,
            payload=payload,
        )

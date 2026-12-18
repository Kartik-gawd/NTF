"""DHCP protocol parser -- converts raw Scapy packets to NormalizedEvents.

Stateless: DORA transaction correlation (matching DISCOVER/OFFER/
REQUEST/ACK across the same xid) and lease-lifecycle tracking belong
to the detection-rule layer, not here -- this parser emits one event
per packet with everything a rule needs to correlate later (xid,
client_mac, server_id), the same separation DNSParser/ARPParser use.

Unlike ARP, DHCP rides over real UDP/IP, so NormalizedEvent.src_ip/
dst_ip/src_port/dst_port come straight from the IP/UDP layers -- no
workaround needed the way ARP's own protocol fields had to stand in
for L3 identity.
"""

from typing import Any, List, Optional, Tuple
from datetime import datetime

from scapy.layers.inet import IP, UDP
from scapy.layers.dhcp import DHCP, BOOTP
from scapy.layers.dhcp import DHCPOptions

from snsa.protocols.interface import ProtocolParser
from snsa.events.schema import NormalizedEvent


# Tier 1 (never learned): RFC 2131 message-type codes. Scapy's own
# option-53 string values already match these names exactly
# ("discover", "offer", ... "inform"); no translation table needed.
_VALID_EVENT_TYPES = {
    "discover", "offer", "request", "decline",
    "ack", "nak", "release", "inform",
}

_DHCP_MSG_TYPE_CODES = {
    1: "discover",
    2: "offer",
    3: "request",
    4: "decline",
    5: "ack",
    6: "nak",
    7: "release",
    8: "inform",
}

# Tier 1 (never learned): option 252 (WPAD) has no named field in
# scapy's DHCPOptions table, so it always comes through as a raw
# (252, bytes) tuple rather than a ("wpad", ...) pair.
_WPAD_OPTION_CODE = 252

# Reverse lookup (option name -> option code), built once from
# scapy's own DHCPOptions table, for the "options_list" payload field
# (which option CODES this specific packet carries -- Tier 1 wire
# fact, not a guess).
_CODE_FOR_NAME = {}
for _code, _field in DHCPOptions.items():
    _name = _field if isinstance(_field, str) else getattr(_field, "name", None)
    if _name:
        _CODE_FOR_NAME[_name] = _code


def _format_mac(raw: bytes, hlen: int) -> str:
    """BOOTP chaddr is a fixed 16-byte field; only the first `hlen`
    bytes are the real hardware address (Tier 1: standard Ethernet
    hlen=6). Defensively capped at 6 even if hlen claims otherwise,
    since this field is attacker-controlled input."""
    n = min(hlen or 6, 6, len(raw))
    return ":".join(f"{b:02x}" for b in raw[:n])


def _as_list(value: Any) -> List[str]:
    """Scapy returns some multi-value options (router, name_server)
    as a bare scalar when there's one value, or a list when there are
    several. Normalize to a list either way."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value]
    return [str(value)]


class DHCPParser(ProtocolParser):
    """Parse DHCP packets into NormalizedEvents.

    Handles all 8 RFC 2131/2132 message types. Packets with no
    BOOTP/DHCP layer, or malformed/unrecognized message types, are
    skipped (return None), matching DNSParser/ARPParser's convention.
    """

    def parse(self, packet: Any) -> Optional[NormalizedEvent]:
        try:
            return self._parse_inner(packet)
        except Exception:
            return None

    def _parse_inner(self, packet: Any) -> Optional[NormalizedEvent]:
        if not hasattr(packet, "haslayer") or not packet.haslayer(DHCP):
            return None

        bootp = packet[BOOTP]
        dhcp = packet[DHCP]

        message_type = None
        options_present: List[int] = []
        requested_ip = server_id = hostname = vendor_class_id = None
        lease_time = None
        router = dns_servers = []
        param_request_list: List[int] = []
        wpad_url = None

        for item in dhcp.options:
            if item == "end" or item == "pad":
                continue
            if not isinstance(item, tuple) or len(item) != 2:
                continue
            name_or_code, value = item

            if isinstance(name_or_code, int):
                # Raw numeric option with no named scapy field (e.g. 252/WPAD).
                options_present.append(name_or_code)
                if name_or_code == _WPAD_OPTION_CODE:
                    wpad_url = value.decode("utf-8", errors="replace") if isinstance(value, bytes) else str(value)
                continue

            code = _CODE_FOR_NAME.get(name_or_code)
            if code is not None:
                options_present.append(code)

            if name_or_code == "message-type":
                if isinstance(value, int):
                    message_type = _DHCP_MSG_TYPE_CODES.get(value)
                elif isinstance(value, str) and value.isdigit():
                    message_type = _DHCP_MSG_TYPE_CODES.get(int(value))
                else:
                    message_type = str(value).lower()
            elif name_or_code == "requested_addr":
                requested_ip = str(value)
            elif name_or_code == "server_id":
                server_id = str(value)
            elif name_or_code == "hostname":
                hostname = value.decode("utf-8", errors="replace") if isinstance(value, bytes) else str(value)
            elif name_or_code == "lease_time":
                lease_time = int(value)
            elif name_or_code == "router":
                router = _as_list(value)
            elif name_or_code == "name_server":
                dns_servers = _as_list(value)
            elif name_or_code == "vendor_class_id":
                vendor_class_id = value.decode("utf-8", errors="replace") if isinstance(value, bytes) else str(value)
            elif name_or_code == "param_req_list":
                param_request_list = [int(v) for v in (value or [])]

        if message_type not in _VALID_EVENT_TYPES:
            return None

        client_mac = _format_mac(bytes(bootp.chaddr), bootp.hlen)
        yiaddr = str(bootp.yiaddr) if bootp.yiaddr else "0.0.0.0"
        siaddr = str(bootp.siaddr) if bootp.siaddr else "0.0.0.0"
        xid = int(bootp.xid)

        src_ip = dst_ip = None
        src_port = dst_port = None
        if packet.haslayer(IP):
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
        if packet.haslayer(UDP):
            src_port = int(packet[UDP].sport)
            dst_port = int(packet[UDP].dport)

        payload = {
            "client_mac": client_mac,
            "xid": xid,
            "yiaddr": yiaddr,
            "siaddr": siaddr,
            "requested_ip": requested_ip,
            "server_id": server_id,
            "hostname": hostname,
            "lease_time": lease_time,
            "router": router[0] if router else None,
            "dns_servers": dns_servers,
            "options_list": options_present,
            # Extensions beyond the plan's literal payload example,
            # needed by dhcp_fingerprint_anomaly (order matters, so
            # this is kept separate from options_list) and
            # dhcp_spoofing (WPAD's actual injected value, not just
            # that option 252 was present):
            "param_request_list": param_request_list,
            "vendor_class_id": vendor_class_id,
            "wpad_url": wpad_url,
        }

        pkt_time = float(getattr(packet, "time", 0.0))
        timestamp = datetime.fromtimestamp(pkt_time) if pkt_time > 0 else datetime.now()

        return NormalizedEvent(
            timestamp=timestamp,
            protocol="DHCP",
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            event_type=message_type,
            payload=payload,
        )

"""ARP protocol parser — converts raw Scapy packets to NormalizedEvents.

Stateless: cross-packet analysis (MAC flips, flood volume, recon
sweeps) belongs in the detection-rule layer, not here.

Field-naming follows the ARP parser contract in
`protocol_detection_rules_plan.md` (src_mac, dst_mac, opcode,
is_gratuitous, is_probe, ether_src, ether_dst), not the illustrative
`sender_mac`/`target_ip` example in test_schema.py's generic
protocol-agnostic test, since the plan is the authoritative ARP spec.

NormalizedEvent.src_ip / dst_ip are populated from the ARP payload's
own protocol-address fields (psrc / pdst) -- ARP has no IP header of
its own, so these fields *are* the Layer-3 identity the packet claims,
mirroring how DNSParser uses the IP layer's src/dst.
"""

from typing import Any, Optional
from datetime import datetime

from scapy.layers.l2 import ARP, Ether, Dot3
from scapy.packet import Raw

from snsa.protocols.interface import ProtocolParser
from snsa.events.schema import NormalizedEvent


# Tier 1 (never learned): RFC 826 opcode semantics.
_OPCODE_REQUEST = 1
_OPCODE_REPLY = 2
_EVENT_TYPE_BY_OPCODE = {_OPCODE_REQUEST: "request", _OPCODE_REPLY: "reply"}

_BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
_NULL_IP = "0.0.0.0"


def _decode_mac(value: Any) -> str:
    """Scapy normally pre-formats hwsrc/hwdst as 'xx:xx:xx:xx:xx:xx'.
    On non-Ethernet-II framing (observed: 802.3/LLC-SNAP, hwtype 6)
    it can come through as raw bytes instead -- str()'ing that
    directly produces a Python bytes repr, not a MAC. Format it
    properly; anything that still doesn't look like 6 bytes is
    treated as undecodable (empty string), not guessed at."""
    if isinstance(value, bytes):
        if len(value) != 6:
            return ""
        return ":".join(f"{b:02x}" for b in value)
    s = str(value).lower() if value else ""
    return s if s and not s.startswith("b'") else ""


class ARPParser(ProtocolParser):
    """Parse ARP packets into NormalizedEvents.

    Handles ARP requests (op=1) and replies (op=2). Other opcodes
    (RARP-style 3/4 etc.) are passed through with a generic event_type
    rather than dropped, since dropping silently would hide traffic a
    rule might still want to see; no current rule acts on them.
    Packets with no ARP layer, or malformed/truncated ARP layers, are
    skipped (return None), matching DNSParser's convention.
    """

    def parse(self, packet: Any) -> Optional[NormalizedEvent]:
        try:
            return self._parse_inner(packet)
        except Exception:
            return None

    def _parse_inner(self, packet: Any) -> Optional[NormalizedEvent]:
        if not hasattr(packet, "haslayer"):
            return None

        if packet.haslayer(ARP):
            arp = packet[ARP]
        elif (
            packet.haslayer(Ether)
            and getattr(packet[Ether], "type", None) == 0x8035
            and packet.haslayer(Raw)
            and len(bytes(packet[Raw].load)) >= 28
        ):
            # RARP (EtherType 0x8035) shares ARP's 28-byte wire format (opcodes 3/4).
            arp = ARP(bytes(packet[Raw].load))
        else:
            return None
        opcode = int(arp.op)
        event_type = _EVENT_TYPE_BY_OPCODE.get(opcode, f"opcode_{opcode}")

        psrc = str(arp.psrc) if arp.psrc else _NULL_IP
        pdst = str(arp.pdst) if arp.pdst else _NULL_IP
        src_mac = _decode_mac(arp.hwsrc)
        dst_mac = _decode_mac(arp.hwdst)

        ether_src = ether_dst = ""
        if packet.haslayer(Ether):
            ether_src = str(packet[Ether].src).lower()
            ether_dst = str(packet[Ether].dst).lower()
        elif packet.haslayer(Dot3):
            # 802.3/LLC-SNAP framing: same src/dst semantics as Ether,
            # just a different layer name in scapy's dissection.
            ether_src = str(packet[Dot3].src).lower()
            ether_dst = str(packet[Dot3].dst).lower()

        # ARP's own hwsrc is occasionally undecodable (see _decode_mac)
        # while the frame layer's src is always a clean MAC -- it IS
        # the sender's real hardware address in both cases, so this is
        # a legitimate fallback, not a guess.
        if not src_mac and ether_src:
            src_mac = ether_src

        # Tier 1 (never learned): wire-level condition definitions, not
        # calibrated heuristics -- these are RFC-level facts about the
        # packet, independent of any rule's scoring.
        is_gratuitous = psrc == pdst and psrc != _NULL_IP
        is_probe = psrc == _NULL_IP

        payload = {
            "src_mac": src_mac,
            "dst_mac": dst_mac,
            "opcode": opcode,
            "is_gratuitous": is_gratuitous,
            "is_probe": is_probe,
            "ether_src": ether_src,
            "ether_dst": ether_dst,
            "psrc": psrc,
            "pdst": pdst,
            "is_broadcast": ether_dst == _BROADCAST_MAC,
        }

        pkt_time = float(getattr(packet, "time", 0.0))
        timestamp = datetime.fromtimestamp(pkt_time) if pkt_time > 0 else datetime.now()

        return NormalizedEvent(
            timestamp=timestamp,
            protocol="ARP",
            src_ip=psrc,
            dst_ip=pdst,
            event_type=event_type,
            payload=payload,
        )

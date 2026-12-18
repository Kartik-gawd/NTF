"""mDNS protocol parser -- converts raw Scapy packets to NormalizedEvents.

Implements ``snsa.protocols.interface.ProtocolParser`` exactly like
``DNSParser``: ``parse(packet)`` takes ONE packet and returns a
NormalizedEvent or None; it is stateless; malformed packets yield None.

Scapy dissects UDP/5353 as DNS, so a pipeline that offers every packet to
every parser will ALSO get a ``DNS`` event for the same mDNS packet from
``DNSParser`` (and the DNS rules would score ``.local`` names).  Dispatchers
should route port-5353 packets with ``MDNSParser.is_mdns_packet`` and keep
them away from ``DNSParser``.  The wire is decoded from the raw UDP payload
by ``wire.py`` (no dependency on scapy's DNS dissector).

Event types emitted: ``"query"`` and ``"response"``.  The plan's third type,
``"announcement"``, cannot be decided from the wire (RFC 6762 s6 forbids
questions in responses, so a solicited response and an announcement are
byte-for-byte alike); it is a *stateful* classification exposed by
``MDNSState`` as ``Observation.is_announcement``.
"""

import ipaddress
from datetime import datetime
from typing import Any, Dict, List, Optional

from snsa.events.schema import NormalizedEvent
from snsa.protocols.interface import ProtocolParser

from .constants import MDNS_PORT, MDNS_V4_GROUP, MDNS_V6_GROUP, PROTOCOL
from .names import parse_service_name
from .wire import MDNSWireError, Message, Question, Record, parse_message, type_name

_GROUPS = {MDNS_V4_GROUP, MDNS_V6_GROUP}
# same names the DNS parser uses for the payload "rcode" field
_RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def record_to_dict(r: Record) -> Dict[str, Any]:
    d: Dict[str, Any] = {
        "rrname": r.name, "labels": r.labels, "rtype": r.rtype_name,
        "rclass": r.rclass, "ttl": r.ttl, "cache_flush": r.cache_flush,
        "rdata": r.rdata, "section": r.section,
    }
    if r.srv is not None:
        d.update(srv_port=r.srv["port"], srv_target=r.srv["target"],
                 srv_priority=r.srv["priority"], srv_weight=r.srv["weight"],
                 target_labels=r.target_labels)
    elif r.target_labels is not None:
        d["target_labels"] = r.target_labels
    if r.txt is not None:
        d["txt"] = r.txt
    return d


def question_to_dict(q: Question) -> Dict[str, Any]:
    sn = parse_service_name(q.labels)
    return {"name": q.name, "labels": q.labels, "qtype": type_name(q.qtype),
            "qclass": q.qclass, "qu": q.qu, "service_type": sn.service_type,
            "instance_name": sn.instance, "subtype": sn.subtype, "is_meta": sn.is_meta}


def _is_group(ip: Optional[str]) -> bool:
    try:
        return str(ipaddress.ip_address(ip)) in _GROUPS
    except ValueError:
        return False


def _is_any_multicast(ip: Optional[str]) -> bool:
    try:
        return ipaddress.ip_address(ip).is_multicast
    except ValueError:
        return False


def build_payload(msg: Message, *, src_ip: Optional[str], dst_ip: Optional[str], src_port: int,
                  dst_port: int, src_mac: Optional[str], length: int) -> Dict[str, Any]:
    is_resp = msg.is_response
    questions = [question_to_dict(q) for q in msg.questions]
    answers = [record_to_dict(r) for r in msg.answers]
    authority = [record_to_dict(r) for r in msg.authority]
    additional = [record_to_dict(r) for r in msg.additional]
    known: List[Dict[str, Any]] = []
    if not is_resp:
        # RFC 6762 s7.1: answers inside a query are known-answer suppression,
        # never claims.
        known, answers = answers, []
    primary = msg.questions[0] if msg.questions else None
    first_rec = (msg.answers or msg.additional or [None])[0]
    if primary is not None:
        qname, qlabels, qtype, qtype_num = primary.name, primary.labels, questions[0]["qtype"], primary.qtype
        sn = parse_service_name(primary.labels)
    elif first_rec is not None:
        qname, qlabels, qtype, qtype_num = first_rec.name, first_rec.labels, first_rec.rtype_name, first_rec.rtype
        sn = parse_service_name(first_rec.labels)
    else:
        qname, qlabels, qtype, qtype_num, sn = "", [], "", 0, parse_service_name([])
    live_and_goodbye = (answers + additional) if is_resp else []
    goodbyes = [r for r in live_and_goodbye if r["ttl"] == 0 and r["rtype"] != "OPT"]
    return {
        # --- keys shared with the DNS payload (same names / same meaning)
        "qname": qname, "qtype": qtype, "qtype_num": qtype_num,
        "rcode": _RCODE_NAMES.get(msg.rcode, str(msg.rcode)), "rcode_num": msg.rcode,
        "txn_id": msg.txid, "is_response": is_resp,
        "qd_count": len(msg.questions), "an_count": len(msg.answers),
        "ns_count": len(msg.authority), "ar_count": len(msg.additional),
        "labels": qlabels, "label_count": len(qlabels), "domain_length": len(qname),
        # --- mDNS-specific
        "service_type": sn.service_type, "instance_name": sn.instance,
        "is_meta_query": (not is_resp) and any(q["is_meta"] for q in questions),
        "opcode": msg.opcode, "authoritative": msg.authoritative, "truncated": msg.truncated,
        "questions": questions, "answers": answers, "authority": authority,
        "additional": additional, "known_answers": known,
        "is_probe": (not is_resp) and bool(authority),
        "is_goodbye": bool(goodbyes), "goodbye_count": len(goodbyes),
        "qu_requested": any(q["qu"] for q in questions),
        "is_multicast_dst": _is_group(dst_ip),
        "is_legacy_unicast_query": (not is_resp) and src_port != MDNS_PORT,
        "is_unicast_response": is_resp and not _is_any_multicast(dst_ip),
        "src_port": src_port, "dst_port": dst_port, "src_mac": src_mac,
        "payload_len": length,
    }


class MDNSParser(ProtocolParser):
    """Parse mDNS (UDP 5353) packets into NormalizedEvents."""

    protocol = PROTOCOL

    # ---- ProtocolParser API ------------------------------------------------
    def parse(self, packet: Any) -> Optional[NormalizedEvent]:
        """Return a NormalizedEvent for an mDNS packet, else None.

        None for: non-UDP/5353, no IP layer, malformed/truncated payloads.
        """
        try:
            return self._parse_inner(packet)
        except Exception:
            return None

    # ---- helpers -----------------------------------------------------------
    @staticmethod
    def handles(src_port: Optional[int], dst_port: Optional[int]) -> bool:
        """Tier 1: mDNS is UDP port 5353 (as source or destination)."""
        return MDNS_PORT in (src_port, dst_port)

    @classmethod
    def is_mdns_packet(cls, packet: Any) -> bool:
        """Cheap dispatcher test: UDP with port 5353 on either side."""
        try:
            if not packet.haslayer("UDP"):
                return False
            udp = packet["UDP"]
            return cls.handles(int(udp.sport), int(udp.dport))
        except Exception:
            return False

    def _parse_inner(self, packet: Any) -> Optional[NormalizedEvent]:
        if not hasattr(packet, "haslayer") or not packet.haslayer("UDP"):
            return None
        udp = packet["UDP"]
        src_port, dst_port = int(udp.sport), int(udp.dport)
        if not self.handles(src_port, dst_port):
            return None
        if packet.haslayer("IP"):
            ip = packet["IP"]
        elif packet.haslayer("IPv6"):
            ip = packet["IPv6"]
        else:
            return None
        mac = str(packet["Ether"].src) if packet.haslayer("Ether") else None
        pkt_time = float(getattr(packet, "time", 0.0))
        # same convention as DNSParser: naive local datetime from the epoch time
        timestamp = datetime.fromtimestamp(pkt_time) if pkt_time > 0 else datetime.now()
        return self.parse_datagram(bytes(udp.payload), timestamp=timestamp,
                                   src_ip=str(ip.src), dst_ip=str(ip.dst),
                                   src_port=src_port, dst_port=dst_port, src_mac=mac)

    def parse_datagram(self, data: bytes, *, timestamp: Any, src_ip: Optional[str],
                       dst_ip: Optional[str], src_port: int = MDNS_PORT,
                       dst_port: int = MDNS_PORT,
                       src_mac: Optional[str] = None) -> Optional[NormalizedEvent]:
        """Decode a raw UDP payload (for replay/tests); None if not mDNS/malformed."""
        if not self.handles(src_port, dst_port):
            return None
        try:
            msg = parse_message(bytes(data))
        except MDNSWireError:
            return None
        payload = build_payload(msg, src_ip=src_ip, dst_ip=dst_ip, src_port=src_port,
                                dst_port=dst_port, src_mac=src_mac, length=len(data))
        return NormalizedEvent(
            timestamp=timestamp, protocol=PROTOCOL,
            src_ip=src_ip, dst_ip=dst_ip, src_port=src_port, dst_port=dst_port,
            event_type="response" if msg.is_response else "query",
            payload=payload,
        )


_DEFAULT_PARSER = MDNSParser()


def get_parser() -> MDNSParser:
    return _DEFAULT_PARSER

#converts raw Scapy packets to NormalizedEvents.
# It is stateless; cross-packet analysis (frequency, correlation) belongs in the feature or detection layers.

from typing import Any, Optional, List
from datetime import datetime

from scapy.layers.inet import IP, UDP, TCP
from scapy.layers.dns import DNS, DNSQR, DNSRR

from snsa.protocols.interface import ProtocolParser
from snsa.events.schema import NormalizedEvent


# Scapy DNS rcode values → human-readable names
_RCODE_NAMES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

# Scapy DNS qtype values → human-readable names
_QTYPE_NAMES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    255: "ANY",
}


def _decode_name(raw_name: Any) -> str:
    """Decode a Scapy DNS name field to a clean lower-case string."""
    if isinstance(raw_name, bytes):
        name = raw_name.decode("utf-8", errors="replace")
    else:
        name = str(raw_name)
    # Remove trailing dot if present
    if name.endswith("."):
        name = name[:-1]
    return name.lower()


def _safe_len(field: Any) -> int:
    """Return len() of a Scapy PacketListField, defaulting to 0."""
    try:
        return len(field)
    except TypeError:
        return 0


def _extract_answers(dns_layer: DNS) -> List[dict]:
    """Extract answer records from a DNS response."""
    answers = []
    count = _safe_len(dns_layer.an)
    for i in range(count):
        try:
            rr = dns_layer.an[i]
        except (IndexError, TypeError):
            break
        rdata_raw = getattr(rr, "rdata", b"")
        # rdata can be an IP string or bytes depending on record type
        if isinstance(rdata_raw, bytes):
            rdata = _decode_name(rdata_raw)
        else:
            rdata = str(rdata_raw)
        answer = {
            "rrname": _decode_name(getattr(rr, "rrname", b"")),
            "rtype": _QTYPE_NAMES.get(getattr(rr, "type", 0), str(getattr(rr, "type", 0))),
            "ttl": int(getattr(rr, "ttl", 0)),
            "rdata": rdata,
        }
        answers.append(answer)
    return answers


class DNSParser(ProtocolParser):
    """Parse DNS packets into NormalizedEvents.

    Handles both DNS queries (QR=0) and DNS responses (QR=1).
    Packets that do not contain a DNS layer are silently skipped.
    Malformed DNS packets are caught and skipped with None.
    """

    def parse(self, packet: Any) -> Optional[NormalizedEvent]:
        """Extract DNS fields from *packet*.

        Returns None if the packet:
        - has no DNS layer
        - is malformed or unreadable
        """
        try:
            return self._parse_inner(packet)
        except Exception:
            # Malformed / truncated packets should not crash the pipeline
            return None

    def _parse_inner(self, packet: Any) -> Optional[NormalizedEvent]:
        """Core parsing logic, separated for testability."""
        if not hasattr(packet, "haslayer") or not packet.haslayer(DNS):
            return None

        dns = packet[DNS]

        # --- IP layer ---
        src_ip = dst_ip = None
        src_port = dst_port = None
        transport = "UDP"
        if packet.haslayer(IP):
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
        if packet.haslayer(UDP):
            src_port = int(packet[UDP].sport)
            dst_port = int(packet[UDP].dport)
            transport = "UDP"
        elif packet.haslayer(TCP):
            src_port = int(packet[TCP].sport)
            dst_port = int(packet[TCP].dport)
            transport = "TCP"

        # --- Query / Response distinction ---
        is_response = bool(dns.qr)
        event_type = "response" if is_response else "query"

        # --- Query section ---
        # Scapy 2.7+ uses PacketListField; use len() not .qdcount
        qname = ""
        qtype_num = 0
        qtype = ""
        qd_count = _safe_len(dns.qd)
        if qd_count > 0:
            qr_section = dns.qd[0]
            qname = _decode_name(getattr(qr_section, "qname", b""))
            qtype_num = int(getattr(qr_section, "qtype", 0))
            qtype = _QTYPE_NAMES.get(qtype_num, str(qtype_num))

        # --- Response code ---
        rcode_num = int(dns.rcode)
        rcode = _RCODE_NAMES.get(rcode_num, str(rcode_num))

        # --- Transaction ID ---
        txn_id = int(dns.id)

        # --- Labels ---
        labels = [lbl for lbl in qname.split(".") if lbl] if qname else []

        # --- Section counts ---
        an_count = _safe_len(dns.an)
        ns_count = _safe_len(dns.ns)
        ar_count = _safe_len(dns.ar)

        # --- Answers (responses only) ---
        answers = []
        if is_response and an_count > 0:
            answers = _extract_answers(dns)

        # --- Build payload ---
        payload = {
            "qname": qname,
            "qtype": qtype,
            "qtype_num": qtype_num,
            "rcode": rcode,
            "rcode_num": rcode_num,
            "txn_id": txn_id,
            "transport": transport,
            "is_response": is_response,
            "qd_count": qd_count,
            "an_count": an_count,
            "ns_count": ns_count,
            "ar_count": ar_count,
            "labels": labels,
            "label_count": len(labels),
            "domain_length": len(qname),
        }
        if answers:
            payload["answers"] = answers

        # --- Timestamp ---
        # Scapy packets carry a float epoch timestamp
        pkt_time = float(getattr(packet, "time", 0.0))
        if pkt_time > 0:
            timestamp = datetime.fromtimestamp(pkt_time)
        else:
            timestamp = datetime.now()

        return NormalizedEvent(
            timestamp=timestamp,
            protocol="DNS",
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            event_type=event_type,
            payload=payload,
        )

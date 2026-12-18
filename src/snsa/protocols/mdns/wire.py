"""Minimal, dependency-free DNS wire decoder for mDNS (RFC 6762 / 1035).

Robustness rules: bounds-checked everywhere, compression-pointer loops are
rejected, record counts are capped, malformed input raises MDNSWireError and
never IndexError/struct.error.
"""

import ipaddress
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .names import labels_to_name

MAX_RECORDS = 1024
MAX_NAME_OCTETS = 255
CACHE_FLUSH_BIT = 0x8000
QU_BIT = 0x8000

TYPE_NAMES: Dict[int, str] = {
    1: "A", 5: "CNAME", 12: "PTR", 16: "TXT", 28: "AAAA", 33: "SRV",
    41: "OPT", 47: "NSEC", 255: "ANY",
}


class MDNSWireError(ValueError):
    pass


def type_name(t: int) -> str:
    return TYPE_NAMES.get(t, f"TYPE{t}")


@dataclass
class Question:
    labels: List[str]
    name: str
    qtype: int
    qclass: int
    qu: bool


@dataclass
class Record:
    labels: List[str]
    name: str
    rtype: int
    rclass: int
    cache_flush: bool
    ttl: int
    rdata: str
    section: str
    srv: Optional[Dict[str, object]] = None
    txt: Optional[List[str]] = None
    target_labels: Optional[List[str]] = None  # PTR/CNAME/SRV target

    @property
    def rtype_name(self) -> str:
        return type_name(self.rtype)


@dataclass
class Message:
    txid: int
    flags: int
    questions: List[Question] = field(default_factory=list)
    answers: List[Record] = field(default_factory=list)
    authority: List[Record] = field(default_factory=list)
    additional: List[Record] = field(default_factory=list)

    @property
    def is_response(self) -> bool:
        return bool(self.flags & 0x8000)

    @property
    def opcode(self) -> int:
        return (self.flags >> 11) & 0xF

    @property
    def authoritative(self) -> bool:
        return bool(self.flags & 0x0400)

    @property
    def truncated(self) -> bool:
        return bool(self.flags & 0x0200)

    @property
    def rcode(self) -> int:
        return self.flags & 0xF


def decode_name(buf: bytes, offset: int) -> Tuple[List[str], int]:
    labels: List[str] = []
    pos, end, total = offset, None, 0
    seen = set()
    while True:
        if pos >= len(buf):
            raise MDNSWireError("name runs past end of message")
        ln = buf[pos]
        if ln == 0:
            pos += 1
            if end is None:
                end = pos
            break
        top = ln & 0xC0
        if top == 0xC0:
            if pos + 1 >= len(buf):
                raise MDNSWireError("truncated compression pointer")
            ptr = ((ln & 0x3F) << 8) | buf[pos + 1]
            if end is None:
                end = pos + 2
            if ptr in seen or ptr >= len(buf):
                raise MDNSWireError("bad or looping compression pointer")
            seen.add(ptr)
            pos = ptr
            continue
        if top != 0:
            raise MDNSWireError("reserved label type")
        pos += 1
        if pos + ln > len(buf):
            raise MDNSWireError("label runs past end of message")
        total += ln + 1
        if total > MAX_NAME_OCTETS:
            raise MDNSWireError("name too long")
        labels.append(buf[pos:pos + ln].decode("utf-8", "replace"))
        pos += ln
    return labels, end


def _parse_question(buf: bytes, off: int) -> Tuple[Question, int]:
    labels, off = decode_name(buf, off)
    if off + 4 > len(buf):
        raise MDNSWireError("truncated question")
    qtype, qclass = struct.unpack_from("!HH", buf, off)
    return Question(labels, labels_to_name(labels), qtype,
                    qclass & 0x7FFF, bool(qclass & QU_BIT)), off + 4


def _parse_record(buf: bytes, off: int, section: str) -> Tuple[Record, int]:
    labels, off = decode_name(buf, off)
    if off + 10 > len(buf):
        raise MDNSWireError("truncated record header")
    rtype, rclass, ttl, rdlen = struct.unpack_from("!HHIH", buf, off)
    rd_start = off + 10
    rd_end = rd_start + rdlen
    if rd_end > len(buf):
        raise MDNSWireError("rdata runs past end of message")
    rec = Record(labels, labels_to_name(labels), rtype, rclass & 0x7FFF,
                 bool(rclass & CACHE_FLUSH_BIT) and rtype != 41, ttl, "", section)
    if rtype == 1:
        if rdlen != 4:
            raise MDNSWireError("bad A rdata length")
        rec.rdata = str(ipaddress.IPv4Address(buf[rd_start:rd_end]))
    elif rtype == 28:
        if rdlen != 16:
            raise MDNSWireError("bad AAAA rdata length")
        rec.rdata = str(ipaddress.IPv6Address(buf[rd_start:rd_end]))
    elif rtype in (12, 5):
        tl, nxt = decode_name(buf, rd_start)
        if nxt > rd_end:
            raise MDNSWireError("name overruns rdata")
        rec.target_labels, rec.rdata = tl, labels_to_name(tl)
    elif rtype == 33:
        if rdlen < 7:
            raise MDNSWireError("bad SRV rdata length")
        prio, weight, port = struct.unpack_from("!HHH", buf, rd_start)
        tl, nxt = decode_name(buf, rd_start + 6)
        if nxt > rd_end:
            raise MDNSWireError("SRV target overruns rdata")
        target = labels_to_name(tl)
        rec.target_labels = tl
        rec.srv = {"priority": prio, "weight": weight, "port": port, "target": target}
        rec.rdata = f"{target}:{port}"
    elif rtype == 16:
        strings: List[str] = []
        p = rd_start
        while p < rd_end:
            ln = buf[p]
            p += 1
            if p + ln > rd_end:
                raise MDNSWireError("TXT string overruns rdata")
            if ln:
                strings.append(buf[p:p + ln].decode("utf-8", "replace"))
            p += ln
        rec.txt = strings
        rec.rdata = ";".join(strings)
    else:
        rec.rdata = buf[rd_start:min(rd_end, rd_start + 32)].hex()
    return rec, rd_end


def parse_message(data: bytes) -> Message:
    if len(data) < 12:
        raise MDNSWireError("shorter than DNS header")
    txid, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", data, 0)
    total = an + ns + ar
    if qd + total > MAX_RECORDS:
        raise MDNSWireError("record count exceeds parser cap")
    if 12 + qd * 5 + total * 11 > len(data):
        raise MDNSWireError("record counts inconsistent with message length")
    msg = Message(txid, flags)
    off = 12
    for _ in range(qd):
        q, off = _parse_question(data, off)
        msg.questions.append(q)
    for count, section, dest in ((an, "answer", msg.answers),
                                 (ns, "authority", msg.authority),
                                 (ar, "additional", msg.additional)):
        for _ in range(count):
            rec, off = _parse_record(data, off, section)
            dest.append(rec)
    return msg

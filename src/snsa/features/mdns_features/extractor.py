"""Stateless per-event mDNS feature extraction.

Everything here is derived from one NormalizedEvent only.  Relationships
*between* events (conflicts, flush-then-claim, solicitation, rates) belong to
``MDNSState``.  All keys are ``mdns_``-prefixed so the dict can be merged into
a shared features mapping without colliding with other protocols.
"""

import re
from typing import Any, Dict, List, Tuple

from snsa.events.schema import NormalizedEvent
from snsa.features.interface import FeatureExtractor
from snsa.protocols.mdns.constants import is_mdns_protocol
from snsa.protocols.mdns.names import ascii_lower, parse_service_name

_HEX = re.compile(r"^[0-9a-f]+$")


def shannon_entropy(s: str) -> float:
    import math
    if not s:
        return 0.0
    data = s.encode("utf-8", "replace")
    n = len(data)
    counts: Dict[int, int] = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def txt_value_text(txt: List[str]) -> str:
    """Concatenate TXT attribute *values* (text after the first '=')."""
    parts = []
    for s in txt:
        k, sep, v = s.partition("=")
        parts.append(v if sep else s)
    return "".join(parts)


def label_stats(label: str) -> Dict[str, Any]:
    low = ascii_lower(label)
    n = len(low)
    hexlike = bool(n) and bool(_HEX.match(low)) and any(c.isdigit() for c in low) \
        and any(c.isalpha() for c in low)
    return {
        "has_space": any(c.isspace() for c in label),
        "length": n,
        "entropy": shannon_entropy(low),
        "digit_ratio": (sum(c.isdigit() for c in low) / n) if n else 0.0,
        "hexlike": hexlike,
    }


def build_claims(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Responsible-owner claims carried by a *response* (answers+additional).

    Authority records (probes) and known answers are never claims.
    """
    recs = list(payload.get("answers", [])) + list(payload.get("additional", []))
    # A and AAAA are separate unique RRsets (RFC 6762 s8), so host claims are
    # tracked per (name, record type): an IPv4 announcement never "conflicts"
    # with an IPv6 one.
    host_live: Dict[Tuple[str, str], Dict[str, Any]] = {}
    host_bye: Dict[Tuple[str, str], List[str]] = {}
    addr_by_name: Dict[str, List[str]] = {}
    for r in recs:
        if r["rtype"] in ("A", "AAAA"):
            name = ascii_lower(r["rrname"])
            hk = (name, r["rtype"])
            if r["ttl"] == 0:
                host_bye.setdefault(hk, []).append(r["rdata"])
            else:
                h = host_live.setdefault(hk, {"addrs": [], "ttl": 0, "cf": False})
                h["addrs"].append(r["rdata"])
                h["ttl"] = max(h["ttl"], r["ttl"])
                h["cf"] = h["cf"] or r["cache_flush"]
                addr_by_name.setdefault(name, []).append(r["rdata"])
    claims: List[Dict[str, Any]] = []
    for r in recs:
        if r["rtype"] == "SRV":
            sn = parse_service_name(r["labels"])
            target = ascii_lower(r.get("srv_target", ""))
            claims.append({
                "kind": "instance", "source": "SRV", "name": ascii_lower(r["rrname"]),
                "instance": sn.instance, "service_type": sn.service_type,
                "target": target, "port": r.get("srv_port"), "ttl": r["ttl"],
                "cache_flush": r["cache_flush"], "is_goodbye": r["ttl"] == 0,
                "addrs": tuple(sorted(set(addr_by_name.get(target, [])))),
            })
        elif r["rtype"] == "PTR":
            tl = r.get("target_labels")
            if not tl:
                continue
            owner = parse_service_name(r["labels"])
            if owner.is_meta:
                continue  # service-type enumeration, not an instance claim
            sn = parse_service_name(tl)
            if sn.instance is None:
                continue
            claims.append({
                "kind": "instance", "source": "PTR", "name": ascii_lower(r["rdata"]),
                "instance": sn.instance, "service_type": sn.service_type,
                "target": None, "port": None, "ttl": r["ttl"],
                "cache_flush": r["cache_flush"], "is_goodbye": r["ttl"] == 0,
                "addrs": (),
            })
    for (name, rtype), addrs in host_bye.items():
        claims.append({"kind": "host", "source": rtype, "name": name, "ttl": 0,
                       "is_goodbye": True, "addrs": (), "goodbye_addrs": tuple(sorted(set(addrs))),
                       "cache_flush": False, "target": None, "port": None})
    for (name, rtype), h in host_live.items():
        claims.append({"kind": "host", "source": rtype, "name": name, "ttl": h["ttl"],
                       "is_goodbye": False, "addrs": tuple(sorted(set(h["addrs"]))),
                       "goodbye_addrs": (), "cache_flush": h["cf"],
                       "target": None, "port": None})
    return claims


def build_advertisements(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    """One entry per advertised service instance (live SRV, else live PTR)."""
    recs = list(payload.get("answers", [])) + list(payload.get("additional", []))
    txt_by_name: Dict[str, List[str]] = {}
    for r in recs:
        if r["rtype"] == "TXT" and r["ttl"] > 0:
            txt_by_name.setdefault(ascii_lower(r["rrname"]), []).extend(r.get("txt", []))
    ads: Dict[str, Dict[str, Any]] = {}
    for r in recs:
        if r["rtype"] == "SRV" and r["ttl"] > 0:
            sn = parse_service_name(r["labels"])
            if sn.instance is None:
                continue
            name = ascii_lower(r["rrname"])
            ads[name] = {"name": name, "instance": sn.instance, "service_type": sn.service_type,
                         "port": r.get("srv_port"), "target": ascii_lower(r.get("srv_target", "")),
                         "ttl": r["ttl"], "source": "SRV"}
    for r in recs:
        if r["rtype"] == "PTR" and r["ttl"] > 0 and r.get("target_labels"):
            if parse_service_name(r["labels"]).is_meta:
                continue
            sn = parse_service_name(r["target_labels"])
            if sn.instance is None:
                continue
            name = ascii_lower(r["rdata"])
            ads.setdefault(name, {"name": name, "instance": sn.instance,
                                  "service_type": sn.service_type, "port": None,
                                  "target": None, "ttl": r["ttl"], "source": "PTR"})
    out = []
    for name, ad in ads.items():
        txt = txt_by_name.get(name, [])
        text = txt_value_text(txt)
        ad = dict(ad)
        ad["txt"] = txt
        ad["txt_len"] = len(text)
        ad["txt_entropy"] = shannon_entropy(text)
        ad["label_stats"] = label_stats(ad["instance"])
        out.append(ad)
    return out


class MDNSFeatureExtractor(FeatureExtractor):
    """Per-event mDNS features.  Returns ``{}`` for non-mDNS events (like the
    DNS extractor)."""

    def extract(self, event: NormalizedEvent) -> Dict[str, Any]:
        if not is_mdns_protocol(event.protocol):
            return {}
        p = event.payload
        is_resp = bool(p.get("is_response"))
        questions = p.get("questions", [])
        recs = list(p.get("answers", [])) + list(p.get("additional", []))
        ttls = [r["ttl"] for r in recs if r["rtype"] != "OPT"]
        probe = bool(p.get("is_probe"))
        enum_types: List[str] = []
        ptr_names: List[str] = []
        meta_count = 0
        other_ptr = 0
        if not is_resp and not probe:
            for q in questions:
                if q["qtype"] == "PTR":
                    ptr_names.append(ascii_lower(q["name"]))
                if q["is_meta"] and q["qtype"] in ("PTR", "ANY"):
                    meta_count += 1
                elif (q["qtype"] == "PTR" and q["service_type"] is not None
                      and q["instance_name"] is None):
                    enum_types.append(q["service_type"])
                elif q["qtype"] == "PTR":
                    other_ptr += 1   # e.g. reverse (in-addr.arpa) PTR sweeps
        anomalies: List[str] = []
        if p.get("opcode", 0) != 0:
            anomalies.append("nonzero_opcode")
        if p.get("rcode_num", 0) != 0:
            anomalies.append("nonzero_rcode")
        if is_resp and p.get("txn_id", 0) != 0 and not p.get("is_unicast_response"):
            anomalies.append("multicast_response_nonzero_id")
        answer_names = [ascii_lower(r["rrname"]) for r in p.get("answers", [])]
        names = sorted({ascii_lower(r["rrname"]) for r in recs})
        claims = build_claims(p) if is_resp else []
        ads = build_advertisements(p) if is_resp else []
        return {
            "mdns_is_response": is_resp,
            "mdns_is_query": not is_resp,
            "mdns_is_probe": probe,
            "mdns_is_goodbye": bool(p.get("is_goodbye")),
            "mdns_goodbye_count": int(p.get("goodbye_count", 0)),
            "mdns_is_multicast_dst": bool(p.get("is_multicast_dst")),
            "mdns_is_unicast_response": bool(p.get("is_unicast_response")),
            "mdns_qu_requested": bool(p.get("qu_requested")),
            "mdns_is_legacy_unicast_query": bool(p.get("is_legacy_unicast_query")),
            "mdns_meta_query_count": meta_count,
            "mdns_service_type_queries": enum_types,
            "mdns_enum_query_count": meta_count + len(enum_types) + other_ptr,
            "mdns_ptr_query_names": ptr_names,
            "mdns_query_names": sorted({ascii_lower(q["name"]) for q in questions}),
            "mdns_answer_names": answer_names,
            "mdns_record_names": names,
            "mdns_record_count": len(recs),
            "mdns_ttl_min": min(ttls) if ttls else None,
            "mdns_ttl_max": max(ttls) if ttls else None,
            "mdns_claims": claims,
            "mdns_advertisements": ads,
            "mdns_service_types_advertised": sorted(
                {a["service_type"] for a in ads if a["service_type"]}),
            "mdns_header_anomalies": anomalies,
            "mdns_entity_ip": event.src_ip,
        }

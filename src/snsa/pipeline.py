"""Shared SNSA packet processing pipeline for offline PCAP and live capture."""

from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

from snsa.capture.interface import CaptureSource
from snsa.detection.engine import DetectionEngine
from snsa.detection.rules.arp import register_arp_rules
from snsa.detection.rules.dhcp import register_dhcp_rules
from snsa.detection.rules.dns.dga import DNSDGARule
from snsa.detection.rules.dns.nxdomain import DNSNXDomainRule
from snsa.detection.rules.dns.suspicious_patterns import DNSSuspiciousPatternRule
from snsa.detection.rules.dns.tunneling import DNSTunnelingRule
from snsa.detection.rules.dns.tunneling_volume import DNSTunnelingVolumeRule
from snsa.detection.rules.dns.unusual_query import DNSUnusualQueryRule
from snsa.detection.rules.icmp import register_icmp_rules
from snsa.detection.rules.mdns import register_mdns_rules
from snsa.detection.rules.tls.tls_sni_dga import TLSSNIDGARule
from snsa.features.arp_features.extractor import ARPFeatureExtractor
from snsa.features.dhcp_features.extractor import DHCPFeatureExtractor
from snsa.features.dns_features.extractor import DNSFeatureExtractor
from snsa.features.icmp_features.extractor import ICMPFeatureExtractor
from snsa.features.mdns_features.extractor import MDNSFeatureExtractor
from snsa.protocols.arp.parser import ARPParser
from snsa.protocols.dhcp.parser import DHCPParser
from snsa.protocols.dns.parser import DNSParser
from snsa.protocols.icmp.parser import ICMPParser
from snsa.protocols.mdns.parser import MDNSParser
from snsa.protocols.tls.parser import TLSParser
from snsa.storage.sqlite_store import SQLiteStore

PROTOCOL_ORDER = ("mDNS", "DNS", "TLS", "ARP", "ICMP", "DHCP")

_RULE_STATES_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "detection",
    "rules",
    "rule_states.json",
)


def new_stats() -> Dict[str, Any]:
    return {
        "total_packets": 0,
        "dns_events": 0,
        "tls_events": 0,
        "arp_events": 0,
        "icmp_events": 0,
        "mdns_events": 0,
        "dhcp_events": 0,
        "skipped_packets": 0,
        "malformed_packets": 0,
        "queries": 0,
        "responses": 0,
        "tls_client_hellos": 0,
        "findings": 0,
        "findings_by_rule": {},
        "findings_by_severity": {},
        "unique_domains": set(),
        "unique_sources": set(),
    }


def build_pipeline(
    db_path: str, clear: bool = False
) -> Tuple[Dict[str, Any], Dict[str, Any], DetectionEngine, SQLiteStore]:
    """Assemble all pipeline components: (parsers, extractors, engine, store)."""
    parsers = {
        "mDNS": MDNSParser(),
        "DNS": DNSParser(),
        "TLS": TLSParser(),
        "ARP": ARPParser(),
        "ICMP": ICMPParser(),
        "DHCP": DHCPParser(),
    }
    extractors = {
        "mDNS": MDNSFeatureExtractor(),
        "DNS": DNSFeatureExtractor(),
        "ARP": ARPFeatureExtractor(),
        "ICMP": ICMPFeatureExtractor(),
        "DHCP": DHCPFeatureExtractor(),
    }

    engine = DetectionEngine(window_seconds=300)
    engine.add_rule(DNSTunnelingRule())
    engine.add_rule(DNSDGARule())
    engine.add_rule(DNSNXDomainRule(threshold=5, window_seconds=120))
    engine.add_rule(DNSUnusualQueryRule(threshold=20, window_seconds=60))
    engine.add_rule(DNSSuspiciousPatternRule())
    engine.add_rule(DNSTunnelingVolumeRule())
    engine.add_rule(TLSSNIDGARule())
    register_arp_rules(engine)
    register_icmp_rules(engine)
    register_mdns_rules(engine)
    register_dhcp_rules(engine)

    # Apply dashboard-persisted rule active/inactive states
    if os.path.exists(_RULE_STATES_PATH):
        try:
            with open(_RULE_STATES_PATH, "r", encoding="utf-8") as f:
                rule_states = json.load(f)
            if isinstance(rule_states, dict):
                for r in engine._rules:
                    if r.rule_id in rule_states:
                        r.enabled = bool(rule_states[r.rule_id])
        except Exception:
            pass

    store = SQLiteStore(db_path, clear=clear)
    return parsers, extractors, engine, store


def process_packet(
    pkt: Any,
    parsers: Dict[str, Any],
    extractors: Dict[str, Any],
    engine: DetectionEngine,
    store: SQLiteStore,
    stats: Optional[Dict[str, Any]] = None,
) -> Optional[Any]:
    """Parse one packet, extract features, run detection, and persist results."""
    if stats is not None:
        stats["total_packets"] += 1

    event = None
    # Check mDNS before DNS so UDP/5353 packets are not dissected as regular DNS
    for proto_name in PROTOCOL_ORDER:
        parser = parsers.get(proto_name)
        if parser is None:
            continue
        try:
            event = parser.parse(pkt)
        except Exception:
            if stats is not None:
                stats["malformed_packets"] += 1
            event = None
            break
        if event is not None:
            break

    if event is None:
        if stats is not None:
            stats["skipped_packets"] += 1
        return None

    try:
        if event.protocol == "DNS":
            if stats is not None:
                stats["dns_events"] += 1
                if event.event_type == "query":
                    stats["queries"] += 1
                else:
                    stats["responses"] += 1
                qname = event.payload.get("qname", "")
                if qname:
                    stats["unique_domains"].add(qname)
            features = extractors["DNS"].extract(event)
        elif event.protocol == "TLS":
            if stats is not None:
                stats["tls_events"] += 1
                stats["tls_client_hellos"] += 1
                sni = event.payload.get("sni", "")
                if sni:
                    stats["unique_domains"].add(sni)
            features = {}
        else:
            if stats is not None:
                key = f"{event.protocol.lower()}_events"
                stats[key] = stats.get(key, 0) + 1
            ext = extractors.get(event.protocol)
            features = ext.extract(event) if ext is not None else {}
    except Exception:
        features = {}

    if stats is not None and event.src_ip:
        stats["unique_sources"].add(event.src_ip)

    event_id = store.save_event(event)
    features["event_id"] = event_id

    # Skip detection for user-whitelisted DNS domains
    if event.protocol == "DNS":
        qname_val = (event.payload or {}).get("qname", "")
        if qname_val and store.is_domain_whitelisted(qname_val):
            return event

    findings = engine.process(event, features)
    for finding in findings:
        if finding.event_id is None:
            finding.event_id = event_id
        store.save_finding(finding)

    if event.protocol == "DNS":
        to_sync = []
        if features.get("is_matched_response") and features.get("transaction") is not None:
            to_sync.append(features["transaction"].to_evidence_dict())
        for exp_tx in features.get("expired_transactions") or []:
            to_sync.append(exp_tx.to_evidence_dict())
        if to_sync:
            store.update_transactions_evidence(to_sync)

    return event


def run_capture_pipeline(
    source: CaptureSource,
    db_path: str,
    clear: bool = False,
    *,
    prune_interval_packets: int = 500,
    keep_latest_events: int = 500,
    stop_event: Optional[threading.Event] = None,
    state_max_age_seconds: int = 3600,
) -> Dict[str, Any]:
    """Run the SNSA pipeline over any CaptureSource (PCAPReader or LiveCapture)."""
    parsers, extractors, engine, store = build_pipeline(db_path, clear=clear)
    engine.reset()
    stats = new_stats()
    t0 = time.time()
    last_event_ts: Optional[datetime] = None

    try:
        for pkt in source.read_packets():
            if stop_event is not None and stop_event.is_set():
                break
            ev = process_packet(pkt, parsers, extractors, engine, store, stats=stats)
            if ev is not None:
                last_event_ts = ev.timestamp

            if prune_interval_packets > 0 and stats["total_packets"] % prune_interval_packets == 0:
                ref_ts = last_event_ts or datetime.now(timezone.utc).replace(tzinfo=None)
                engine.prune(ref_ts, max_age_seconds=state_max_age_seconds)
                store.prune_events(keep_latest=keep_latest_events)
    finally:
        try:
            finalized_txs = engine.finalize(eof=True)
            if finalized_txs:
                store.update_transactions_evidence(
                    [tx.to_evidence_dict() for tx in finalized_txs]
                )
        except Exception:
            pass

        try:
            actual_findings = store.get_findings(limit=100000)
            stats["findings"] = len(actual_findings)
            stats["findings_by_rule"] = {}
            stats["findings_by_severity"] = {}
            for f in actual_findings:
                stats["findings_by_rule"][f.rule_id] = stats["findings_by_rule"].get(f.rule_id, 0) + 1
                stats["findings_by_severity"][f.severity] = stats["findings_by_severity"].get(f.severity, 0) + 1
        except Exception:
            pass

        try:
            store.prune_events(keep_latest=keep_latest_events)
            store.flush()
        except Exception:
            pass
        store.close()

    stats["elapsed_seconds"] = time.time() - t0
    stats["unique_domains_count"] = len(stats["unique_domains"])
    stats["unique_sources_count"] = len(stats["unique_sources"])
    del stats["unique_domains"]
    del stats["unique_sources"]
    return stats

"""Lightweight HTTP server for the SNSA dashboard.

Serves static HTML/CSS/JS and exposes a JSON API over the
SQLiteStore.  Uses only Python stdlib — no Flask, Django, etc.

The dashboard is a pure presentation layer.  It does NOT import
Scapy, run detection rules, or parse PCAP files.

Usage:
    python -m snsa.dashboard.server --db path/to/snsa.db --port 8080
"""

import json
import os
import sys
import sqlite3
import argparse
from http.server import HTTPServer, SimpleHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

# ── We import only the storage layer — never parsers or detection ──
_STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
_RULE_STATES_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "detection", "rules", "rule_states.json"
)


def _load_rule_states() -> Dict[str, bool]:
    if not os.path.exists(_RULE_STATES_PATH):
        return {}
    try:
        with open(_RULE_STATES_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return {str(k): bool(v) for k, v in data.items()}
    except Exception:
        pass
    return {}


def _save_rule_states(states: Dict[str, bool]) -> None:
    os.makedirs(os.path.dirname(_RULE_STATES_PATH), exist_ok=True)
    with open(_RULE_STATES_PATH, "w", encoding="utf-8") as f:
        json.dump(states, f, indent=2)


class _ReadOnlyDB:
    """Thin read-only wrapper around a SQLite DB.

    This deliberately does NOT import NormalizedEvent or Finding
    so the dashboard layer stays decoupled from model internals.
    It returns plain dicts suitable for JSON serialization.
    """

    def __init__(self, db_path: str) -> None:
        self._conn = sqlite3.connect(db_path, timeout=30.0, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA busy_timeout=10000;")
        self._conn.row_factory = sqlite3.Row
        try:
            self._conn.execute(
                """CREATE TABLE IF NOT EXISTS whitelisted_domains (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain     TEXT    NOT NULL UNIQUE,
                    created_at TEXT    NOT NULL
                );"""
            )
            self._conn.commit()
        except Exception:
            pass
        try:
            cols = [col[1] for col in self._conn.execute("PRAGMA table_info(findings)").fetchall()]
            self._has_tx_col = "transaction_id" in cols
            self._has_status_col = "status" in cols
            self._has_closed_at_col = "closed_at" in cols
        except Exception:
            self._has_tx_col = False
            self._has_status_col = False
            self._has_closed_at_col = False

    # ── stats ──

    def stats(self) -> Dict[str, Any]:
        c = self._conn
        total_events = c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        total_queries = c.execute(
            "SELECT COUNT(*) FROM events WHERE event_type='query'"
        ).fetchone()[0]
        total_responses = c.execute(
            "SELECT COUNT(*) FROM events WHERE event_type='response'"
        ).fetchone()[0]
        total_findings = c.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        high_critical = c.execute(
            "SELECT COUNT(*) FROM findings WHERE severity IN ('High','Critical')"
        ).fetchone()[0]
        unique_sources = c.execute(
            "SELECT COUNT(DISTINCT src_ip) FROM events WHERE src_ip IS NOT NULL"
        ).fetchone()[0]
        
        protocols = c.execute(
            "SELECT protocol, COUNT(*) as c FROM events GROUP BY protocol"
        ).fetchall()
        protocol_distribution = [{"protocol": r["protocol"], "count": r["c"]} for r in protocols]
        # Ensure other major protocols show up as 0 if they have no events yet
        found = {p["protocol"] for p in protocol_distribution}
        for p in ["DNS", "TLS", "ARP", "DHCP", "mDNS", "ICMP"]:
            if p not in found:
                protocol_distribution.append({"protocol": p, "count": 0})

        closed_alerts = 0
        tx_expr = "COALESCE(transaction_id, CAST(event_id AS TEXT), CAST(id AS TEXT))" if getattr(self, "_has_tx_col", False) else "IFNULL(event_id, id)"
        if getattr(self, "_has_status_col", False):
            try:
                rows = c.execute(
                    f"""SELECT {tx_expr} FROM findings
                       GROUP BY {tx_expr}
                       HAVING SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END) = 0"""
                ).fetchall()
                closed_alerts = len(rows)
            except Exception:
                closed_alerts = 0

        return {
            "total_events": total_events,
            "total_queries": total_queries,
            "total_responses": total_responses,
            "total_findings": total_findings,
            "high_critical": high_critical,
            "unique_sources": unique_sources,
            "closed_alerts": closed_alerts,
            "protocol_distribution": protocol_distribution
        }

    # ── events ──

    def events(self, protocol=None, event_type=None, src_ip=None, host=None,
               start=None, end=None, search=None, limit=200, offset=0) -> List[Dict]:
        q = "SELECT * FROM events WHERE 1=1"
        p: list = []
        if protocol:
            q += " AND protocol=?"; p.append(protocol)
        if event_type:
            q += " AND event_type=?"; p.append(event_type)
        if host:
            q += " AND (src_ip=? OR dst_ip=?)"; p.extend([host, host])
        elif src_ip:
            q += " AND (src_ip=? OR dst_ip=?)"; p.extend([src_ip, src_ip])
        if start:
            s_val = start.rstrip("Z")
            q += " AND timestamp >= ?"; p.append(s_val)
        if end:
            e_val = end.rstrip("Z")
            if len(e_val) == 19:
                e_val = e_val + ".999999"
            q += " AND timestamp <= ?"; p.append(e_val)
        if search:
            q += " AND payload LIKE ?"; p.append(f"%{search}%")
        q += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
        p.extend([limit, offset])
        rows = self._conn.execute(q, p).fetchall()
        return [self._event_row(r) for r in rows]

    def event_count(self, protocol=None, event_type=None) -> int:
        q = "SELECT COUNT(*) FROM events WHERE 1=1"
        p: list = []
        if protocol:
            q += " AND protocol=?"; p.append(protocol)
        if event_type:
            q += " AND event_type=?"; p.append(event_type)
        return self._conn.execute(q, p).fetchone()[0]

    # ── findings ──

    def findings(self, protocol=None, severity=None, rule_id=None,
                 search=None, status=None, limit=200, offset=0) -> List[Dict]:
        q = "SELECT * FROM findings WHERE 1=1"
        p: list = []
        if protocol:
            q += " AND protocol=?"; p.append(protocol)
        if severity:
            q += " AND severity=?"; p.append(severity)
        if rule_id:
            q += " AND rule_id=?"; p.append(rule_id)
        if status and getattr(self, "_has_status_col", False):
            q += " AND status=?"; p.append(status)
        if search:
            q += " AND (reason LIKE ? OR evidence LIKE ?)"
            p.extend([f"%{search}%", f"%{search}%"])
        q += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
        p.extend([limit, offset])
        rows = self._conn.execute(q, p).fetchall()
        return [self._finding_row(r) for r in rows]

    def finding_count(self, protocol=None, severity=None, status=None) -> int:
        q = "SELECT COUNT(*) FROM findings WHERE 1=1"
        p: list = []
        if protocol:
            q += " AND protocol=?"; p.append(protocol)
        if severity:
            q += " AND severity=?"; p.append(severity)
        if status and getattr(self, "_has_status_col", False):
            q += " AND status=?"; p.append(status)
        return self._conn.execute(q, p).fetchone()[0]

    # ── per-event alerts ──

    def event_alerts(self, protocol=None, severity=None, search=None, status=None,
                     limit=500, offset=0) -> Dict[str, Any]:
        c = self._conn
        tx_expr = "COALESCE(transaction_id, CAST(event_id AS TEXT), CAST(id AS TEXT))" if getattr(self, "_has_tx_col", False) else "IFNULL(event_id, id)"
        f_tx_expr = "COALESCE(f.transaction_id, CAST(f.event_id AS TEXT), CAST(f.id AS TEXT))" if getattr(self, "_has_tx_col", False) else "IFNULL(f.event_id, f.id)"
        has_status = getattr(self, "_has_status_col", False)

        status_case = "CASE WHEN SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END) > 0 THEN 'open' ELSE 'closed' END" if has_status else "'open'"
        f_status_case = "CASE WHEN SUM(CASE WHEN f.status = 'open' THEN 1 ELSE 0 END) > 0 THEN 'open' ELSE 'closed' END" if has_status else "'open'"

        summary_query = f"""
        WITH ea AS (
            SELECT 
                {tx_expr} as eid,
                CASE 
                    WHEN SUM(CASE WHEN severity = 'Critical' THEN 1 ELSE 0 END) > 0 THEN 'Critical'
                    WHEN SUM(CASE WHEN severity = 'High' THEN 1 ELSE 0 END) > 0 THEN 'High'
                    WHEN SUM(CASE WHEN severity = 'Medium' THEN 1 ELSE 0 END) > 0 THEN 'Medium'
                    ELSE 'Low'
                END as max_sev,
                {status_case} as alert_status
            FROM findings
            WHERE (? IS NULL OR protocol = ?)
            GROUP BY {tx_expr}
            HAVING (? IS NULL OR alert_status = ?)
        )
        SELECT 
            COUNT(*) as total,
            SUM(CASE WHEN max_sev = 'Critical' THEN 1 ELSE 0 END) as critical,
            SUM(CASE WHEN max_sev = 'High' THEN 1 ELSE 0 END) as high,
            SUM(CASE WHEN max_sev = 'Medium' THEN 1 ELSE 0 END) as medium,
            SUM(CASE WHEN max_sev = 'Low' THEN 1 ELSE 0 END) as low
        FROM ea
        """
        proto_param = protocol if protocol else None
        status_param = status if status else None
        s_row = c.execute(summary_query, (proto_param, proto_param, status_param, status_param)).fetchone()
        summary = {
            "total": s_row[0] or 0,
            "critical": s_row[1] or 0,
            "high": s_row[2] or 0,
            "medium": s_row[3] or 0,
            "low": s_row[4] or 0,
        }

        q = f"""
        SELECT 
            {f_tx_expr} as alert_id,
            f.event_id,
            MAX(f.timestamp) as timestamp,
            MAX(f.protocol) as protocol,
            COALESCE(MAX(f.entity_ip), MAX(f.src_ip), 'unknown') as entity_ip,
            MAX(f.src_ip) as src_ip,
            MAX(f.dst_ip) as dst_ip,
            COALESCE(
                NULLIF(MAX(json_extract(f.evidence, '$.qname')), ''),
                NULLIF(MAX(json_extract(f.evidence, '$.transaction.qname')), ''),
                NULLIF(MAX(json_extract(f.evidence, '$.latest_qname')), ''),
                NULLIF(MAX(json_extract(f.evidence, '$.sni')), ''),
                NULLIF(MAX(json_extract(f.evidence, '$.sld')), ''),
                '—'
            ) as domain,
            CASE 
                WHEN SUM(CASE WHEN f.severity = 'Critical' THEN 1 ELSE 0 END) > 0 THEN 'Critical'
                WHEN SUM(CASE WHEN f.severity = 'High' THEN 1 ELSE 0 END) > 0 THEN 'High'
                WHEN SUM(CASE WHEN f.severity = 'Medium' THEN 1 ELSE 0 END) > 0 THEN 'Medium'
                ELSE 'Low'
            END as max_severity,
            GROUP_CONCAT(DISTINCT f.rule_id) as rules,
            COUNT(f.id) as finding_count,
            GROUP_CONCAT(f.detection_id) as detection_ids,
            GROUP_CONCAT(f.reason, ' | ') as combined_reason,
            {f_status_case} as alert_status
        FROM findings f
        WHERE 1=1
        """
        params: list = []
        if protocol:
            q += " AND f.protocol = ?"
            params.append(protocol)
        if search:
            q += " AND (f.reason LIKE ? OR f.evidence LIKE ? OR f.src_ip LIKE ? OR f.dst_ip LIKE ?)"
            params.extend([f"%{search}%", f"%{search}%", f"%{search}%", f"%{search}%"])

        q += f" GROUP BY {f_tx_expr} HAVING 1=1"
        
        if severity:
            q += " AND max_severity = ?"
            params.append(severity)
        if status:
            q += " AND alert_status = ?"
            params.append(status)

        q += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        rows = c.execute(q, params).fetchall()
        alerts = []
        for r in rows:
            alerts.append({
                "alert_id": r[0],
                "event_id": r[1],
                "timestamp": r[2],
                "protocol": r[3],
                "entity_ip": r[4],
                "src_ip": r[5],
                "dst_ip": r[6],
                "domain": r[7],
                "severity": r[8],
                "rules": r[9].split(",") if r[9] else [],
                "finding_count": r[10],
                "detection_ids": r[11].split(",") if r[11] else [],
                "reason": r[12],
                "status": r[13],
            })

        return {
            "summary": summary,
            "alerts": alerts,
        }

    def update_alert_status(self, detection_ids: List[str], status: str) -> Dict[str, Any]:
        """Update status of findings associated with given detection_ids or alert_ids."""
        if status not in ("open", "closed"):
            return {"error": f"Invalid status: {status!r}. Must be 'open' or 'closed'"}
        if not detection_ids:
            return {"error": "detection_ids is empty"}

        closed_at = datetime.now(timezone.utc).replace(tzinfo=None).isoformat() if status == "closed" else None
        placeholders = ",".join("?" for _ in detection_ids)
        c = self._conn.cursor()
        f_tx_expr = "COALESCE(transaction_id, CAST(event_id AS TEXT), CAST(id AS TEXT))" if getattr(self, "_has_tx_col", False) else "IFNULL(event_id, id)"

        c.execute(
            f"""UPDATE findings
                SET status = ?, closed_at = ?
                WHERE detection_id IN ({placeholders})
                   OR {f_tx_expr} IN ({placeholders})
                   OR CAST(event_id AS TEXT) IN ({placeholders})
                   OR CAST(id AS TEXT) IN ({placeholders})""",
            [status, closed_at] + list(detection_ids) * 4
        )
        self._conn.commit()
        return {"status": "success", "updated": c.rowcount, "new_status": status, "closed_at": closed_at}

        return {
            "summary": summary,
            "alerts": alerts,
        }

    def alert_detail(self, event_id=None, detection_ids=None) -> Dict[str, Any]:
        c = self._conn
        event_data = None
        if event_id:
            try:
                e_row = c.execute("SELECT * FROM events WHERE id = ?", (int(event_id),)).fetchone()
                if e_row:
                    event_data = self._event_row(e_row)
            except Exception:
                pass

        findings_list = []
        if detection_ids:
            ids = [d.strip() for d in detection_ids.split(",") if d.strip()]
            if ids:
                placeholders = ",".join("?" for _ in ids)
                f_rows = c.execute(f"SELECT * FROM findings WHERE detection_id IN ({placeholders})", ids).fetchall()
                findings_list = [self._finding_row(r) for r in f_rows]
        elif event_id:
            f_rows = c.execute("SELECT * FROM findings WHERE event_id = ?", (int(event_id),)).fetchall()
            findings_list = [self._finding_row(r) for r in f_rows]

        # If findings reference a response_event_id or query_event_id from transaction, retrieve both
        response_event_data = None
        for f in findings_list:
            ev = f.get("evidence", {}) or {}
            tx = ev.get("transaction", {}) or {}
            resp_id = tx.get("response_event_id")
            if resp_id and not response_event_data:
                try:
                    re_row = c.execute("SELECT * FROM events WHERE id = ?", (int(resp_id),)).fetchone()
                    if re_row:
                        response_event_data = self._event_row(re_row)
                except Exception:
                    pass
            qry_id = tx.get("query_event_id")
            if qry_id and not event_data:
                try:
                    qe_row = c.execute("SELECT * FROM events WHERE id = ?", (int(qry_id),)).fetchone()
                    if qe_row:
                        event_data = self._event_row(qe_row)
                except Exception:
                    pass

        return {
            "event": event_data,
            "response_event": response_event_data,
            "findings": findings_list,
        }

    # ── DNS analysis ──

    def dns_analysis(self) -> Dict[str, Any]:
        c = self._conn
        total_queries = c.execute(
            "SELECT COUNT(*) FROM events WHERE event_type='query'"
        ).fetchone()[0]
        total_responses = c.execute(
            "SELECT COUNT(*) FROM events WHERE event_type='response'"
        ).fetchone()[0]
        nxdomain = c.execute(
            "SELECT COUNT(*) FROM events WHERE "
            "json_extract(payload, '$.rcode')='NXDOMAIN'"
        ).fetchone()[0]
        unique_domains = c.execute(
            "SELECT COUNT(DISTINCT json_extract(payload, '$.qname')) FROM events"
        ).fetchone()[0]

        # Top queried domains
        top_domains = c.execute(
            "SELECT json_extract(payload, '$.qname') as d, COUNT(*) as c "
            "FROM events WHERE event_type='query' "
            "GROUP BY d ORDER BY c DESC LIMIT 10"
        ).fetchall()

        # Query types
        qtypes = c.execute(
            "SELECT json_extract(payload, '$.qtype') as qt, COUNT(*) as c "
            "FROM events WHERE event_type='query' "
            "GROUP BY qt ORDER BY c DESC"
        ).fetchall()

        # Top source hosts
        top_sources = c.execute(
            "SELECT src_ip, COUNT(*) as c FROM events "
            "WHERE src_ip IS NOT NULL GROUP BY src_ip ORDER BY c DESC LIMIT 10"
        ).fetchall()

        # Findings by severity
        sev_dist = c.execute(
            "SELECT severity, COUNT(*) as c FROM findings "
            "GROUP BY severity ORDER BY c DESC"
        ).fetchall()

        # Findings by rule
        rule_dist = c.execute(
            "SELECT rule_id, COUNT(*) as c FROM findings "
            "GROUP BY rule_id ORDER BY c DESC"
        ).fetchall()

        return {
            "total_queries": total_queries,
            "total_responses": total_responses,
            "nxdomain_count": nxdomain,
            "unique_domains": unique_domains,
            "top_domains": [{"domain": r[0], "count": r[1]} for r in top_domains],
            "query_types": [{"qtype": r[0], "count": r[1]} for r in qtypes],
            "top_sources": [{"src_ip": r[0], "count": r[1]} for r in top_sources],
            "severity_distribution": [{"severity": r[0], "count": r[1]} for r in sev_dist],
            "rule_distribution": [{"rule_id": r[0], "count": r[1]} for r in rule_dist],
        }

    # ── DNS domain whitelist ──

    @staticmethod
    def _normalize_domain(domain: str) -> str:
        return str(domain or "").strip().lower().rstrip(".")

    def get_whitelisted_domains(self) -> List[Dict[str, str]]:
        rows = self._conn.execute(
            "SELECT domain, created_at FROM whitelisted_domains ORDER BY id DESC"
        ).fetchall()
        return [{"domain": r["domain"], "created_at": r["created_at"]} for r in rows]

    def add_whitelisted_domain(self, domain: str) -> str:
        norm = self._normalize_domain(domain)
        if not norm:
            raise ValueError("Domain cannot be empty")
        now_iso = datetime.now(timezone.utc).replace(tzinfo=None).isoformat()
        self._conn.execute(
            "INSERT OR IGNORE INTO whitelisted_domains (domain, created_at) VALUES (?, ?)",
            (norm, now_iso),
        )
        self._conn.commit()
        return norm

    def remove_whitelisted_domain(self, domain: str) -> bool:
        norm = self._normalize_domain(domain)
        if not norm:
            return False
        cur = self._conn.execute(
            "DELETE FROM whitelisted_domains WHERE domain = ?", (norm,)
        )
        self._conn.commit()
        return cur.rowcount > 0

    # ── rules info (static — no DB needed) ──

    @staticmethod
    def rules_info() -> List[Dict]:
        states = _load_rule_states()
        rules = [
            # ── DNS (6 rules) ──
            {
                "rule_id": "dns_tunneling",
                "name": "DNS Tunneling Detection",
                "description": "Detects possible DNS tunneling by examining subdomain entropy, domain length, label structure, and TXT query usage.",
                "severity": "Medium / High",
                "protocol": "DNS",
                "enabled": True,
            },
            {
                "rule_id": "dns_dga",
                "name": "DGA-like Domain Detection",
                "description": "Identifies domains exhibiting characteristics of algorithmically generated names — high entropy, consonant density, digit ratio, and unusual length patterns.",
                "severity": "Medium",
                "protocol": "DNS",
                "enabled": True,
            },
            {
                "rule_id": "dns_nxdomain_anomaly",
                "name": "NXDOMAIN Anomaly Detection",
                "description": "Detects abnormal rates of NXDOMAIN responses from a single source within a sliding time window, indicating possible DGA probing or reconnaissance.",
                "severity": "Medium",
                "protocol": "DNS",
                "enabled": True,
            },
            {
                "rule_id": "dns_unusual_query",
                "name": "Unusual Query Behaviour",
                "description": "Detects abnormal query volume from a single source IP within a configurable time window, indicating possible automated scanning or malware check-in.",
                "severity": "Low",
                "protocol": "DNS",
                "enabled": True,
            },
            {
                "rule_id": "dns_suspicious_pattern",
                "name": "Suspicious DNS Patterns",
                "description": "Detects combinations of suspicious DNS attributes including ANY queries, deep subdomain nesting, numeric-only labels, and low-TTL responses.",
                "severity": "Low / Medium",
                "protocol": "DNS",
                "enabled": True,
            },
            {
                "rule_id": "dns_tunneling_volume",
                "name": "DNS Tunneling Volume",
                "description": "Detects sustained high-volume DNS tunneling by tracking per-host byte throughput and query rates over a sliding window.",
                "severity": "High / Critical",
                "protocol": "DNS",
                "enabled": True,
            },
            # ── TLS (1 rule) ──
            {
                "rule_id": "tls_sni_dga",
                "name": "TLS SNI DGA Detection",
                "description": "Detects algorithmically generated domain names (DGA) observed in TLS ClientHello Server Name Indication (SNI) when DNS queries are encrypted via DoH/DoT.",
                "severity": "Medium / High",
                "protocol": "TLS",
                "enabled": True,
            },
            # ── ARP (5 rules) ──
            {
                "rule_id": "arp_spoofing",
                "name": "ARP Spoofing / Cache Poisoning",
                "description": "Detects ARP cache poisoning via MAC flips on established IP bindings, unsolicited replies, gratuitous frequency, and gateway targeting.",
                "severity": "High / Critical",
                "protocol": "ARP",
                "enabled": True,
            },
            {
                "rule_id": "arp_flood",
                "name": "ARP Flood Detection",
                "description": "Detects ARP request or reply flooding from a single source that may indicate network scanning or denial-of-service attempts.",
                "severity": "Medium / High",
                "protocol": "ARP",
                "enabled": True,
            },
            {
                "rule_id": "arp_recon",
                "name": "ARP Reconnaissance",
                "description": "Detects sequential or systematic ARP scanning patterns used to enumerate live hosts on a subnet.",
                "severity": "Low / Medium",
                "protocol": "ARP",
                "enabled": True,
            },
            {
                "rule_id": "arp_gratuitous_anomaly",
                "name": "Gratuitous ARP Anomaly",
                "description": "Detects anomalous gratuitous ARP behaviour such as excessive announcements, IP conflicts, or suspicious timing patterns.",
                "severity": "Medium",
                "protocol": "ARP",
                "enabled": True,
            },
            {
                "rule_id": "arp_mac_cloning",
                "name": "ARP MAC Cloning",
                "description": "Detects multiple IPs claiming the same MAC address or a single MAC appearing from different network segments.",
                "severity": "High",
                "protocol": "ARP",
                "enabled": True,
            },
            # ── ICMP (5 rules) ──
            {
                "rule_id": "icmp_tunneling",
                "name": "ICMP Tunneling Detection",
                "description": "Detects data exfiltration or covert channels hidden within ICMP echo payloads via entropy, payload size, and frequency analysis.",
                "severity": "High",
                "protocol": "ICMP",
                "enabled": True,
            },
            {
                "rule_id": "icmp_flood",
                "name": "ICMP Flood Detection",
                "description": "Detects ICMP flood attacks (ping floods, smurf attacks) by tracking packet rates and burst patterns from individual sources.",
                "severity": "Medium / High",
                "protocol": "ICMP",
                "enabled": True,
            },
            {
                "rule_id": "icmp_recon",
                "name": "ICMP Reconnaissance",
                "description": "Detects host discovery and network mapping via systematic ICMP echo sweeps, timestamp requests, and address mask probes.",
                "severity": "Low / Medium",
                "protocol": "ICMP",
                "enabled": True,
            },
            {
                "rule_id": "icmp_covert_channel",
                "name": "ICMP Covert Channel",
                "description": "Detects covert communication channels using ICMP by analyzing payload patterns, timing regularity, and unusual type/code combinations.",
                "severity": "High / Critical",
                "protocol": "ICMP",
                "enabled": True,
            },
            {
                "rule_id": "icmp_redirect",
                "name": "ICMP Redirect Attack",
                "description": "Detects malicious ICMP redirect messages that attempt to alter routing tables for MITM or traffic interception.",
                "severity": "High",
                "protocol": "ICMP",
                "enabled": True,
            },
            # ── mDNS (5 rules) ──
            {
                "rule_id": "mdns_spoofing",
                "name": "mDNS Service Spoofing",
                "description": "Detects rogue mDNS service-instance publishing, hijacking via conflict, rapid reannouncement, IP divergence, or goodbye/flush abuse.",
                "severity": "High / Critical",
                "protocol": "mDNS",
                "enabled": True,
            },
            {
                "rule_id": "mdns_recon",
                "name": "mDNS Reconnaissance",
                "description": "Detects service discovery enumeration via meta-query volume, service-type sweeps, PTR enumeration rates, and burst clustering.",
                "severity": "Low / Medium",
                "protocol": "mDNS",
                "enabled": True,
            },
            {
                "rule_id": "mdns_cache_poisoning",
                "name": "mDNS Cache Poisoning",
                "description": "Detects mDNS cache poisoning attempts through duplicate A record conflicts, TTL override escalation, flush-then-claim, and unsolicited unicast answers.",
                "severity": "High",
                "protocol": "mDNS",
                "enabled": True,
            },
            {
                "rule_id": "mdns_flood",
                "name": "mDNS Flood Detection",
                "description": "Detects mDNS flooding through excessive multicast traffic rates, response amplification, and sustained high packet volumes.",
                "severity": "Medium / High",
                "protocol": "mDNS",
                "enabled": True,
            },
            {
                "rule_id": "mdns_service_anomaly",
                "name": "mDNS Service Anomaly",
                "description": "Detects anomalous mDNS service behaviour including phantom services, conflicting TXT records, and unusual port/protocol combinations.",
                "severity": "Medium",
                "protocol": "mDNS",
                "enabled": True,
            },
            # ── DHCP (5 rules) ──
            {
                "rule_id": "dhcp_rogue_server",
                "name": "DHCP Rogue Server Detection",
                "description": "Detects unauthorized DHCP servers offering leases with untrusted server IDs, gateway/DNS overrides, or OFFER race conditions.",
                "severity": "High / Critical",
                "protocol": "DHCP",
                "enabled": True,
            },
            {
                "rule_id": "dhcp_starvation",
                "name": "DHCP Starvation Attack",
                "description": "Detects DHCP address pool exhaustion via rapid DISCOVER floods with spoofed MAC addresses and burst concentration.",
                "severity": "High",
                "protocol": "DHCP",
                "enabled": True,
            },
            {
                "rule_id": "dhcp_spoofing",
                "name": "DHCP Option Spoofing",
                "description": "Detects malicious DHCP options such as rogue WPAD URLs (option 252), abnormal lease times, and gateway/DNS hijacking.",
                "severity": "High / Critical",
                "protocol": "DHCP",
                "enabled": True,
            },
            {
                "rule_id": "dhcp_lease_anomaly",
                "name": "DHCP Lease Anomaly",
                "description": "Detects abnormal lease churn, rapid IP hopping per MAC, excessive INFORM requests, and NAK spikes.",
                "severity": "Medium",
                "protocol": "DHCP",
                "enabled": True,
            },
            {
                "rule_id": "dhcp_fingerprint_anomaly",
                "name": "DHCP Fingerprint Anomaly",
                "description": "Detects client MAC option-55 fingerprint shifts, vendor-class mismatches, and suspicious hostname entropy.",
                "severity": "Medium",
                "protocol": "DHCP",
                "enabled": True,
            },
        ]
        for r in rules:
            rid = r["rule_id"]
            if rid in states:
                r["enabled"] = bool(states[rid])
        return rules

    # ── system info ──

    @staticmethod
    def system_info() -> Dict[str, Any]:
        return {
            "project": "NTF",
            "subtitle": "Network Security Intelligence",
            "mode": "Offline PCAP Analysis",
            "active_protocol": "Multi-Protocol",
            "detection_rules": 27,
            "storage": "SQLite",
            "ml_status": "ML-ready (optional boundary available)",
            "supported_protocols": [
                "DNS", "TLS", "ARP", "DHCP", "mDNS", "ICMP"
            ],
            "planned_protocols": [],
        }

    # ── helpers ──

    @staticmethod
    def _event_row(r) -> Dict:
        return {
            "id": r["id"],
            "timestamp": r["timestamp"],
            "protocol": r["protocol"],
            "event_type": r["event_type"],
            "src_ip": r["src_ip"],
            "dst_ip": r["dst_ip"],
            "src_port": r["src_port"],
            "dst_port": r["dst_port"],
            "payload": json.loads(r["payload"]),
            "raw_evidence": r["raw_evidence"],
        }

    @staticmethod
    def _finding_row(r) -> Dict:
        return {
            "id": r["id"],
            "detection_id": r["detection_id"],
            "event_id": r["event_id"] if "event_id" in r.keys() else None,
            "rule_id": r["rule_id"],
            "timestamp": r["timestamp"],
            "protocol": r["protocol"],
            "severity": r["severity"],
            "reason": r["reason"],
            "evidence": json.loads(r["evidence"]),
            "src_ip": r["src_ip"],
            "dst_ip": r["dst_ip"],
            "entity_ip": r["entity_ip"] if "entity_ip" in r.keys() else r["src_ip"],
            "confidence": r["confidence"],
            "window_start": r["window_start"] if "window_start" in r.keys() else None,
            "window_end": r["window_end"] if "window_end" in r.keys() else None,
            "transaction_id": r["transaction_id"] if "transaction_id" in r.keys() else None,
            "status": r["status"] if "status" in r.keys() else "open",
            "closed_at": r["closed_at"] if "closed_at" in r.keys() else None,
        }

    def close(self):
        self._conn.close()


# ──────────────────────────────────────────────────────────────────
# Rule → module / model-file mapping (all 25 rules, 7 protocols)
# ──────────────────────────────────────────────────────────────────

# Each value: (proto_dir, module_name, model_json_filename)
_RULE_MODULE_MAP: Dict[str, tuple] = {
    # DNS
    "dns_tunneling":          ("dns", "tunneling",           "tunneling_model.json"),
    "dns_dga":                ("dns", "dga",                 "dga_model.json"),
    "dns_nxdomain_anomaly":   ("dns", "nxdomain",            "nxdomain_model.json"),
    "dns_unusual_query":      ("dns", "unusual_query",       "unusual_query_model.json"),
    "dns_suspicious_pattern": ("dns", "suspicious_patterns", "suspicious_patterns_model.json"),
    "dns_tunneling_volume":   ("dns", "tunneling_volume",    "tunneling_volume_model.json"),
    # TLS
    "tls_sni_dga":            ("tls", "tls_sni_dga",          "tls_sni_dga_model.json"),
    # ARP
    "arp_spoofing":           ("arp", "arp_spoofing",        "arp_spoofing_model.json"),
    "arp_flood":              ("arp", "arp_flood",           "arp_flood_model.json"),
    "arp_recon":              ("arp", "arp_recon",           "arp_recon_model.json"),
    "arp_gratuitous_anomaly": ("arp", "arp_gratuitous_anomaly", "arp_gratuitous_anomaly_model.json"),
    "arp_mac_cloning":        ("arp", "arp_mac_cloning",    "arp_mac_cloning_model.json"),
    # ICMP
    "icmp_tunneling":         ("icmp", "tunneling",          "tunneling_model.json"),
    "icmp_flood":             ("icmp", "flood",              "flood_model.json"),
    "icmp_recon":             ("icmp", "recon",              "recon_model.json"),
    "icmp_covert_channel":    ("icmp", "covert_channel",     "covert_channel_model.json"),
    "icmp_redirect":          ("icmp", "redirect",           "redirect_model.json"),
    # mDNS
    "mdns_spoofing":          ("mdns", "spoofing",           "mdns_spoofing_model.json"),
    "mdns_recon":             ("mdns", "recon",              "mdns_recon_model.json"),
    "mdns_cache_poisoning":   ("mdns", "cache_poisoning",    "mdns_cache_poisoning_model.json"),
    "mdns_flood":             ("mdns", "flood",              "mdns_flood_model.json"),
    "mdns_service_anomaly":   ("mdns", "service_anomaly",    "mdns_service_anomaly_model.json"),
    # DHCP (5 rules)
    "dhcp_rogue_server":        ("dhcp", "dhcp_rogue_server",        "dhcp_rogue_server_model.json"),
    "dhcp_starvation":          ("dhcp", "dhcp_starvation",          "dhcp_starvation_model.json"),
    "dhcp_spoofing":            ("dhcp", "dhcp_spoofing",            "dhcp_spoofing_model.json"),
    "dhcp_lease_anomaly":       ("dhcp", "dhcp_lease_anomaly",       "dhcp_lease_anomaly_model.json"),
    "dhcp_fingerprint_anomaly": ("dhcp", "dhcp_fingerprint_anomaly", "dhcp_fingerprint_anomaly_model.json"),
}

# Flat lookup used by routing: rule_id → "proto.module_name"
_RULE_TO_MODULE: Dict[str, str] = {
    rid: f"{proto}.{mod}" for rid, (proto, mod, _) in _RULE_MODULE_MAP.items()
}

# Model file lookup: rule_id → filename inside "helper function/"
_RULE_TO_MODEL_FILE: Dict[str, str] = {
    rid: mfile for rid, (_, _, mfile) in _RULE_MODULE_MAP.items()
}


# ──────────────────────────────────────────────────────────────────
# HTTP handler
# ──────────────────────────────────────────────────────────────────

class DashboardHandler(SimpleHTTPRequestHandler):
    """Serve static files + JSON API from /api/*."""

    db: _ReadOnlyDB  # injected by factory

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=_STATIC_DIR, **kwargs)

    # Suppress default access logging to stderr
    def log_message(self, format, *args):
        pass

    def end_headers(self):
        self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
        self.send_header("Pragma", "no-cache")
        self.send_header("Expires", "0")
        super().end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        params = {k: v[0] for k, v in parse_qs(parsed.query).items()}

        if path.startswith("/api/"):
            self._handle_api(path, params)
        else:
            # Serve static files; default to index.html for SPA routing
            if path == "/" or not os.path.exists(
                os.path.join(_STATIC_DIR, path.lstrip("/"))
            ):
                self.path = "/index.html"
            super().do_GET()

    def _handle_api(self, path: str, params: dict):
        try:
            data = self._route_api(path, params)
            self._json_response(200, data)
        except Exception as e:
            self._json_response(500, {"error": str(e)})

    def _route_api(self, path: str, p: dict) -> Any:
        db = self.__class__.db
        if path == "/api/stats":
            return db.stats()
        elif path == "/api/events":
            return db.events(
                protocol=p.get("protocol"),
                event_type=p.get("event_type"),
                src_ip=p.get("src_ip"),
                host=p.get("host"),
                start=p.get("start"),
                end=p.get("end"),
                search=p.get("search"),
                limit=int(p.get("limit", 200)),
                offset=int(p.get("offset", 0)),
            )
        elif path == "/api/events/count":
            return {"count": db.event_count(
                protocol=p.get("protocol"),
                event_type=p.get("event_type"),
            )}
        elif path == "/api/alerts":
            return db.event_alerts(
                protocol=p.get("protocol"),
                severity=p.get("severity"),
                search=p.get("search"),
                status=p.get("status"),
                limit=int(p.get("limit", 500)),
                offset=int(p.get("offset", 0)),
            )
        elif path == "/api/alerts/status":
            ids = p.get("detection_ids") or []
            if isinstance(ids, str):
                ids = [i.strip() for i in ids.split(",") if i.strip()]
            status = p.get("status")
            if not status:
                return {"error": "status is required"}
            return db.update_alert_status(ids, status)
        elif path == "/api/alerts/detail":
            return db.alert_detail(
                event_id=p.get("event_id"),
                detection_ids=p.get("detection_ids"),
            )
        elif path == "/api/findings":
            return db.findings(
                protocol=p.get("protocol"),
                severity=p.get("severity"),
                rule_id=p.get("rule_id"),
                search=p.get("search"),
                limit=int(p.get("limit", 200)),
                offset=int(p.get("offset", 0)),
            )
        elif path == "/api/findings/count":
            return {"count": db.finding_count(
                protocol=p.get("protocol"),
                severity=p.get("severity"),
            )}
        elif path == "/api/dns/analysis":
            return db.dns_analysis()
        elif path == "/api/dns/whitelist":
            if self.command == "GET":
                return {"domains": db.get_whitelisted_domains()}
            if self.command == "POST":
                domain = p.get("domain", "")
                try:
                    added = db.add_whitelisted_domain(domain)
                except ValueError as exc:
                    return {"error": str(exc)}
                return {"status": "success", "domain": added, "domains": db.get_whitelisted_domains()}
            return {"error": "GET or POST method required"}
        elif path == "/api/dns/whitelist/remove":
            if self.command != "POST":
                return {"error": "POST method required"}
            domain = p.get("domain", "")
            removed = db.remove_whitelisted_domain(domain)
            return {"status": "success", "removed": removed, "domains": db.get_whitelisted_domains()}
        elif path == "/api/rules":
            return db.rules_info()
        elif path == "/api/rules/toggle":
            if self.command != "POST":
                return {"error": "POST method required"}
            rule_id = p.get("rule_id")
            if not rule_id or rule_id not in _RULE_TO_MODULE:
                return {"error": f"Unknown rule_id: {rule_id}"}
            enabled = p.get("enabled")
            if isinstance(enabled, str):
                enabled = enabled.lower() in ("true", "1", "yes", "on")
            else:
                enabled = bool(enabled)
            states = _load_rule_states()
            states[rule_id] = enabled
            _save_rule_states(states)
            return {"status": "success", "rule_id": rule_id, "enabled": enabled}
        elif path == "/api/system":
            return db.system_info()
        elif path == "/api/rules/source":
            rule_id = p.get("rule_id")
            if not rule_id:
                return {"error": "rule_id required"}
            rule_to_module = _RULE_TO_MODULE
            if rule_id not in rule_to_module:
                return {"error": f"Unknown rule_id: {rule_id}"}
            mod_path = rule_to_module[rule_id]
            proto = mod_path.split(".")[0]
            name = mod_path.split(".")[1]
            filepath = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "detection", "rules", proto, f"{name}.py")
            if not os.path.exists(filepath):
                return {"error": f"Rule file not found: {filepath}"}
            if self.command == "GET":
                with open(filepath, "r", encoding="utf-8") as f:
                    return {"source": f.read()}
            elif self.command == "POST":
                source = p.get("source")
                if not source:
                    return {"error": "No source provided"}
                with open(filepath, "w", encoding="utf-8") as f:
                    f.write(source)
                return {"status": "success"}
        elif path.startswith("/api/rules/") and path.endswith("/config"):
            rule_id = path.split("/")[3]
            rule_to_module = _RULE_TO_MODULE
            if rule_id not in rule_to_module:
                return {"error": f"Unknown rule_id: {rule_id}"}
            
            mod_path = rule_to_module[rule_id]
            proto = mod_path.split(".")[0]
            name = mod_path.split(".")[1]
            
            import importlib
            try:
                mod = importlib.import_module(f"snsa.detection.rules.{proto}.{name}")
                default_conf = getattr(mod, "_DEFAULT_CONFIG", None)
                # mDNS rules store defaults in model.py, not per-rule module
                if default_conf is None and proto == "mdns":
                    mdns_model = importlib.import_module("snsa.detection.rules.mdns.model")
                    default_conf = getattr(mdns_model, "DEFAULT_MODEL", {}).get("rules", {}).get(rule_id)
            except Exception as e:
                return {"error": str(e)}

            if default_conf is None:
                return {"error": "Rule does not support dynamic configuration yet."}
            
            config_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "detection", "rules", proto, "helper function")
            os.makedirs(config_dir, exist_ok=True)
            
            model_file = _RULE_TO_MODEL_FILE.get(rule_id, f"{name}_model.json")
            config_file = os.path.join(config_dir, model_file)
            
            if self.command == "GET":
                merged = dict(default_conf)
                if os.path.exists(config_file):
                    import json
                    try:
                        with open(config_file, "r", encoding="utf-8") as cf:
                            overrides = json.load(cf)
                            for k, v in overrides.items():
                                if k in merged:
                                    if isinstance(v, dict) and isinstance(merged.get(k), dict):
                                        merged[k].update(v)
                                    else:
                                        merged[k] = v
                    except Exception as e:
                        pass
                return merged
            elif self.command == "POST":
                import json
                try:
                    # For POST, we only update keys that are present in default_conf
                    # First, load existing if any
                    existing = {}
                    if os.path.exists(config_file):
                        with open(config_file, "r", encoding="utf-8") as cf:
                            existing = json.load(cf)
                    
                    for k, v in p.items():
                        if k in default_conf:
                            if isinstance(v, dict) and isinstance(existing.get(k), dict):
                                existing[k].update(v)
                            else:
                                existing[k] = v
                                
                    with open(config_file, "w", encoding="utf-8") as cf:
                        json.dump(existing, cf, indent=4)

                    try:
                        if hasattr(mod, "_load_config"):
                            new_cfg = mod._load_config()
                            if hasattr(mod, "_CONFIG"):
                                mod._CONFIG = new_cfg
                        elif hasattr(mod, "_load_model"):
                            new_mdl = mod._load_model()
                            if hasattr(mod, "_MODEL_CACHE"):
                                mod._MODEL_CACHE = new_mdl
                    except Exception as ex:
                        print(f"Warning: could not refresh in-memory config: {ex}")

                    return {"status": "success"}
                except Exception as e:
                    return {"error": str(e)}
        else:
            return {"error": "Unknown endpoint"}

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        content_length = int(self.headers.get('Content-Length', 0))
        post_data = self.rfile.read(content_length)
        params = {}
        if post_data:
            try:
                params = json.loads(post_data.decode('utf-8'))
            except:
                params = {k: v[0] for k, v in parse_qs(post_data.decode('utf-8')).items()}
        
        query_params = {k: v[0] for k, v in parse_qs(parsed.query).items()}
        params.update(query_params)

        if path.startswith("/api/"):
            self._handle_api(path, params)
        else:
            self.send_error(405, "Method Not Allowed")

    def _json_response(self, code: int, data: Any):
        body = json.dumps(data, default=str).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)


def run_server(db_path: str, host: str = "127.0.0.1", port: int = 8080):
    """Start the dashboard HTTP server."""
    if not os.path.exists(db_path):
        print(f"[ERROR] Database not found: {db_path}")
        print("Run analyze_pcap.py first to populate the database.")
        sys.exit(1)

    db = _ReadOnlyDB(db_path)
    DashboardHandler.db = db

    try:
        server = HTTPServer((host, port), DashboardHandler)
    except OSError as exc:
        db.close()
        print(
            f"[!] Error: Could not bind dashboard to http://{host}:{port} ({exc}).\n"
            f"    Another process may already be using port {port}.\n"
            f"    Try running with --port <other_port> (e.g. --port {port + 1}) or stop the existing server."
        )
        sys.exit(1)

    print(f"+==================================================+")
    print(f"|  SNSA Dashboard -- Selective Network Security     |")
    print(f"|  Analyzer for Protocol-Level Threat Detection     |")
    print(f"+==================================================+")
    print(f"|  Server:  http://{host}:{port}              |")
    print(f"|  Database: {db_path:<38s} |")
    print(f"|  Press Ctrl+C to stop                             |")
    print(f"+==================================================+")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[INFO] Shutting down dashboard server.")
    finally:
        db.close()
        server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SNSA Dashboard Server")
    parser.add_argument("--db", default="snsa.db", help="Path to SQLite DB")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    run_server(args.db, args.host, args.port)

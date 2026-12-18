"""SQLite-backed implementation of EventStore.

Protocol-specific data lives in JSON text columns (payload / evidence)
so the schema never needs ALTER TABLE when a new protocol is added.

This module is used by the Minor for offline analysis persistence and
will remain usable unchanged in the Major.
"""

import json
import sqlite3
import threading
from typing import List, Optional
from datetime import datetime, timedelta, timezone

from snsa.storage.interface import EventStore
from snsa.events.schema import NormalizedEvent
from snsa.detection.findings.models import Finding


_EVENTS_DDL = """
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp   TEXT    NOT NULL,
    protocol    TEXT    NOT NULL,
    event_type  TEXT    NOT NULL DEFAULT '',
    src_ip      TEXT,
    dst_ip      TEXT,
    src_port    INTEGER,
    dst_port    INTEGER,
    payload     TEXT    NOT NULL DEFAULT '{}',
    raw_evidence TEXT
);
"""

_FINDINGS_DDL = """
CREATE TABLE IF NOT EXISTS findings (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    detection_id  TEXT    NOT NULL UNIQUE,
    event_id      INTEGER,
    rule_id       TEXT    NOT NULL,
    timestamp     TEXT    NOT NULL,
    protocol      TEXT    NOT NULL,
    severity      TEXT    NOT NULL,
    reason        TEXT    NOT NULL,
    evidence      TEXT    NOT NULL DEFAULT '{}',
    src_ip        TEXT,
    dst_ip        TEXT,
    entity_ip     TEXT,
    confidence    REAL,
    window_start  TEXT,
    window_end    TEXT,
    transaction_id TEXT,
    status        TEXT    NOT NULL DEFAULT 'open',
    closed_at     TEXT
);
"""

_EVENTS_IDX = [
    "CREATE INDEX IF NOT EXISTS idx_events_protocol ON events(protocol);",
    "CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp);",
    "CREATE INDEX IF NOT EXISTS idx_events_src ON events(src_ip);",
]

_FINDINGS_IDX = [
    "CREATE INDEX IF NOT EXISTS idx_findings_protocol ON findings(protocol);",
    "CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);",
    "CREATE INDEX IF NOT EXISTS idx_findings_rule ON findings(rule_id);",
    "CREATE INDEX IF NOT EXISTS idx_findings_ts ON findings(timestamp);",
    "CREATE INDEX IF NOT EXISTS idx_findings_event ON findings(event_id);",
    "CREATE INDEX IF NOT EXISTS idx_findings_tx ON findings(transaction_id);",
    "CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);",
]


_WHITELIST_DDL = """
CREATE TABLE IF NOT EXISTS whitelisted_domains (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    domain     TEXT    NOT NULL UNIQUE,
    created_at TEXT    NOT NULL
);
"""

_SLIDING_WINDOW_VOLUME_RULES = frozenset({
    "dns_nxdomain_anomaly",
    "dns_unusual_query",
    "dns_tunneling_volume",
    "dns_dga",
    "dns_suspicious_pattern",
})


def _extract_volume_count(rule_id: str, evidence: dict) -> int:
    if not isinstance(evidence, dict):
        return 1
    if rule_id == "dns_nxdomain_anomaly":
        return int(evidence.get("nxdomain_count") or (evidence.get("raw_features") or {}).get("nxdomain_count") or 1)
    if rule_id == "dns_unusual_query":
        return int(evidence.get("query_count") or (evidence.get("raw_features") or {}).get("query_count") or 1)
    if rule_id == "dns_tunneling_volume":
        return int((evidence.get("raw_features") or {}).get("query_count") or evidence.get("query_count") or 1)
    return 1


def _parse_iso_dt(val: Optional[str]) -> Optional[datetime]:
    if not val:
        return None
    try:
        return datetime.fromisoformat(str(val).replace("Z", "+00:00")).replace(tzinfo=None)
    except Exception:
        return None


class SQLiteStore(EventStore):
    """SQLite-backed event and finding storage.

    Args:
        db_path: Filesystem path to the SQLite database file.
                 Use \":memory:\" for an ephemeral in-memory DB (testing).
    """

    def __init__(self, db_path: str = ":memory:", clear: bool = False) -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        self._closed = False
        self._conn = sqlite3.connect(db_path, timeout=30.0, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA busy_timeout=10000;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        if clear:
            self._conn.execute("DROP TABLE IF EXISTS events")
            self._conn.execute("DROP TABLE IF EXISTS findings")
            self._conn.execute("DROP TABLE IF EXISTS whitelisted_domains")
        self._init_schema()

    def _init_schema(self) -> None:
        cur = self._conn.cursor()
        cur.execute(_EVENTS_DDL)
        cur.execute(_FINDINGS_DDL)
        cur.execute(_WHITELIST_DDL)
        # Migrate existing findings table if columns are missing
        try:
            cols = [col[1] for col in cur.execute("PRAGMA table_info(findings)").fetchall()]
            if "transaction_id" not in cols:
                cur.execute("ALTER TABLE findings ADD COLUMN transaction_id TEXT")
            if "status" not in cols:
                cur.execute("ALTER TABLE findings ADD COLUMN status TEXT NOT NULL DEFAULT 'open'")
            if "closed_at" not in cols:
                cur.execute("ALTER TABLE findings ADD COLUMN closed_at TEXT")
        except Exception:
            pass
        for stmt in _EVENTS_IDX + _FINDINGS_IDX:
            cur.execute(stmt)
        self._conn.commit()

    # ------------------------------------------------------------------ #
    # Write
    # ------------------------------------------------------------------ #

    def save_event(self, event: NormalizedEvent) -> int:
        with self._lock:
            cur = self._conn.execute(
                """INSERT INTO events
                   (timestamp, protocol, event_type, src_ip, dst_ip,
                    src_port, dst_port, payload, raw_evidence)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    event.timestamp.isoformat(),
                    event.protocol,
                    event.event_type,
                    event.src_ip,
                    event.dst_ip,
                    event.src_port,
                    event.dst_port,
                    json.dumps(event.payload),
                    event.raw_evidence,
                ),
            )
            self._conn.commit()
            return cur.lastrowid

    def prune_events(self, keep_latest: int = 500) -> int:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                """DELETE FROM events WHERE id NOT IN (
                    SELECT id FROM events ORDER BY id DESC LIMIT ?
                )""",
                (keep_latest,)
            )
            pruned = cur.rowcount
            self._conn.commit()
            return pruned

    def save_finding(self, finding: Finding) -> None:
        with self._lock:
            self._save_finding_locked(finding)

    def _save_finding_locked(self, finding: Finding) -> None:
        cur = self._conn.cursor()

        # Consolidate sliding-window volume rules into a single active episode alert
        if finding.rule_id in _SLIDING_WINDOW_VOLUME_RULES:
            ev_dict = dict(finding.evidence) if isinstance(finding.evidence, dict) else {}
            ev_ts = finding.window_end or finding.timestamp
            ev_ts_iso = ev_ts.isoformat() if hasattr(ev_ts, "isoformat") else str(ev_ts)
            raw_count = _extract_volume_count(finding.rule_id, ev_dict)
            win_sec = float(ev_dict.get("window_seconds") or 120)
            entity_key = finding.entity_ip or finding.src_ip or "unknown"
            domain_key = (
                ev_dict.get("target_domain")
                or ev_dict.get("qname")
                or ev_dict.get("latest_qname")
                or (ev_dict.get("transaction") or {}).get("qname")
                or ""
            )
            domain_key_norm = str(domain_key).strip().lower().rstrip(".")
            qtype_val = ev_dict.get("qtype") or (ev_dict.get("transaction") or {}).get("qtype")
            qtype_str = str(qtype_val).strip() if qtype_val not in (None, "") else ""

            if domain_key_norm:
                row = cur.execute(
                    """SELECT id, detection_id, severity, evidence, event_id, window_start, window_end, timestamp, transaction_id
                       FROM findings
                       WHERE rule_id = ? AND COALESCE(entity_ip, src_ip, 'unknown') = ?
                         AND LOWER(RTRIM(COALESCE(
                             NULLIF(json_extract(evidence, '$.target_domain'), ''),
                             NULLIF(json_extract(evidence, '$.qname'), ''),
                             NULLIF(json_extract(evidence, '$.latest_qname'), ''),
                             NULLIF(json_extract(evidence, '$.transaction.qname'), ''),
                             ''
                         ), '.')) = ?
                         AND status = 'open'
                       ORDER BY id DESC LIMIT 1""",
                    (finding.rule_id, entity_key, domain_key_norm),
                ).fetchone()
            else:
                row = cur.execute(
                    """SELECT id, detection_id, severity, evidence, event_id, window_start, window_end, timestamp, transaction_id
                       FROM findings
                       WHERE rule_id = ? AND COALESCE(entity_ip, src_ip, 'unknown') = ?
                         AND status = 'open'
                       ORDER BY id DESC LIMIT 1""",
                    (finding.rule_id, entity_key),
                ).fetchone()

            if row:
                ex_id, ex_det_id, ex_sev, ex_ev_json, ex_ev_id, ex_wstart, ex_wend, ex_ts, ex_tx_id = row
                ex_end_dt = _parse_iso_dt(ex_wend) or _parse_iso_dt(ex_ts)
                new_dt = ev_ts.replace(tzinfo=None) if hasattr(ev_ts, "tzinfo") and ev_ts.tzinfo else ev_ts
                if ex_end_dt is not None and isinstance(new_dt, datetime) and abs((new_dt - ex_end_dt).total_seconds()) <= win_sec:
                    try:
                        merged_ev = json.loads(ex_ev_json)
                    except Exception:
                        merged_ev = {}
                    first_seen = merged_ev.get("first_seen") or ex_wend or ex_ts or ev_ts_iso
                    prev_fired = int(merged_ev.get("events_fired") or _extract_volume_count(finding.rule_id, merged_ev))
                    events_fired = max(prev_fired + 1, raw_count)

                    qtypes_seen = list(merged_ev.get("qtypes_seen") or [])
                    prev_qtype = merged_ev.get("qtype") or (merged_ev.get("transaction") or {}).get("qtype")
                    if prev_qtype and str(prev_qtype) not in qtypes_seen:
                        qtypes_seen.append(str(prev_qtype))
                    if qtype_str and qtype_str not in qtypes_seen:
                        qtypes_seen.append(qtype_str)

                    merged_ev.update(ev_dict)
                    merged_ev["events_fired"] = events_fired
                    merged_ev["first_seen"] = first_seen
                    merged_ev["last_seen"] = ev_ts_iso
                    if qtypes_seen:
                        merged_ev["qtypes_seen"] = qtypes_seen

                    sev_rank = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
                    effective_sev = finding.severity
                    if sev_rank.get(ex_sev, 0) > sev_rank.get(effective_sev, 0):
                        effective_sev = ex_sev

                    span_str = f"{first_seen[:19].replace('T', ' ')} -> {ev_ts_iso[:19].replace('T', ' ')}"
                    qtypes_suffix = f" [qtypes: {', '.join(qtypes_seen)}]" if len(qtypes_seen) > 1 else ""
                    updated_reason = f"{finding.reason} | {events_fired} events fired ({span_str}){qtypes_suffix}"
                    effective_tx_id = getattr(finding, "transaction_id", None) or ex_tx_id

                    cur.execute(
                        """UPDATE findings
                           SET severity = ?, reason = ?, evidence = ?, confidence = ?,
                               event_id = ?, timestamp = ?, window_start = ?, window_end = ?,
                               transaction_id = ?
                           WHERE id = ?""",
                        (
                            effective_sev,
                            updated_reason,
                            json.dumps(merged_ev),
                            finding.confidence,
                            finding.event_id or ex_ev_id,
                            finding.timestamp.isoformat(),
                            first_seen,
                            ev_ts_iso,
                            effective_tx_id,
                            ex_id,
                        ),
                    )
                    self._conn.commit()
                    return

            # New episode: initialize events_fired, first_seen, last_seen
            ev_dict["events_fired"] = raw_count
            ev_dict["first_seen"] = ev_ts_iso
            ev_dict["last_seen"] = ev_ts_iso
            if qtype_str:
                ev_dict["qtypes_seen"] = [qtype_str]
            finding.evidence = ev_dict
            finding.window_start = ev_ts
            finding.window_end = ev_ts

        if getattr(finding, "transaction_id", None):
            # Check for existing finding on the same transaction and rule to deduplicate/enrich
            row = cur.execute(
                "SELECT id, detection_id, severity, evidence, event_id FROM findings WHERE transaction_id = ? AND rule_id = ?",
                (finding.transaction_id, finding.rule_id)
            ).fetchone()
            if row:
                existing_id, existing_det_id, existing_sev, existing_ev_json, existing_ev_id = row
                try:
                    merged_ev = json.loads(existing_ev_json)
                except Exception:
                    merged_ev = {}
                if isinstance(finding.evidence, dict):
                    merged_ev.update(finding.evidence)
                effective_event_id = existing_ev_id or finding.event_id
                sev_rank = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
                effective_sev = finding.severity
                if sev_rank.get(existing_sev, 0) > sev_rank.get(effective_sev, 0):
                    effective_sev = existing_sev
                cur.execute(
                    """UPDATE findings
                       SET severity = ?, reason = ?, evidence = ?, confidence = ?, 
                           event_id = ?, timestamp = ?
                       WHERE id = ?""",
                    (
                        effective_sev,
                        finding.reason,
                        json.dumps(merged_ev),
                        finding.confidence,
                        effective_event_id,
                        finding.timestamp.isoformat(),
                        existing_id,
                    )
                )
                self._conn.commit()
                return

        status_val = getattr(finding, "status", "open") or "open"
        closed_at_val = (
            finding.closed_at.isoformat()
            if hasattr(getattr(finding, "closed_at", None), "isoformat")
            else (str(finding.closed_at) if getattr(finding, "closed_at", None) else None)
        )

        cur.execute(
            """INSERT INTO findings
               (detection_id, event_id, rule_id, timestamp, protocol, severity,
                reason, evidence, src_ip, dst_ip, entity_ip, confidence, window_start, window_end, transaction_id, status, closed_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                finding.detection_id,
                finding.event_id,
                finding.rule_id,
                finding.timestamp.isoformat(),
                finding.protocol,
                finding.severity,
                finding.reason,
                json.dumps(finding.evidence),
                finding.src_ip,
                finding.dst_ip,
                finding.entity_ip,
                finding.confidence,
                finding.window_start.isoformat() if hasattr(finding.window_start, "isoformat") else str(finding.window_start) if finding.window_start else None,
                finding.window_end.isoformat() if hasattr(finding.window_end, "isoformat") else str(finding.window_end) if finding.window_end else None,
                getattr(finding, "transaction_id", None),
                status_val,
                closed_at_val,
            ),
        )
        self._conn.commit()

    def update_finding_status(
        self,
        finding_id_or_detection_id: str,
        status: str,
        closed_at: Optional[datetime] = None,
    ) -> bool:
        """Update lifecycle status of a finding ('open' or 'closed')."""
        if status not in ("open", "closed"):
            raise ValueError(f"Invalid finding status: {status!r}. Must be 'open' or 'closed'.")

        if status == "closed" and closed_at is None:
            closed_at = datetime.now(timezone.utc).replace(tzinfo=None)
        elif status == "open":
            closed_at = None

        closed_at_str = closed_at.isoformat() if closed_at else None

        cur = self._conn.cursor()
        cur.execute(
            """UPDATE findings
               SET status = ?, closed_at = ?
               WHERE detection_id = ? OR CAST(id AS TEXT) = ?""",
            (status, closed_at_str, str(finding_id_or_detection_id), str(finding_id_or_detection_id)),
        )
        self._conn.commit()
        return cur.rowcount > 0

    def update_findings_status_batch(
        self,
        detection_ids: List[str],
        status: str,
        closed_at: Optional[datetime] = None,
    ) -> int:
        """Update lifecycle status for multiple findings by detection_id or alert_id."""
        if status not in ("open", "closed"):
            raise ValueError(f"Invalid finding status: {status!r}. Must be 'open' or 'closed'.")

        if not detection_ids:
            return 0

        if status == "closed" and closed_at is None:
            closed_at = datetime.now(timezone.utc).replace(tzinfo=None)
        elif status == "open":
            closed_at = None

        closed_at_str = closed_at.isoformat() if closed_at else None

        placeholders = ",".join("?" for _ in detection_ids)
        cur = self._conn.cursor()
        cur.execute(
            f"""UPDATE findings
                SET status = ?, closed_at = ?
                WHERE detection_id IN ({placeholders})
                   OR transaction_id IN ({placeholders})
                   OR CAST(event_id AS TEXT) IN ({placeholders})
                   OR CAST(id AS TEXT) IN ({placeholders})""",
            [status, closed_at_str] + list(detection_ids) * 4,
        )
        self._conn.commit()
        return cur.rowcount

    def update_transaction_evidence(self, tx_evidence: Dict[str, Any]) -> int:
        """Update stored findings' transaction snapshot when a transaction completes or expires."""
        tx_id = tx_evidence.get("transaction_id")
        if not tx_id:
            return 0
        return self.update_transactions_evidence([tx_evidence])

    def update_transactions_evidence(self, tx_evidences: List[Dict[str, Any]]) -> int:
        """Batch-update stored findings' transaction snapshots by transaction_id."""
        by_tx_id = {
            ev["transaction_id"]: ev
            for ev in tx_evidences
            if isinstance(ev, dict) and ev.get("transaction_id")
        }
        if not by_tx_id:
            return 0

        cur = self._conn.cursor()
        tx_ids = list(by_tx_id.keys())
        updated = 0
        chunk_size = 400
        for i in range(0, len(tx_ids), chunk_size):
            chunk = tx_ids[i:i + chunk_size]
            placeholders = ",".join("?" for _ in chunk)
            rows = cur.execute(
                f"SELECT id, transaction_id, evidence FROM findings WHERE transaction_id IN ({placeholders})",
                chunk,
            ).fetchall()
            for row_id, tx_id, ev_json in rows:
                try:
                    ev = json.loads(ev_json) if ev_json else {}
                except Exception:
                    ev = {}
                if not isinstance(ev, dict):
                    ev = {}
                ev["transaction"] = by_tx_id[tx_id]
                cur.execute(
                    "UPDATE findings SET evidence = ? WHERE id = ?",
                    (json.dumps(ev), row_id),
                )
                updated += 1
        if updated:
            self._conn.commit()
        return updated

    # ------------------------------------------------------------------ #
    # Read: events
    # ------------------------------------------------------------------ #

    def get_events(
        self,
        protocol: Optional[str] = None,
        event_type: Optional[str] = None,
        src_ip: Optional[str] = None,
        limit: int = 500,
        offset: int = 0,
    ) -> List[NormalizedEvent]:
        query = "SELECT * FROM events WHERE 1=1"
        params: list = []
        if protocol is not None:
            query += " AND protocol = ?"
            params.append(protocol)
        if event_type is not None:
            query += " AND event_type = ?"
            params.append(event_type)
        if src_ip is not None:
            query += " AND src_ip = ?"
            params.append(src_ip)
        query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        cur = self._conn.execute(query, params)
        rows = cur.fetchall()
        return [self._row_to_event(r) for r in rows]

    def count_events(
        self,
        protocol: Optional[str] = None,
        event_type: Optional[str] = None,
    ) -> int:
        query = "SELECT COUNT(*) FROM events WHERE 1=1"
        params: list = []
        if protocol is not None:
            query += " AND protocol = ?"
            params.append(protocol)
        if event_type is not None:
            query += " AND event_type = ?"
            params.append(event_type)
        cur = self._conn.execute(query, params)
        return cur.fetchone()[0]

    # ------------------------------------------------------------------ #
    # Read: findings
    # ------------------------------------------------------------------ #

    def get_findings(
        self,
        protocol: Optional[str] = None,
        severity: Optional[str] = None,
        rule_id: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 500,
        offset: int = 0,
    ) -> List[Finding]:
        query = "SELECT * FROM findings WHERE 1=1"
        params: list = []
        if protocol is not None:
            query += " AND protocol = ?"
            params.append(protocol)
        if severity is not None:
            query += " AND severity = ?"
            params.append(severity)
        if rule_id is not None:
            query += " AND rule_id = ?"
            params.append(rule_id)
        if status is not None:
            query += " AND status = ?"
            params.append(status)
        query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        cur = self._conn.execute(query, params)
        rows = cur.fetchall()
        return [self._row_to_finding(r) for r in rows]

    def count_findings(
        self,
        protocol: Optional[str] = None,
        severity: Optional[str] = None,
        status: Optional[str] = None,
    ) -> int:
        query = "SELECT COUNT(*) FROM findings WHERE 1=1"
        params: list = []
        if protocol is not None:
            query += " AND protocol = ?"
            params.append(protocol)
        if severity is not None:
            query += " AND severity = ?"
            params.append(severity)
        if status is not None:
            query += " AND status = ?"
            params.append(status)
        cur = self._conn.execute(query, params)
        return cur.fetchone()[0]

    def get_finding_by_detection_id(self, detection_id: str) -> Optional[Finding]:
        cur = self._conn.execute(
            "SELECT * FROM findings WHERE detection_id = ?", (detection_id,)
        )
        row = cur.fetchone()
        return self._row_to_finding(row) if row else None

    def get_finding_by_id(self, finding_id: int) -> Optional[Finding]:
        cur = self._conn.execute(
            "SELECT * FROM findings WHERE id = ?", (finding_id,)
        )
        row = cur.fetchone()
        return self._row_to_finding(row) if row else None

    # ------------------------------------------------------------------ #
    # DNS Domain Whitelist
    # ------------------------------------------------------------------ #

    @staticmethod
    def _normalize_domain(domain: str) -> str:
        return str(domain or "").strip().lower().rstrip(".")

    def get_whitelisted_domains(self) -> List[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT domain, created_at FROM whitelisted_domains ORDER BY id DESC"
            ).fetchall()
            return [{"domain": r[0], "created_at": r[1]} for r in rows]

    def add_whitelisted_domain(self, domain: str) -> str:
        norm = self._normalize_domain(domain)
        if not norm:
            raise ValueError("Domain cannot be empty")
        now_iso = datetime.now(timezone.utc).replace(tzinfo=None).isoformat()
        with self._lock:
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
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM whitelisted_domains WHERE domain = ?", (norm,)
            )
            self._conn.commit()
            return cur.rowcount > 0

    def is_domain_whitelisted(self, domain: Optional[str]) -> bool:
        norm = self._normalize_domain(domain or "")
        if not norm:
            return False
        with self._lock:
            rows = self._conn.execute(
                "SELECT domain FROM whitelisted_domains"
            ).fetchall()
        for (w,) in rows:
            if norm == w or norm.endswith("." + w):
                return True
        return False

    # ------------------------------------------------------------------ #
    # Lifecycle
    # ------------------------------------------------------------------ #

    def flush(self) -> None:
        """Commit any pending writes and checkpoint WAL when backed by a file."""
        with self._lock:
            if self._closed:
                return
            try:
                self._conn.commit()
                if self.db_path != ":memory:":
                    self._conn.execute("PRAGMA wal_checkpoint(PASSIVE);")
            except sqlite3.Error:
                pass

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                self._conn.commit()
            except sqlite3.Error:
                pass
            try:
                self._conn.close()
            except sqlite3.Error:
                pass

    # ------------------------------------------------------------------ #
    # Row mapping helpers
    # ------------------------------------------------------------------ #

    @staticmethod
    def _row_to_event(row: tuple) -> NormalizedEvent:
        # Column order: id, timestamp, protocol, event_type, src_ip,
        #               dst_ip, src_port, dst_port, payload, raw_evidence
        return NormalizedEvent(
            timestamp=datetime.fromisoformat(row[1]),
            protocol=row[2],
            event_type=row[3],
            src_ip=row[4],
            dst_ip=row[5],
            src_port=row[6],
            dst_port=row[7],
            payload=json.loads(row[8]),
            raw_evidence=row[9],
        )

    @staticmethod
    def _row_to_finding(row: tuple) -> Finding:
        # Column order: id, detection_id, event_id, rule_id, timestamp, protocol,
        #               severity, reason, evidence, src_ip, dst_ip, entity_ip,
        #               confidence, window_start, window_end, transaction_id, status, closed_at
        status_val = row[16] if len(row) > 16 and row[16] else "open"
        closed_at_val = (
            datetime.fromisoformat(row[17]) if len(row) > 17 and row[17] else None
        )
        return Finding(
            detection_id=row[1],
            event_id=row[2],
            rule_id=row[3],
            timestamp=datetime.fromisoformat(row[4]),
            protocol=row[5],
            severity=row[6],
            reason=row[7],
            evidence=json.loads(row[8]),
            src_ip=row[9],
            dst_ip=row[10],
            entity_ip=row[11],
            confidence=row[12],
            window_start=datetime.fromisoformat(row[13]) if len(row) > 13 and row[13] else None,
            window_end=datetime.fromisoformat(row[14]) if len(row) > 14 and row[14] else None,
            transaction_id=row[15] if len(row) > 15 and row[15] else None,
            status=status_val,
            closed_at=closed_at_val,
        )

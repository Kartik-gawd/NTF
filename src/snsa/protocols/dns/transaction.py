"""DNS transaction tracking and correlation.

Associates DNS query and response packets into coherent transactions,
tracks lifecycle states (PENDING, COMPLETED, UNANSWERED, UNMATCHED_AT_EOF),
measures latency, and prevents duplicate alert generation.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, Any, Optional, Tuple, List, Iterator
from collections import OrderedDict
import uuid


def _generate_tx_id() -> str:
    return f"tx_{uuid.uuid4().hex[:12]}"


@dataclass
class DNSTransaction:
    """Represents a correlated DNS transaction (query + optional response)."""

    transaction_id: str = field(default_factory=_generate_tx_id)
    client_ip: str = ""
    client_port: Optional[int] = None
    resolver_ip: str = ""
    resolver_port: Optional[int] = None
    txn_id: int = 0
    qname: str = ""
    qtype: str = "A"
    transport: str = "UDP"
    state: str = "QUERY_OBSERVED"  # QUERY_OBSERVED, PENDING_RESPONSE, COMPLETED, UNANSWERED, UNMATCHED_AT_EOF, UNMATCHED_RESPONSE

    # Event references for forensic tracing
    query_event_id: Optional[int] = None
    query_time: Optional[datetime] = None
    response_event_id: Optional[int] = None
    response_time: Optional[datetime] = None

    # Response details
    rcode: Optional[str] = None
    answers: List[Dict[str, Any]] = field(default_factory=list)
    min_ttl: Optional[int] = None
    latency_ms: Optional[float] = None

    # Operational metrics
    retransmission_count: int = 0
    rule_findings: Dict[str, Any] = field(default_factory=dict)

    @property
    def query_observed(self) -> bool:
        return self.query_time is not None

    @property
    def response_observed(self) -> bool:
        return self.response_time is not None

    def to_evidence_dict(self) -> Dict[str, Any]:
        """Return a clean dictionary representation for Finding evidence."""
        return {
            "transaction_id": self.transaction_id,
            "state": self.state,
            "client_ip": self.client_ip,
            "resolver_ip": self.resolver_ip,
            "qname": self.qname,
            "qtype": self.qtype,
            "transport": self.transport,
            "query_observed": self.query_observed,
            "response_observed": self.response_observed,
            "query_event_id": self.query_event_id,
            "response_event_id": self.response_event_id,
            "rcode": self.rcode,
            "latency_ms": round(self.latency_ms, 2) if self.latency_ms is not None else None,
            "retransmissions": self.retransmission_count,
            "answers_count": len(self.answers),
        }


class DNSTransactionTracker:
    """Correlates DNS queries and responses into bounded, stateful transactions.

    Thread-safe within single-threaded offline PCAP analysis; uses LRU bounding
    to avoid memory exhaustion.
    """

    def __init__(self, timeout_seconds: float = 5.0, max_active: int = 50000) -> None:
        self.timeout_seconds = timeout_seconds
        self.max_active = max_active
        # Pending queries waiting for response:
        # key = (client_ip, client_port, resolver_ip, resolver_port, txn_id, qname, qtype, transport)
        self._pending: OrderedDict[Tuple, DNSTransaction] = OrderedDict()
        # Completed / finalized transactions index by transaction_id
        self._completed: OrderedDict[str, DNSTransaction] = OrderedDict()
        self._max_completed = max_active

    @staticmethod
    def extract_key(event: Any) -> Tuple[Tuple, bool, Dict[str, Any]]:
        """Extract canonical client/resolver attributes and transaction key."""
        payload = getattr(event, "payload", {}) or {}
        is_response = bool(payload.get("is_response", False))
        if not is_response and getattr(event, "event_type", "") == "response":
            is_response = True

        src_ip = getattr(event, "src_ip", "") or ""
        dst_ip = getattr(event, "dst_ip", "") or ""
        src_port = getattr(event, "src_port", None)
        dst_port = getattr(event, "dst_port", None)

        if is_response:
            client_ip = dst_ip
            client_port = dst_port
            resolver_ip = src_ip
            resolver_port = src_port
        else:
            client_ip = src_ip
            client_port = src_port
            resolver_ip = dst_ip
            resolver_port = dst_port

        txn_id = int(payload.get("txn_id", 0))
        qname = (payload.get("qname", "") or "").lower().rstrip(".")
        qtype = str(payload.get("qtype", "A"))
        transport = str(payload.get("transport", "UDP"))

        key = (client_ip, client_port, resolver_ip, resolver_port, txn_id, qname, qtype, transport)
        meta = {
            "client_ip": client_ip,
            "client_port": client_port,
            "resolver_ip": resolver_ip,
            "resolver_port": resolver_port,
            "txn_id": txn_id,
            "qname": qname,
            "qtype": qtype,
            "transport": transport,
            "is_response": is_response,
        }
        return key, is_response, meta

    def process_event(self, event: Any, event_id: Optional[int] = None) -> Tuple[DNSTransaction, Dict[str, Any]]:
        """Process a DNS NormalizedEvent, correlate it, and return (transaction, info)."""
        key, is_response, meta = self.extract_key(event)
        event_time = getattr(event, "timestamp", None) or datetime.utcnow()

        # Check timeouts for earlier queries
        expired = self._check_timeouts(event_time)

        if not is_response:
            # Query handling
            if key in self._pending:
                # Retransmission of existing pending query
                tx = self._pending[key]
                tx.retransmission_count += 1
                self._pending.move_to_end(key)
                return tx, {"is_retransmission": True, "is_new": False, "is_response": False, "expired": expired}

            # Enforce max active bounds
            if len(self._pending) >= self.max_active:
                oldest_key, oldest_tx = self._pending.popitem(last=False)
                oldest_tx.state = "UNANSWERED"
                self._archive_completed(oldest_tx)
                expired.append(oldest_tx)

            tx = DNSTransaction(
                client_ip=meta["client_ip"],
                client_port=meta["client_port"],
                resolver_ip=meta["resolver_ip"],
                resolver_port=meta["resolver_port"],
                txn_id=meta["txn_id"],
                qname=meta["qname"],
                qtype=meta["qtype"],
                transport=meta["transport"],
                state="PENDING_RESPONSE",
                query_event_id=event_id,
                query_time=event_time,
            )
            self._pending[key] = tx
            return tx, {"is_retransmission": False, "is_new": True, "is_response": False, "expired": expired}

        else:
            # Response handling
            payload = getattr(event, "payload", {}) or {}
            rcode = payload.get("rcode", "NOERROR")
            answers = payload.get("answers", [])
            min_ttl = None
            if answers:
                ttls = [int(a.get("ttl", 0)) for a in answers if "ttl" in a]
                if ttls:
                    min_ttl = min(ttls)

            if key in self._pending:
                tx = self._pending.pop(key)
                tx.state = "COMPLETED"
                tx.response_event_id = event_id
                tx.response_time = event_time
                tx.rcode = rcode
                tx.answers = answers
                tx.min_ttl = min_ttl

                if tx.query_time and event_time >= tx.query_time:
                    tx.latency_ms = (event_time - tx.query_time).total_seconds() * 1000.0
                else:
                    tx.latency_ms = 0.0

                self._archive_completed(tx)
                return tx, {"is_retransmission": False, "matched": True, "is_response": True, "expired": expired}
            else:
                # Unmatched response (query occurred before capture started or dropped)
                tx = DNSTransaction(
                    client_ip=meta["client_ip"],
                    client_port=meta["client_port"],
                    resolver_ip=meta["resolver_ip"],
                    resolver_port=meta["resolver_port"],
                    txn_id=meta["txn_id"],
                    qname=meta["qname"],
                    qtype=meta["qtype"],
                    transport=meta["transport"],
                    state="UNMATCHED_RESPONSE",
                    response_event_id=event_id,
                    response_time=event_time,
                    rcode=rcode,
                    answers=answers,
                    min_ttl=min_ttl,
                )
                self._archive_completed(tx)
                return tx, {"is_retransmission": False, "matched": False, "is_response": True, "expired": expired}

    def _check_timeouts(self, current_time: datetime) -> List[DNSTransaction]:
        """Expire queries that have waited longer than timeout_seconds."""
        if not self._pending:
            return []

        expired = []
        timeout_delta = timedelta(seconds=self.timeout_seconds)
        # Check from oldest (beginning of OrderedDict)
        keys_to_remove = []
        for k, tx in self._pending.items():
            if tx.query_time and (current_time - tx.query_time) > timeout_delta:
                keys_to_remove.append(k)
            else:
                # Since OrderedDict is insertion-ordered by default, we can break early
                # unless timestamps arrive out of order. Check up to 50 items.
                if len(keys_to_remove) == 0 and len(self._pending) > 100:
                    break

        for k in keys_to_remove:
            tx = self._pending.pop(k)
            tx.state = "UNANSWERED"
            self._archive_completed(tx)
            expired.append(tx)

        return expired

    def finalize(self, eof: bool = True) -> List[DNSTransaction]:
        """Finalize any remaining pending transactions when processing finishes."""
        finalized = []
        state_to_set = "UNMATCHED_AT_EOF" if eof else "UNANSWERED"
        while self._pending:
            _, tx = self._pending.popitem(last=False)
            tx.state = state_to_set
            self._archive_completed(tx)
            finalized.append(tx)
        return finalized

    def _archive_completed(self, tx: DNSTransaction) -> None:
        if len(self._completed) >= self._max_completed:
            self._completed.popitem(last=False)
        self._completed[tx.transaction_id] = tx

    def get_transaction(self, tx_id: str) -> Optional[DNSTransaction]:
        return self._completed.get(tx_id)

    def clear(self) -> None:
        """Reset tracker state completely between analysis sessions."""
        self._pending.clear()
        self._completed.clear()

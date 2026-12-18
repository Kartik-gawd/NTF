"""Protocol-agnostic detection engine with state management.

The DetectionEngine routes NormalizedEvents + features through
registered DetectionRules and collects Findings.  It provides a
shared StateManager that rules can use for cross-event analysis
(e.g. tracking NXDOMAIN frequencies over a sliding window).

The engine does NOT import any protocol parser, storage layer,
or dashboard module.
"""

from collections import deque, OrderedDict
from datetime import datetime, timedelta, timezone
from typing import List, Dict, Any, Optional


def _normalize_ts(ts: datetime) -> datetime:
    """Normalize timezone-aware datetimes to naive UTC for safe comparison."""
    if ts.tzinfo is not None:
        return ts.astimezone(timezone.utc).replace(tzinfo=None)
    return ts

from snsa.events.schema import NormalizedEvent
from snsa.detection.findings.models import Finding
from snsa.detection.interface import DetectionRule
from snsa.protocols.dns.transaction import DNSTransactionTracker


class StateManager:
    """Bounded, timestamp-aware observation history.

    Rules use a shared StateManager to record observations keyed by
    arbitrary string keys (e.g. "nxdomain:10.0.0.5") and query
    recent counts within a time window.

    This mechanism is protocol-agnostic: the same StateManager
    works for DNS, ARP, DHCP, etc. rules.
    """

    def __init__(self, default_window_seconds: int = 300,
                 max_observations: int = 10000, max_keys: int = 100000) -> None:
        self._default_window = timedelta(seconds=default_window_seconds)
        self._max_obs = max_observations
        self._max_keys = max_keys
        # key -> deque of timestamps
        self._observations: OrderedDict[str, deque] = OrderedDict()
        # key -> (value, timestamp) — bounded "latest value" store, shares
        # max_keys with _observations but is otherwise independent. Added
        # for rules that need "what currently owns this key" (e.g. ARP's
        # IP->MAC binding) rather than just a count of observations.
        self._latest_values: OrderedDict[str, Any] = OrderedDict()

    def record(self, key: str, timestamp: datetime) -> None:
        """Record an observation for *key* at *timestamp* (supports out-of-order skew)."""
        ts = _normalize_ts(timestamp)
        if key not in self._observations:
            if len(self._observations) >= self._max_keys:
                self._observations.popitem(last=False)
            self._observations[key] = deque(maxlen=self._max_obs)
        else:
            self._observations.move_to_end(key)

        obs = self._observations[key]
        if not obs or ts >= obs[-1]:
            obs.append(ts)
            return

        # Out-of-order timestamp: insert in sorted position from the right
        tail: List[datetime] = []
        while obs and obs[-1] > ts:
            tail.append(obs.pop())
        obs.append(ts)
        while tail:
            obs.append(tail.pop())

    def count_recent(self, key: str, timestamp: datetime,
                     window_seconds: Optional[int] = None) -> int:
        """Count observations for *key* within the window ending at *timestamp*."""
        if key not in self._observations:
            return 0
        
        # Touch key for LRU eviction logic
        self._observations.move_to_end(key)

        ts = _normalize_ts(timestamp)
        window = (timedelta(seconds=window_seconds)
                  if window_seconds is not None
                  else self._default_window)
        cutoff = ts - window
        obs = self._observations[key]
        
        count = 0
        for t in reversed(obs):
            if t < cutoff:
                break
            count += 1
        return count

    def get_observations(self, key: str) -> List[datetime]:
        """Return all stored observations for *key* (for testing)."""
        if key not in self._observations:
            return []
        self._observations.move_to_end(key)
        return list(self._observations[key])

    def record_value(self, key: str, timestamp: datetime, value: Any) -> None:
        """Record the latest *value* observed for *key* at *timestamp*.

        Overwrites any prior value for this key. Bounded by the same
        max_keys LRU eviction as the timestamp observations.
        """
        ts = _normalize_ts(timestamp)
        if key not in self._latest_values and len(self._latest_values) >= self._max_keys:
            self._latest_values.popitem(last=False)
        self._latest_values[key] = (value, ts)
        self._latest_values.move_to_end(key)

    def get_latest_value(self, key: str) -> Optional[Any]:
        """Return the most recently recorded value for *key*, or None."""
        if key not in self._latest_values:
            return None
        self._latest_values.move_to_end(key)
        return self._latest_values[key][0]

    def prune_expired(self, reference_time: datetime, max_age_seconds: int = 3600) -> int:
        """Prune observation timestamps and latest values older than *max_age_seconds*."""
        ref = _normalize_ts(reference_time)
        cutoff = ref - timedelta(seconds=max_age_seconds)
        removed = 0

        empty_keys: List[str] = []
        for key, obs in self._observations.items():
            while obs and obs[0] < cutoff:
                obs.popleft()
                removed += 1
            if not obs:
                empty_keys.append(key)
        for key in empty_keys:
            del self._observations[key]

        stale_val_keys = [
            key for key, (_, ts) in self._latest_values.items()
            if ts < cutoff
        ]
        for key in stale_val_keys:
            del self._latest_values[key]
            removed += 1

        return removed

    def clear(self) -> None:
        """Reset all state (useful between analysis runs)."""
        self._observations.clear()
        self._latest_values.clear()


class EventLog:
    """Raw event buffer for cross-rule investigation correlation."""
    def __init__(self, window_seconds: int = 300, max_events_per_key: int = 10000, max_keys: int = 100000):
        self._max_events = max_events_per_key
        self._max_keys = max_keys
        self._window = timedelta(seconds=window_seconds)
        self._log: OrderedDict[str, deque] = OrderedDict()

    def record(self, event: NormalizedEvent) -> None:
        src_ip = event.src_ip or "unknown"
        if src_ip not in self._log:
            if len(self._log) >= self._max_keys:
                self._log.popitem(last=False)
            self._log[src_ip] = deque(maxlen=self._max_events)
        else:
            self._log.move_to_end(src_ip)
            
        record = {
            "timestamp": event.timestamp,
            "src_ip": src_ip,
            "dst_ip": event.dst_ip,
            "qname": event.payload.get('qname') if event.payload else None,
            "qtype": event.payload.get('qtype') if event.payload else None,
            "is_response": event.event_type == "response",
            "rcode": event.payload.get('rcode') if event.payload else None,
            "ttl": event.payload.get('ttl') if event.payload else None
        }
        self._log[src_ip].append(record)

    def get_events(self, src_ip: str, start: datetime, end: datetime) -> List[Dict[str, Any]]:
        if src_ip not in self._log:
            return []
        self._log.move_to_end(src_ip)
        s_norm = _normalize_ts(start)
        e_norm = _normalize_ts(end)
        return [e for e in self._log[src_ip] if s_norm <= _normalize_ts(e['timestamp']) <= e_norm]

    def prune_expired(self, reference_time: datetime, max_age_seconds: Optional[int] = None) -> int:
        """Prune buffered events older than the retention window."""
        ref = _normalize_ts(reference_time)
        window = timedelta(seconds=max_age_seconds) if max_age_seconds is not None else self._window
        cutoff = ref - window
        removed = 0
        empty_keys: List[str] = []
        for key, dq in self._log.items():
            while dq and _normalize_ts(dq[0]["timestamp"]) < cutoff:
                dq.popleft()
                removed += 1
            if not dq:
                empty_keys.append(key)
        for key in empty_keys:
            del self._log[key]
        return removed

    def clear(self) -> None:
        self._log.clear()


class DetectionEngine:
    """Protocol-agnostic detection engine.

    Attributes:
        state: A shared StateManager accessible by all rules.
        events: A raw EventLog for entity investigation.
    """

    def __init__(self, window_seconds: int = 300) -> None:
        self._rules: List[DetectionRule] = []
        self.state = StateManager(default_window_seconds=window_seconds)
        self.events = EventLog(window_seconds=window_seconds)
        self.dns_tracker = DNSTransactionTracker(timeout_seconds=5.0)

    def add_rule(self, rule: DetectionRule) -> None:
        """Register a detection rule and inject shared state."""
        if not getattr(rule, "enabled", True):
            return
        rule.set_state(self.state)
        self._rules.append(rule)

    @property
    def rules(self) -> List[DetectionRule]:
        """Return the list of registered rules (read-only view)."""
        return list(self._rules)

    def process(self, event: NormalizedEvent,
                features: Dict[str, Any]) -> List[Finding]:
        """Evaluate all registered rules against *event* + *features*.

        Returns a (possibly empty) list of Findings.
        """
        self.events.record(event)
        tx = None
        if event.protocol == "DNS":
            tx, tx_info = self.dns_tracker.process_event(
                event, event_id=features.get("event_id")
            )
            features["transaction"] = tx
            features["is_retransmission"] = tx_info.get("is_retransmission", False)
            features["is_matched_response"] = tx_info.get("matched", False)
            features["expired_transactions"] = tx_info.get("expired", [])
            if event.payload is not None:
                event.payload["transaction_id"] = tx.transaction_id
                event.payload["transaction_state"] = tx.state

        findings: List[Finding] = []
        for rule in self._rules:
            if not getattr(rule, "enabled", True):
                continue
            result = rule.evaluate(event, features)
            if result is None:
                continue
            # A rule may return a single Finding or a list
            if isinstance(result, list):
                valid_res = [r for r in result if r is not None]
            else:
                valid_res = [result]

            for f in valid_res:
                if tx is not None:
                    if not getattr(f, "transaction_id", None):
                        f.transaction_id = tx.transaction_id
                    if isinstance(f.evidence, dict):
                        f.evidence["transaction"] = tx.to_evidence_dict()
                        f.evidence["transaction_id"] = tx.transaction_id
                findings.append(f)

        return findings

    def prune(self, reference_time: Optional[datetime] = None, max_age_seconds: int = 3600) -> int:
        """Prune expired state entries so memory stays bounded during long live runs."""
        ref = reference_time or datetime.now(timezone.utc).replace(tzinfo=None)
        removed = self.state.prune_expired(ref, max_age_seconds=max_age_seconds)
        removed += self.events.prune_expired(ref, max_age_seconds=max_age_seconds)
        return removed

    def reset(self) -> None:
        """Clear engine state (e.g. between PCAP analyses)."""
        self.state.clear()
        self.events.clear()
        self.dns_tracker.clear()
        for rule in self._rules:
            reset_fn = getattr(rule, "reset", None)
            if callable(reset_fn):
                reset_fn()

    def finalize(self, eof: bool = True) -> List[Any]:
        """Finalize any pending protocol transactions at the end of capture."""
        return self.dns_tracker.finalize(eof=eof)

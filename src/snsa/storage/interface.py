"""Abstract storage interface for events and findings.

Concrete implementations (e.g. SQLiteStore) persist NormalizedEvents
and Findings without knowing which protocol produced them.  Query
methods return generic model objects so the dashboard layer never
needs to import protocol parsers.
"""

from abc import ABC, abstractmethod
from typing import List, Optional, Dict, Any
from snsa.events.schema import NormalizedEvent
from snsa.detection.findings.models import Finding


class EventStore(ABC):
    """Persist and retrieve security events and detection findings."""

    # ---- write ----

    @abstractmethod
    def save_event(self, event: NormalizedEvent) -> None:
        """Persist a single normalized event."""

    @abstractmethod
    def save_finding(self, finding: Finding) -> None:
        """Persist a single detection finding."""

    # ---- read: events ----

    @abstractmethod
    def get_events(
        self,
        protocol: Optional[str] = None,
        event_type: Optional[str] = None,
        src_ip: Optional[str] = None,
        limit: int = 500,
        offset: int = 0,
    ) -> List[NormalizedEvent]:
        """Return events matching optional filters, most-recent first."""

    @abstractmethod
    def count_events(
        self,
        protocol: Optional[str] = None,
        event_type: Optional[str] = None,
    ) -> int:
        """Return total count of events matching optional filters."""

    # ---- read: findings ----

    @abstractmethod
    def get_findings(
        self,
        protocol: Optional[str] = None,
        severity: Optional[str] = None,
        rule_id: Optional[str] = None,
        limit: int = 500,
        offset: int = 0,
    ) -> List[Finding]:
        """Return findings matching optional filters, most-recent first."""

    @abstractmethod
    def count_findings(
        self,
        protocol: Optional[str] = None,
        severity: Optional[str] = None,
    ) -> int:
        """Return total count of findings matching optional filters."""

    # ---- lifecycle ----

    @abstractmethod
    def close(self) -> None:
        """Release any held resources (DB connections, etc.)."""

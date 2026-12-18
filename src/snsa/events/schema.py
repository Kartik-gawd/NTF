"""Protocol-agnostic normalized security event model.

NormalizedEvent is the central abstraction of the SNSA pipeline.
Every protocol parser produces NormalizedEvents; downstream layers
(features, detection, storage, dashboard) consume them without
knowing which protocol or capture source produced them.
"""

from dataclasses import dataclass, field, asdict
from typing import Dict, Any, Optional, List
from datetime import datetime
import json


@dataclass
class NormalizedEvent:
    """A single protocol-independent security event.

    Attributes:
        timestamp: When the event was observed.
        protocol: Upper-case protocol identifier (e.g. "DNS", "ARP").
        src_ip: Source IP address, if applicable.
        dst_ip: Destination IP address, if applicable.
        src_port: Source port, if applicable.
        dst_port: Destination port, if applicable.
        event_type: Protocol-specific event classification
                    (e.g. "query", "response").
        payload: Arbitrary protocol-specific data as a flat dictionary.
                 Keys are strings; values must be JSON-serializable.
        raw_evidence: Optional reference information such as packet
                      hex or frame number for forensic traceability.
    """
    timestamp: datetime
    protocol: str
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    event_type: str = ""
    payload: Dict[str, Any] = field(default_factory=dict)
    raw_evidence: Optional[str] = None

    # ---- serialization helpers ----

    def to_dict(self) -> Dict[str, Any]:
        """Convert to a plain dictionary with ISO-formatted timestamp."""
        d = asdict(self)
        d["timestamp"] = self.timestamp.isoformat()
        return d

    def to_json(self) -> str:
        """Serialize to a JSON string."""
        return json.dumps(self.to_dict())

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "NormalizedEvent":
        """Reconstruct from a dictionary (e.g. from JSON or SQLite)."""
        data = dict(data)  # shallow copy to avoid mutating caller
        ts = data.get("timestamp")
        if isinstance(ts, str):
            data["timestamp"] = datetime.fromisoformat(ts)
        return cls(**data)

    @classmethod
    def from_json(cls, raw: str) -> "NormalizedEvent":
        """Deserialize from a JSON string."""
        return cls.from_dict(json.loads(raw))

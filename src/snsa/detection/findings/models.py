from dataclasses import dataclass, field, asdict
from typing import Dict, Any, Optional
from datetime import datetime
import json
import uuid

# Generate a short unique detection id
def _generate_id() -> str:
    return uuid.uuid4().hex[:12]

@dataclass
class Finding:

    rule_id: str
    timestamp: datetime
    protocol: str
    severity: str
    reason: str
    detection_id: str = field(default_factory=_generate_id)
    evidence: Dict[str, Any] = field(default_factory=dict)
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    entity_ip: Optional[str] = None
    event_id: Optional[int] = None
    confidence: Optional[float] = None
    heuristic_score: Optional[float] = None
    window_start: Optional[datetime] = None
    window_end: Optional[datetime] = None
    transaction_id: Optional[str] = None
    status: str = "open"
    closed_at: Optional[datetime] = None

    # serialization helpers 
    # dict to iso timestamp
    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["timestamp"] = self.timestamp.isoformat()
        if self.window_start: d["window_start"] = self.window_start.isoformat()
        if self.window_end: d["window_end"] = self.window_end.isoformat()
        if self.closed_at: d["closed_at"] = self.closed_at.isoformat()
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Finding":
        """Reconstruct from a dictionary."""
        data = dict(data)
        ts = data.get("timestamp")
        if isinstance(ts, str):
            data["timestamp"] = datetime.fromisoformat(ts)
        w_s = data.get("window_start")
        if isinstance(w_s, str):
            data["window_start"] = datetime.fromisoformat(w_s)
        w_e = data.get("window_end")
        if isinstance(w_e, str):
            data["window_end"] = datetime.fromisoformat(w_e)
        c_at = data.get("closed_at")
        if isinstance(c_at, str):
            data["closed_at"] = datetime.fromisoformat(c_at)
        return cls(**data)

    @classmethod
    def from_json(cls, raw: str) -> "Finding":
        """Deserialize from a JSON string."""
        return cls.from_dict(json.loads(raw))
"""DHCP feature extractor.

Mirrors DNSFeatureExtractor/ARPFeatureExtractor's contract: a thin,
best-effort pass of convenience values from the parser payload. Rules
must not depend on any key here being present -- every DHCP rule
recomputes what it needs from event.payload/event_type directly.
"""

from typing import Any, Dict
from snsa.events.schema import NormalizedEvent

_CLIENT_TYPES = {"discover", "request", "decline", "release", "inform"}
_SERVER_TYPES = {"offer", "ack", "nak"}


class DHCPFeatureExtractor:
    def extract(self, event: NormalizedEvent) -> Dict[str, Any]:
        p = event.payload
        return {
            "event_type": event.event_type,
            "is_client_message": event.event_type in _CLIENT_TYPES,
            "is_server_message": event.event_type in _SERVER_TYPES,
            "has_wpad": bool(p.get("wpad_url")),
            "xid": p.get("xid"),
            "client_mac": p.get("client_mac", ""),
        }

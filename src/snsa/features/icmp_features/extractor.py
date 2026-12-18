"""ICMP feature extraction -- per-packet payload and semantic attributes.

Extracts security-relevant features from ICMP NormalizedEvents. These
features are consumed by detection rules and can also serve as an ML
feature vector (see DNSFeatureExtractor for the parallel DNS version).

All features are derived from the event payload without requiring
cross-event state. Stateful features (window counts, burst/flow
tracking) belong in the detection engine / rule layer, exactly as the
DNS extractor's docstring specifies.
"""

from typing import Any, Dict

from snsa.features.interface import FeatureExtractor
from snsa.events.schema import NormalizedEvent

# Tier 1 (never learned): RFC wire-format baseline for a standard
# ping payload -- 56 bytes of data (+ 8 bytes of ICMP header, which
# is not part of `payload_size`). Used to compute how far a given
# packet's payload size deviates from that baseline.
_BASELINE_PAYLOAD_SIZE = 56

# ICMP types that legitimately carry an echo-style id/seq pair.
_ECHO_TYPES = {0, 8}

# Non-echo, non-error-reporting ICMP types used for legacy
# diagnostic/OS-fingerprinting-style queries (timestamp, information,
# address mask request/reply). Seeing these at all on a modern
# network is unusual and is a recon-style signal in its own right.
_LEGACY_DIAGNOSTIC_TYPES = {13, 14, 15, 16, 17, 18}


class ICMPFeatureExtractor(FeatureExtractor):
    """Extract per-packet features from ICMP events.

    The output dictionary uses stable string keys suitable for both
    rule-based evaluation and future ML model input, mirroring
    DNSFeatureExtractor's contract.
    """

    def extract(self, event: NormalizedEvent) -> Dict[str, Any]:
        """Return a feature dictionary for an ICMP NormalizedEvent.

        Returns an empty dict if the event is not an ICMP event.
        """
        if event.protocol != "ICMP":
            return {}

        payload = event.payload
        icmp_type = payload.get("type", -1)
        icmp_code = payload.get("code", 0)
        payload_size = payload.get("payload_size", 0)
        payload_entropy = payload.get("payload_entropy", 0.0)

        is_echo = icmp_type in _ECHO_TYPES
        is_response = bool(payload.get("is_response", False))

        payload_size_delta = payload_size - _BASELINE_PAYLOAD_SIZE

        features: Dict[str, Any] = {
            # Protocol semantics
            "type": icmp_type,
            "code": icmp_code,
            "event_type": event.event_type,
            "is_response": is_response,
            "is_echo_request": event.event_type == "echo_request",
            "is_echo_reply": event.event_type == "echo_reply",
            "is_dest_unreachable": event.event_type == "dest_unreachable",
            "is_redirect": event.event_type == "redirect",
            "is_time_exceeded": event.event_type == "time_exceeded",
            "is_legacy_diagnostic_type": icmp_type in _LEGACY_DIAGNOSTIC_TYPES,
            # Identification
            "icmp_id": payload.get("icmp_id"),
            "icmp_seq": payload.get("icmp_seq"),
            "has_echo_identifiers": is_echo and payload.get("icmp_id") is not None,
            # Payload
            "payload_size": payload_size,
            "payload_size_delta": payload_size_delta,
            "payload_entropy": payload_entropy,
            "has_payload": payload_size > 0,
            # Routing / topology context
            "ttl": payload.get("ttl", 0),
            "is_broadcast_dst": bool(payload.get("is_broadcast_dst", False)),
            "redirect_gw": payload.get("redirect_gw"),
            "embedded_dst_ip": payload.get("embedded_dst_ip"),
        }
        return features

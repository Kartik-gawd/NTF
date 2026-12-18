"""ARP feature extractor.

Mirrors DNSFeatureExtractor's contract: a thin, best-effort pass of
convenience booleans/strings derived from the parser payload into the
flat `features` dict rules consume. Rules must not depend on any key
here being present -- every ARP rule recomputes what it needs from
`event.payload` directly if a feature is missing, the same
graceful-fallback pattern `DNSDGARule.evaluate()` uses for `entropy`
etc. This extractor exists for convenience/precompute, not as the
sole source of truth.
"""

from typing import Any, Dict
from snsa.events.schema import NormalizedEvent


class ARPFeatureExtractor:
    def extract(self, event: NormalizedEvent) -> Dict[str, Any]:
        p = event.payload
        return {
            "opcode": p.get("opcode"),
            "is_reply": p.get("opcode") == 2,
            "is_request": p.get("opcode") == 1,
            "is_gratuitous": p.get("is_gratuitous", False),
            "is_probe": p.get("is_probe", False),
            "is_broadcast": p.get("is_broadcast", False),
            "src_mac": p.get("src_mac", ""),
            "claimed_ip": p.get("psrc", ""),
            "target_ip": p.get("pdst", ""),
        }

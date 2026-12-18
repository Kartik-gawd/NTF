"""mDNS / DNS-SD name handling (RFC 6762 s16, RFC 6763 s4).

Service-instance identity is the *full* instance name
``<Instance>.<_service>.<_proto>.<domain>``, compared ASCII-case-insensitively
(RFC 6762 s16 folds only A-Z).  It is independent of the announcing IP.
"""

from dataclasses import dataclass
from typing import List, Optional

_LOWER = {c: c + 32 for c in range(65, 91)}
META_LABELS = ["_services", "_dns-sd", "_udp"]


def ascii_lower(s: str) -> str:
    return s.translate(_LOWER)


def escape_label(label: str) -> str:
    return label.replace("\\", "\\\\").replace(".", "\\.")


def labels_to_name(labels: List[str]) -> str:
    return ".".join(escape_label(x) for x in labels)


@dataclass(frozen=True)
class ServiceName:
    instance: Optional[str]      # original-case instance label, None for type names
    service_type: Optional[str]  # lower-case "_ipp._tcp"
    subtype: Optional[str]
    domain: str
    is_meta: bool


_EMPTY = ServiceName(None, None, None, "", False)


def parse_service_name(labels: List[str]) -> ServiceName:
    low = [ascii_lower(x) for x in labels]
    if low[:3] == META_LABELS:
        return ServiceName(None, "_services._dns-sd._udp", None,
                           labels_to_name(labels[3:]), True)
    for i in range(len(low) - 1):
        if low[i].startswith("_") and low[i] != "_sub" and low[i + 1] in ("_tcp", "_udp"):
            before = labels[:i]
            domain = labels_to_name(labels[i + 2:])
            stype = f"{low[i]}.{low[i + 1]}"
            if before and ascii_lower(before[-1]) == "_sub":
                sub = ".".join(before[:-1]) or None
                return ServiceName(None, stype, sub, domain, False)
            instance = ".".join(before) if before else None
            return ServiceName(instance, stype, None, domain, False)
    return _EMPTY

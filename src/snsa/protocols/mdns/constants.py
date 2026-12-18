"""Wire-level mDNS constants (Tier 1: protocol semantics, never calibrated).

Single source of truth for the protocol label.  The dashboard filters and
zero-fills on the exact string ``"mDNS"`` (dashboard/server.py,
static/app.js, static/index.html), so that is the stored identifier.
Comparisons elsewhere go through ``is_mdns_protocol`` (case-insensitive) so a
parser/rule pair never silently stops matching over casing.
"""

PROTOCOL = "mDNS"
MDNS_PORT = 5353
MDNS_V4_GROUP = "224.0.0.251"
MDNS_V6_GROUP = "ff02::fb"
META_QUERY_NAME = "_services._dns-sd._udp.local"


def is_mdns_protocol(value: object) -> bool:
    return isinstance(value, str) and value.lower() == "mdns"

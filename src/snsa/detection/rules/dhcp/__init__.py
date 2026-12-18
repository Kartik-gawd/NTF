"""DHCP detection rules (five rules)."""

from typing import Any, List

from .dhcp_fingerprint_anomaly import DHCPFingerprintAnomalyRule
from .dhcp_lease_anomaly import DHCPLeaseAnomalyRule
from .dhcp_rogue_server import DHCPRogueServerRule
from .dhcp_spoofing import DHCPSpoofingRule
from .dhcp_starvation import DHCPStarvationRule

DHCP_RULE_CLASSES = (
    DHCPRogueServerRule,
    DHCPStarvationRule,
    DHCPSpoofingRule,
    DHCPLeaseAnomalyRule,
    DHCPFingerprintAnomalyRule,
)


def get_dhcp_rules() -> List[Any]:
    return [cls() for cls in DHCP_RULE_CLASSES]


def register_dhcp_rules(engine: Any) -> List[Any]:
    rules = get_dhcp_rules()
    for rule in rules:
        engine.add_rule(rule)
    return rules


__all__ = [
    "DHCP_RULE_CLASSES",
    "get_dhcp_rules",
    "register_dhcp_rules",
    "DHCPRogueServerRule",
    "DHCPStarvationRule",
    "DHCPSpoofingRule",
    "DHCPLeaseAnomalyRule",
    "DHCPFingerprintAnomalyRule",
]

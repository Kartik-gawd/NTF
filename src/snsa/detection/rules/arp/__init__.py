"""ARP detection rules package."""

from typing import Any, List

from .arp_flood import ARPFloodRule
from .arp_gratuitous_anomaly import ARPGratuitousAnomalyRule
from .arp_mac_cloning import ARPMACCloningRule
from .arp_recon import ARPReconRule
from .arp_spoofing import ARPSpoofingRule

ARP_RULE_CLASSES = (
    ARPSpoofingRule,
    ARPFloodRule,
    ARPReconRule,
    ARPMACCloningRule,
    ARPGratuitousAnomalyRule,
)


def get_arp_rules() -> List[Any]:
    return [cls() for cls in ARP_RULE_CLASSES]


def register_arp_rules(engine: Any) -> List[Any]:
    rules = get_arp_rules()
    for rule in rules:
        engine.add_rule(rule)
    return rules


__all__ = [
    "ARP_RULE_CLASSES",
    "get_arp_rules",
    "register_arp_rules",
    "ARPSpoofingRule",
    "ARPFloodRule",
    "ARPReconRule",
    "ARPMACCloningRule",
    "ARPGratuitousAnomalyRule",
]

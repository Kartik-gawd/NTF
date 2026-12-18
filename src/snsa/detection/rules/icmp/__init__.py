"""ICMP detection rules package."""

from typing import Any, List

from .covert_channel import ICMPCovertChannelRule
from .flood import ICMPFloodRule
from .recon import ICMPReconRule
from .redirect import ICMPRedirectRule
from .tunneling import ICMPTunnelingRule

ICMP_RULE_CLASSES = (
    ICMPFloodRule,
    ICMPReconRule,
    ICMPTunnelingRule,
    ICMPCovertChannelRule,
    ICMPRedirectRule,
)


def get_icmp_rules() -> List[Any]:
    return [cls() for cls in ICMP_RULE_CLASSES]


def register_icmp_rules(engine: Any) -> List[Any]:
    rules = get_icmp_rules()
    for rule in rules:
        engine.add_rule(rule)
    return rules


__all__ = [
    "ICMP_RULE_CLASSES",
    "get_icmp_rules",
    "register_icmp_rules",
    "ICMPFloodRule",
    "ICMPReconRule",
    "ICMPTunnelingRule",
    "ICMPCovertChannelRule",
    "ICMPRedirectRule",
]

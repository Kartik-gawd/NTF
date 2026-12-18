"""mDNS detection rules (five planned rules) + shared state and calibration."""

from typing import Any, List, Optional

from .base import get_shared_state
from .cache_poisoning import MDNSCachePoisoningRule
from .flood import MDNSFloodRule
from .model import MDNSModelError, get_model, load_model
from .recon import MDNSReconRule
from .service_anomaly import MDNSServiceAnomalyRule
from .spoofing import MDNSSpoofingRule
from .state import MDNSState

MDNS_RULE_CLASSES = (MDNSSpoofingRule, MDNSReconRule, MDNSCachePoisoningRule,
                     MDNSFloodRule, MDNSServiceAnomalyRule)


def get_mdns_rules(model: Optional[dict] = None, state: Optional[MDNSState] = None) -> List[Any]:
    """Instantiate the five rules sharing ONE ``MDNSState`` (required: the rules
    relate events through shared announcement/query history).  A fresh state is
    created unless one is supplied, so two engines never share tracking state."""
    if state is None:
        state = MDNSState(model if model is not None else get_model())
    return [cls(model=model, mdns_state=state) for cls in MDNS_RULE_CLASSES]


def register_mdns_rules(engine: Any, *, model: Optional[dict] = None,
                        state: Optional[MDNSState] = None) -> List[Any]:
    """Register the five rules on a ``DetectionEngine`` via ``engine.add_rule``
    (which injects the engine's StateManager through ``rule.set_state``).
    Does not touch any existing (DNS/ARP/...) rule."""
    rules = get_mdns_rules(model=model, state=state)
    for rule in rules:
        engine.add_rule(rule)
    return rules


__all__ = ["MDNS_RULE_CLASSES", "get_mdns_rules", "register_mdns_rules", "MDNSState",
           "MDNSSpoofingRule", "MDNSReconRule", "MDNSCachePoisoningRule", "MDNSFloodRule",
           "MDNSServiceAnomalyRule", "MDNSModelError", "get_model", "load_model",
           "get_shared_state"]

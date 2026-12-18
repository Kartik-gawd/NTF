"""Abstract base class for detection rules.

Each detection rule consumes a NormalizedEvent and its extracted
features, and optionally produces a Finding.

Rules may be stateless (single-event evaluation) or stateful
(using the engine's StateManager for cross-event analysis).
"""

from abc import ABC, abstractmethod
from typing import Dict, Any, Optional, Union, List, TYPE_CHECKING

from snsa.events.schema import NormalizedEvent
from snsa.detection.findings.models import Finding

if TYPE_CHECKING:
    from snsa.detection.engine import StateManager


class DetectionRule(ABC):
    """Base class for all detection rules.

    Attributes:
        rule_id: Unique string identifier for this rule.
        _state: Reference to the engine's StateManager, injected
                by the engine at registration time.
    """

    rule_id: str = ""

    def set_state(self, state: "StateManager") -> None:
        """Inject the engine's shared state manager."""
        self._state = state

    @property
    def state(self) -> "StateManager":
        """Access the engine's shared state manager."""
        return self._state

    @abstractmethod
    def evaluate(
        self, event: NormalizedEvent, features: Dict[str, Any]
    ) -> Optional[Union[Finding, List[Finding]]]:
        """Evaluate the rule against a single event.

        Returns None if no detection, a Finding, or a list of Findings.
        """

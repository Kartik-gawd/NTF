from abc import ABC, abstractmethod
from snsa.events.schema import NormalizedEvent
from typing import Dict, Any

class FeatureExtractor(ABC):
    @abstractmethod
    def extract(self, event: NormalizedEvent) -> Dict[str, Any]:
        pass


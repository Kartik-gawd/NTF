"""Abstract base class for protocol-specific packet parsers.

Each protocol (DNS, ARP, DHCP, …) implements this interface.
The parser receives a raw packet and either returns a NormalizedEvent
or None if the packet is not relevant to that protocol.
"""

from abc import ABC, abstractmethod
from typing import Any, Optional
from snsa.events.schema import NormalizedEvent


class ProtocolParser(ABC):
    """Parse a raw packet into a protocol-independent NormalizedEvent.

    Implementations must be stateless — any cross-packet state
    (e.g. frequency counters) belongs in the detection engine or
    feature layer, not here.
    """

    @abstractmethod
    def parse(self, packet: Any) -> Optional[NormalizedEvent]:
        """Parse *packet* and return a NormalizedEvent, or None.

        Args:
            packet: A raw packet object (e.g. a Scapy packet).

        Returns:
            A NormalizedEvent if the packet is relevant to this
            protocol, otherwise None.
        """

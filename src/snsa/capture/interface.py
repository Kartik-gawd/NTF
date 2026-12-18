from abc import ABC, abstractmethod
from typing import Iterable


class CaptureSource(ABC):
    """Abstract packet capture source (offline PCAP or live interface)."""

    @abstractmethod
    def read_packets(self) -> Iterable:
        """Yield captured Scapy packets."""
        pass

    def stop(self) -> None:
        """Signal the capture source to stop (no-op for static sources)."""
        return None

    def close(self) -> None:
        """Release any resources held by the capture source."""
        self.stop()

    def __enter__(self) -> "CaptureSource":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()



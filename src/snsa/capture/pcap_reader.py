import os
from typing import Iterable

import scapy.all as scapy
from scapy.error import Scapy_Exception

from snsa.capture.interface import CaptureSource


class PCAPReadError(ValueError):
    """Raised when an input file is missing or not a valid PCAP/PCAPNG capture."""


class PCAPReader(CaptureSource):
    def __init__(self, pcap_path: str):
        self.pcap_path = pcap_path

    def read_packets(self) -> Iterable:
        if not os.path.exists(self.pcap_path):
            raise FileNotFoundError(f"PCAP file not found: {self.pcap_path}")
        if os.path.isdir(self.pcap_path):
            raise PCAPReadError(f"Path is a directory, not a PCAP file: {self.pcap_path}")
        if os.path.getsize(self.pcap_path) == 0:
            # Empty PCAP (0 bytes) -> yield 0 packets cleanly
            return

        reader = None
        try:
            with open(self.pcap_path, "rb") as fh:
                reader = scapy.PcapReader(fh)
                for pkt in reader:
                    yield pkt
        except Scapy_Exception as exc:
            msg = str(exc)
            if "No data could be read" in msg:
                # Valid header-only / empty capture with 0 packets
                return
            raise PCAPReadError(
                f"Invalid or unsupported PCAP/PCAPNG file '{self.pcap_path}': {msg}"
            ) from exc
        finally:
            if reader is not None:
                try:
                    reader.close()
                except Exception:
                    pass



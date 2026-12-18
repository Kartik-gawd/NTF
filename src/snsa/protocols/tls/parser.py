"""Stateless TLS protocol parser for extracting ClientHello and SNI metadata.

Extracts Server Name Indication (SNI) hostnames from TLS ClientHello handshakes
across TLS 1.0, 1.1, 1.2, and 1.3 without decrypting traffic.
"""

from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

from snsa.events.schema import NormalizedEvent
from snsa.protocols.interface import ProtocolParser

# TLS Record & Handshake constants
_TLS_RECORD_HANDSHAKE = 0x16
_TLS_HANDSHAKE_CLIENT_HELLO = 0x01

# Known TLS extension types
_EXT_SNI = 0x0000
_EXT_SUPPORTED_VERSIONS = 0x002B

# ECH (Encrypted Client Hello) extension type identifiers (RFC 8744 / draft IDs)
_ECH_EXT_TYPES = {0xFE0D, 0xFE08, 0xFE07, 0xFE09, 0xFD00}

# TLS Version mappings
_VERSION_MAP = {
    0x0304: "TLS 1.3",
    0x0303: "TLS 1.2",
    0x0302: "TLS 1.1",
    0x0301: "TLS 1.0",
    0x0300: "SSL 3.0",
}


class TLSParser(ProtocolParser):
    """Parses raw network packets to identify TLS ClientHello and extract SNI.

    Features:
    - Supports TLS 1.0 through TLS 1.3.
    - Extracts SNI hostnames honestly without guessing.
    - Identifies Encrypted ClientHello (ECH) when present.
    - Filters TCP retransmissions of the same ClientHello to avoid duplicate findings.
    - Never throws on malformed, truncated, or non-TLS packets.
    """

    def __init__(self, max_recent_handshakes: int = 5000) -> None:
        # Deduplication cache: (src_ip, src_port, dst_ip, dst_port, seq) -> timestamp
        self._recent_handshakes: OrderedDict[Tuple[str, int, str, int, int], float] = OrderedDict()
        self._max_recent = max_recent_handshakes

    def reset(self) -> None:
        """Clear parser retransmission cache."""
        self._recent_handshakes.clear()

    def parse(self, packet: Any) -> Optional[NormalizedEvent]:
        """Parse packet and return NormalizedEvent if valid TLS ClientHello, else None."""
        if not hasattr(packet, "haslayer"):
            return None

        # Must have TCP layer and IP/IPv6 layer
        if not packet.haslayer("TCP"):
            return None

        # Extract IP addresses
        src_ip = None
        dst_ip = None
        if packet.haslayer("IP"):
            src_ip = packet["IP"].src
            dst_ip = packet["IP"].dst
        elif packet.haslayer("IPv6"):
            src_ip = packet["IPv6"].src
            dst_ip = packet["IPv6"].dst
        else:
            return None

        tcp = packet["TCP"]
        src_port = getattr(tcp, "sport", None)
        dst_port = getattr(tcp, "dport", None)
        seq = getattr(tcp, "seq", 0)

        # Extract raw TCP payload bytes
        raw_payload = bytes(tcp.payload)
        if not raw_payload or len(raw_payload) < 6:
            return None

        # Parse TLS ClientHello
        parsed_data = self._parse_client_hello(raw_payload)
        if parsed_data is None:
            return None

        # Retransmission check: ignore exact same TCP stream ClientHello retransmissions
        conn_key = (src_ip, src_port, dst_ip, dst_port, seq)
        pkt_time = float(getattr(packet, "time", 0.0)) or datetime.now(timezone.utc).timestamp()
        if conn_key in self._recent_handshakes:
            prev_time = self._recent_handshakes[conn_key]
            # If seen within 10 seconds on the exact same connection & TCP sequence, it is a retransmission
            if abs(pkt_time - prev_time) < 10.0:
                return None
            self._recent_handshakes.move_to_end(conn_key)
            self._recent_handshakes[conn_key] = pkt_time
        else:
            if len(self._recent_handshakes) >= self._max_recent:
                self._recent_handshakes.popitem(last=False)
            self._recent_handshakes[conn_key] = pkt_time

        # Extract timestamp
        if hasattr(packet, "time"):
            ts = datetime.fromtimestamp(float(packet.time), tz=timezone.utc).replace(tzinfo=None)
        else:
            ts = datetime.utcnow()

        sni = parsed_data.get("sni")
        tls_version = parsed_data.get("tls_version", "TLS 1.2")
        ech_present = parsed_data.get("ech_present", False)

        payload: Dict[str, Any] = {
            "sni": sni,
            "tls_version": tls_version,
            "client_hello": True,
            "ech_present": ech_present,
            "transport": "TCP",
            "handshake_metadata": parsed_data.get("metadata", {}),
        }

        raw_ev = f"TLS ClientHello SNI={sni or 'None'} Version={tls_version} ECH={'Yes' if ech_present else 'No'}"

        return NormalizedEvent(
            timestamp=ts,
            protocol="TLS",
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            event_type="client_hello",
            payload=payload,
            raw_evidence=raw_ev,
        )

    def _parse_client_hello(self, data: bytes) -> Optional[Dict[str, Any]]:
        """Safely parse TLS ClientHello record bytes."""
        try:
            # 1. TLS Record Header (5 bytes)
            # Byte 0: Content Type (0x16 = Handshake)
            # Bytes 1-2: Record Version (0x0300..0x0304)
            # Bytes 3-4: Record Length
            if len(data) < 5 or data[0] != _TLS_RECORD_HANDSHAKE:
                return None

            record_ver = int.from_bytes(data[1:3], "big")
            record_len = int.from_bytes(data[3:5], "big")
            if record_len <= 0 or len(data) < 5 + min(record_len, 4):
                return None

            # 2. Handshake Header (4 bytes)
            # Byte 5: Handshake Type (0x01 = ClientHello)
            # Bytes 6-8: Handshake Length (24-bit)
            if data[5] != _TLS_HANDSHAKE_CLIENT_HELLO:
                return None

            # 3. Client Version (2 bytes)
            pos = 9
            if len(data) < pos + 2:
                return None
            client_version_code = int.from_bytes(data[pos:pos + 2], "big")
            detected_version = _VERSION_MAP.get(client_version_code, "TLS 1.2")
            pos += 2

            # 4. Random (32 bytes)
            pos += 32
            if len(data) < pos + 1:
                return None

            # 5. Session ID Length (1 byte) + Session ID
            session_id_len = data[pos]
            pos += 1 + session_id_len
            if len(data) < pos + 2:
                return None

            # 6. Cipher Suites Length (2 bytes) + Cipher Suites
            cipher_suites_len = int.from_bytes(data[pos:pos + 2], "big")
            cipher_suites_count = cipher_suites_len // 2
            pos += 2 + cipher_suites_len
            if len(data) < pos + 1:
                return None

            # 7. Compression Methods Length (1 byte) + Compression Methods
            comp_methods_len = data[pos]
            pos += 1 + comp_methods_len

            # 8. Extensions Length (2 bytes)
            if len(data) < pos + 2:
                # ClientHello without extensions is valid TLS
                return {
                    "sni": None,
                    "tls_version": detected_version,
                    "ech_present": False,
                    "metadata": {
                        "session_id_len": session_id_len,
                        "cipher_suites_count": cipher_suites_count,
                        "extensions_count": 0,
                    },
                }

            extensions_total_len = int.from_bytes(data[pos:pos + 2], "big")
            pos += 2
            extensions_end = min(pos + extensions_total_len, len(data))

            sni: Optional[str] = None
            ech_present: bool = False
            extensions_count = 0

            # Iterate over extensions
            while pos + 4 <= extensions_end:
                ext_type = int.from_bytes(data[pos:pos + 2], "big")
                ext_len = int.from_bytes(data[pos + 2:pos + 4], "big")
                pos += 4
                ext_data = data[pos:pos + ext_len]
                pos += ext_len
                extensions_count += 1

                # Check for SNI (0x0000)
                if ext_type == _EXT_SNI:
                    # SNI Extension format:
                    # Server Name List Length (2 bytes)
                    # Server Name Type (1 byte, 0 = host_name)
                    # Server Name Length (2 bytes)
                    # Server Name (variable)
                    if len(ext_data) >= 5:
                        name_type = ext_data[2]
                        if name_type == 0:  # host_name
                            name_len = int.from_bytes(ext_data[3:5], "big")
                            if len(ext_data) >= 5 + name_len:
                                raw_sni = ext_data[5:5 + name_len]
                                try:
                                    sni = raw_sni.decode("utf-8").strip().lower()
                                except UnicodeDecodeError:
                                    sni = raw_sni.decode("latin1", errors="ignore").strip().lower()

                # Check for Supported Versions (0x002B) -> TLS 1.3
                elif ext_type == _EXT_SUPPORTED_VERSIONS:
                    # Supported Versions in ClientHello:
                    # Length (1 byte)
                    # Versions list (2 bytes each)
                    if len(ext_data) >= 3:
                        list_len = ext_data[0]
                        for vi in range(1, min(1 + list_len, len(ext_data)) - 1, 2):
                            v_code = int.from_bytes(ext_data[vi:vi + 2], "big")
                            if v_code == 0x0304:
                                detected_version = "TLS 1.3"
                                break

                # Check for ECH (Encrypted Client Hello)
                elif ext_type in _ECH_EXT_TYPES:
                    ech_present = True

            return {
                "sni": sni,
                "tls_version": detected_version,
                "ech_present": ech_present,
                "metadata": {
                    "session_id_len": session_id_len,
                    "cipher_suites_count": cipher_suites_count,
                    "extensions_count": extensions_count,
                },
            }
        except Exception:
            # Completely fail-safe on malformed packets
            return None

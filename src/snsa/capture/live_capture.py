"""Live packet capture source using Scapy AsyncSniffer.

Provides bounded, non-blocking packet handoff from Scapy's background
sniffer thread into the SNSA detection pipeline, with early Windows/Npcap
diagnostics, interface resolution, and clean shutdown on Ctrl+C.
"""

from __future__ import annotations

import os
import queue
import sys
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Optional

from snsa.capture.interface import CaptureSource


class LiveCaptureError(RuntimeError):
    """Actionable error raised when live capture cannot start or continue."""


def _import_scapy():
    import scapy.all as scapy  # noqa: WPS433
    from scapy.error import Scapy_Exception  # noqa: WPS433
    return scapy, Scapy_Exception


def _extract_ips(iface_obj: Any) -> List[str]:
    raw_ips = getattr(iface_obj, "ips", None)
    if not raw_ips:
        return []
    if isinstance(raw_ips, dict):
        out: List[str] = []
        for vals in raw_ips.values():
            if isinstance(vals, (list, tuple, set)):
                out.extend(str(v) for v in vals if v)
            elif vals:
                out.append(str(vals))
        return out
    return [str(ip) for ip in raw_ips if ip]


def _is_loopback_iface(iface_obj: Any) -> bool:
    name = str(getattr(iface_obj, "name", "") or "").lower()
    desc = str(getattr(iface_obj, "description", "") or "").lower()
    net_name = str(getattr(iface_obj, "network_name", "") or "").lower()
    ips = _extract_ips(iface_obj)
    if "loopback" in name or "loopback" in desc or name == "lo" or "npf_loopback" in net_name:
        return True
    if ips and all(ip.startswith("127.") or ip == "::1" for ip in ips):
        return True
    return False


def _is_iface_up(iface_obj: Any) -> bool:
    flags = getattr(iface_obj, "flags", None)
    if flags is not None:
        flag_str = str(flags).upper()
        if "UP" in flag_str:
            return True
        if "DOWN" in flag_str:
            return False
    return len(_extract_ips(iface_obj)) > 0


def list_interfaces() -> List[Dict[str, Any]]:
    """Return available network interfaces from Scapy."""
    scapy, _ = _import_scapy()
    result: List[Dict[str, Any]] = []
    ifaces = getattr(scapy.conf, "ifaces", None)
    if not ifaces:
        return result

    for dev_key, iface_obj in ifaces.items():
        name = str(getattr(iface_obj, "name", "") or dev_key)
        desc = str(getattr(iface_obj, "description", "") or name)
        net_name = str(getattr(iface_obj, "network_name", "") or dev_key)
        ips = _extract_ips(iface_obj)
        result.append({
            "name": name,
            "description": desc,
            "device": net_name,
            "ips": ips,
            "is_up": _is_iface_up(iface_obj),
            "is_loopback": _is_loopback_iface(iface_obj),
            "_iface": iface_obj,
        })
    return result


def format_interfaces_table(interfaces: Optional[List[Dict[str, Any]]] = None) -> str:
    """Format available interfaces into a readable CLI list."""
    if interfaces is None:
        interfaces = list_interfaces()
    if not interfaces:
        return "  (no capture interfaces detected)"
    lines: List[str] = []
    for idx, info in enumerate(interfaces, 1):
        status = "UP" if info["is_up"] else "DOWN"
        if info["is_loopback"]:
            status += ",LOOPBACK"
        ips = ", ".join(info["ips"][:3]) if info["ips"] else "no IP"
        lines.append(
            f"  {idx:2d}. {info['name']} [{status}] ({ips}) - {info['description']}"
        )
    return "\n".join(lines)


def check_live_capture_prerequisites() -> None:
    """Verify Npcap/WinPcap and capture driver availability early."""
    try:
        scapy, _ = _import_scapy()
    except Exception as exc:
        raise LiveCaptureError(
            f"Scapy could not be imported ({exc}). Install dependencies with: pip install -r requirements.txt"
        ) from exc

    if sys.platform == "win32":
        use_pcap = bool(getattr(scapy.conf, "use_pcap", False))
        ifaces = list_interfaces()
        if not use_pcap or not ifaces:
            raise LiveCaptureError(
                "Npcap/WinPcap packet capture driver is missing or not active.\n"
                "To enable live capture on Windows:\n"
                "  1. Download and install Npcap from https://npcap.com/\n"
                "  2. During installation, check 'Install Npcap in WinPcap API-compatible Mode'.\n"
                "  3. Restart your terminal (try Run as Administrator if interfaces still do not appear).\n"
                "  4. Alternatively, drag and drop a .pcap/.pcapng file onto start.bat for offline analysis."
            )


def resolve_interface(interface: Optional[str] = None) -> Any:
    """Resolve a user-supplied interface name/description/GUID or pick the primary active interface."""
    scapy, _ = _import_scapy()
    interfaces = list_interfaces()
    if not interfaces:
        raise LiveCaptureError(
            "No network interfaces found for live capture.\n"
            "Ensure Npcap (Windows) or libpcap + capture permissions (Linux/macOS) are configured."
        )

    if interface is None or not str(interface).strip() or str(interface).strip().lower() == "auto":
        default_iface = getattr(scapy.conf, "iface", None)
        if default_iface is not None and not _is_loopback_iface(default_iface) and _is_iface_up(default_iface):
            return default_iface
        # Prefer first non-loopback UP interface with an IP
        for info in interfaces:
            if not info["is_loopback"] and info["is_up"] and info["ips"]:
                return info["_iface"]
        # Fallback to any non-loopback UP interface
        for info in interfaces:
            if not info["is_loopback"] and info["is_up"]:
                return info["_iface"]
        return default_iface or interfaces[0]["_iface"]

    target = str(interface).strip()
    target_lower = target.lower()

    # Exact match on device/name/description
    for info in interfaces:
        if target in (info["device"], info["name"], info["description"]):
            return info["_iface"]

    # Case-insensitive exact match
    for info in interfaces:
        if target_lower in (
            info["device"].lower(),
            info["name"].lower(),
            info["description"].lower(),
        ):
            return info["_iface"]

    # Case-insensitive substring match
    matches = [
        info for info in interfaces
        if target_lower in info["name"].lower()
        or target_lower in info["description"].lower()
        or target_lower in info["device"].lower()
    ]
    if len(matches) == 1:
        return matches[0]["_iface"]
    if len(matches) > 1:
        raise LiveCaptureError(
            f"Interface '{interface}' is ambiguous ({len(matches)} matches):\n"
            f"{format_interfaces_table(matches)}"
        )

    raise LiveCaptureError(
        f"Interface '{interface}' not found.\nAvailable interfaces:\n{format_interfaces_table(interfaces)}"
    )


def _translate_sniffer_error(exc: Exception, interface_label: str, bpf_filter: Optional[str]) -> LiveCaptureError:
    msg = str(exc)
    lower = msg.lower()
    if isinstance(exc, PermissionError) or "permission" in lower or "operation not permitted" in lower or "access is denied" in lower:
        if sys.platform == "win32":
            return LiveCaptureError(
                f"Insufficient privileges to capture on '{interface_label}': {msg}\n"
                "Try running your terminal or start.bat as Administrator, or verify Npcap is installed "
                "without restricting capture to Administrators only."
            )
        return LiveCaptureError(
            f"Insufficient privileges to capture on '{interface_label}': {msg}\n"
            "Run with sudo or grant capture capabilities: sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)"
        )
    if bpf_filter and ("syntax" in lower or "filter" in lower or "compile" in lower or "tcpdump" in lower):
        return LiveCaptureError(f"Invalid BPF filter '{bpf_filter}': {msg}")
    if "no such device" in lower or "not found" in lower or "cannot open" in lower or "failed to set" in lower:
        return LiveCaptureError(
            f"Capture interface '{interface_label}' is unavailable or disconnected: {msg}\n"
            f"Available interfaces:\n{format_interfaces_table()}"
        )
    return LiveCaptureError(f"Live capture error on '{interface_label}': {msg}")


class LiveCapture(CaptureSource):
    """Live Scapy packet capture with bounded queue handoff."""

    def __init__(
        self,
        interface: Optional[str] = None,
        bpf_filter: Optional[str] = None,
        packet_count: int = 0,
        timeout: Optional[float] = None,
        queue_size: int = 4096,
        promisc: bool = True,
        poll_interval: float = 0.25,
        sniffer_factory: Optional[Callable[..., Any]] = None,
        skip_prereq_check: bool = False,
    ) -> None:
        if queue_size < 1:
            raise ValueError("queue_size must be >= 1")
        if packet_count < 0:
            raise ValueError("packet_count must be >= 0")
        if timeout is not None and timeout < 0:
            raise ValueError("timeout must be >= 0")

        self.interface = interface
        self.bpf_filter = bpf_filter
        self.packet_count = packet_count
        self.timeout = timeout
        self.queue_size = queue_size
        self.promisc = promisc
        self.poll_interval = max(0.05, float(poll_interval))
        self._sniffer_factory = sniffer_factory
        self._skip_prereq_check = skip_prereq_check

        self._queue: queue.Queue = queue.Queue(maxsize=self.queue_size)
        self._stop_event = threading.Event()
        self._sniffer: Any = None
        self._resolved_iface: Any = None
        self._started = False

        self._captured_packets = 0
        self._dropped_packets = 0
        self._yielded_packets = 0
        self._last_error: Optional[Exception] = None
        self._stats_lock = threading.Lock()

    @property
    def resolved_interface_name(self) -> str:
        if self._resolved_iface is None:
            return str(self.interface or "auto")
        return str(
            getattr(self._resolved_iface, "name", None)
            or getattr(self._resolved_iface, "description", None)
            or self._resolved_iface
        )

    @property
    def stats(self) -> Dict[str, Any]:
        with self._stats_lock:
            return {
                "interface": self.resolved_interface_name,
                "captured_packets": self._captured_packets,
                "dropped_packets": self._dropped_packets,
                "yielded_packets": self._yielded_packets,
                "queue_depth": self._queue.qsize(),
                "queue_capacity": self.queue_size,
                "running": self._started and not self._stop_event.is_set(),
                "last_error": str(self._last_error) if self._last_error else None,
            }

    def _enqueue_packet(self, pkt: Any) -> None:
        """Non-blocking callback invoked on Scapy's sniffer thread."""
        if self._stop_event.is_set():
            return
        with self._stats_lock:
            self._captured_packets += 1
        try:
            self._queue.put_nowait(pkt)
        except queue.Full:
            with self._stats_lock:
                self._dropped_packets += 1
                dropped = self._dropped_packets
            if dropped == 1 or dropped % 1000 == 0:
                print(
                    f"[!] LiveCapture queue full (capacity={self.queue_size}); "
                    f"dropped {dropped} packet(s) to prevent capture stall.",
                    file=sys.stderr,
                )

    def start(self) -> None:
        """Validate prerequisites, resolve interface, and start AsyncSniffer."""
        if self._started:
            return

        self._stop_event.clear()
        self._last_error = None

        if self._sniffer_factory is None:
            if not self._skip_prereq_check:
                check_live_capture_prerequisites()
            self._resolved_iface = resolve_interface(self.interface)
            scapy, _ = _import_scapy()
            factory = scapy.AsyncSniffer
        else:
            self._resolved_iface = self.interface or "mock-iface"
            factory = self._sniffer_factory

        sniffer_kwargs: Dict[str, Any] = {
            "iface": self._resolved_iface,
            "prn": self._enqueue_packet,
            "store": False,
            "promisc": self.promisc,
        }
        if self.bpf_filter:
            sniffer_kwargs["filter"] = self.bpf_filter
        if self.packet_count > 0:
            sniffer_kwargs["count"] = self.packet_count
        if self.timeout is not None:
            sniffer_kwargs["timeout"] = self.timeout

        try:
            self._sniffer = factory(**sniffer_kwargs)
            self._sniffer.start()
            self._started = True
        except LiveCaptureError:
            raise
        except Exception as exc:
            raise _translate_sniffer_error(
                exc, self.resolved_interface_name, self.bpf_filter
            ) from exc

    def stop(self) -> None:
        """Signal capture to stop and wait briefly for sniffer teardown."""
        self._stop_event.set()
        sniffer = self._sniffer
        self._started = False
        if sniffer is not None:
            try:
                if getattr(sniffer, "running", False):
                    sniffer.stop()
            except Exception:
                pass
            thread = getattr(sniffer, "thread", None)
            if thread is not None and thread.is_alive():
                thread.join(timeout=2.0)

    def _sniffer_alive(self) -> bool:
        sniffer = self._sniffer
        if sniffer is None:
            return False
        running = getattr(sniffer, "running", None)
        thread = getattr(sniffer, "thread", None)
        if thread is not None:
            return thread.is_alive()
        return bool(running)

    def read_packets(self) -> Iterable:
        """Yield live packets until stopped, count/timeout reached, or sniffer exits."""
        if not self._started:
            self.start()

        start_monotonic = time.monotonic()
        try:
            while True:
                if self._stop_event.is_set() and self._queue.empty():
                    break

                if self.timeout is not None and (time.monotonic() - start_monotonic) >= self.timeout:
                    if self._queue.empty():
                        break

                try:
                    pkt = self._queue.get(timeout=self.poll_interval)
                except queue.Empty:
                    if not self._sniffer_alive():
                        # Check if sniffer exited with an exception (e.g., interface went down)
                        exc = getattr(self._sniffer, "exception", None)
                        if exc is not None:
                            self._last_error = exc
                            raise _translate_sniffer_error(
                                exc, self.resolved_interface_name, self.bpf_filter
                            ) from exc
                        if self._queue.empty():
                            break
                    continue

                with self._stats_lock:
                    self._yielded_packets += 1
                yield pkt

                if self.packet_count > 0 and self._yielded_packets >= self.packet_count:
                    break
        finally:
            self.stop()

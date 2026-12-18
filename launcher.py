"""SNSA Project Launcher — routes between live Scapy capture and offline PCAP analysis."""

from __future__ import annotations

import argparse
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from typing import Optional, Sequence

_PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
_SRC_DIR = os.path.join(_PROJECT_ROOT, "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from snsa.capture.live_capture import (
    LiveCapture,
    LiveCaptureError,
    check_live_capture_prerequisites,
    format_interfaces_table,
    list_interfaces,
    resolve_interface,
)
from snsa.pipeline import run_capture_pipeline
from snsa.storage.sqlite_store import SQLiteStore


def _is_port_in_use(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.3)
        return sock.connect_ex((host, port)) == 0


def start_dashboard(db_path: str, port: int, host: str = "127.0.0.1") -> subprocess.Popen:
    print(f"[*] Starting SNSA Dashboard on http://{host}:{port} ...")
    env = os.environ.copy()
    env["PYTHONPATH"] = _SRC_DIR

    return subprocess.Popen(
        [
            sys.executable,
            os.path.join(_SRC_DIR, "snsa", "dashboard", "app.py"),
            "--db",
            db_path,
            "--host",
            host,
            "--port",
            str(port),
        ],
        env=env,
    )


def run_analysis(pcap_path: str, db_path: str, clear: bool = False) -> int:
    print(f"[*] Starting PCAP Analysis on: {pcap_path}...")
    env = os.environ.copy()
    env["PYTHONPATH"] = _SRC_DIR

    cmd = [
        sys.executable,
        os.path.join(_PROJECT_ROOT, "scripts", "analyze_pcap.py"),
        "--db",
        db_path,
        pcap_path,
    ]
    if clear:
        cmd.insert(2, "--clear")
    else:
        cmd.insert(2, "--no-clear")

    result = subprocess.run(cmd, env=env)
    if result.returncode == 0:
        print(f"[*] Analysis complete for {pcap_path}")
    return result.returncode


def _remove_session_db(db_path: str) -> None:
    for suffix in ("", "-wal", "-shm"):
        p = f"{db_path}{suffix}"
        if os.path.exists(p):
            try:
                os.remove(p)
            except OSError:
                pass


def resolve_mode(args: argparse.Namespace) -> tuple[str, Optional[str]]:
    """Determine ('offline', pcap_path) or ('live', None) from parsed CLI args."""
    if args.pcap and args.pcap_flag:
        raise ValueError("Specify either positional PCAP or --pcap, not both.")
    target_pcap = args.pcap_flag or args.pcap
    if target_pcap and args.live:
        raise ValueError("Cannot combine --live with a PCAP file path.")
    if target_pcap:
        return "offline", target_pcap
    return "live", None


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="SNSA Project Launcher")
    parser.add_argument(
        "pcap",
        nargs="?",
        help="Optional PCAP/PCAPNG file to analyze offline (omit for live capture)",
    )
    parser.add_argument(
        "--pcap",
        dest="pcap_flag",
        help="Explicitly specify a PCAP/PCAPNG file for offline analysis",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Start live network capture mode (default when no PCAP is provided)",
    )
    parser.add_argument(
        "-i",
        "--interface",
        default=None,
        help="Network interface name/description for live capture (default: primary active)",
    )
    parser.add_argument(
        "-f",
        "--filter",
        dest="bpf_filter",
        default=None,
        help="Optional BPF capture filter for live mode",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=0,
        help="Optional max packet count for live mode (0 = unlimited)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Optional capture timeout in seconds for live mode",
    )
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="List available capture interfaces and exit",
    )
    parser.add_argument(
        "--db",
        default="snsa.db",
        help="SQLite database path (default: snsa.db)",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Dashboard host (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8080,
        help="Dashboard port (default: 8080)",
    )
    parser.add_argument(
        "--clear",
        action="store_true",
        default=True,
        help="Clear the database before starting (default: True)",
    )
    parser.add_argument(
        "--no-clear",
        action="store_false",
        dest="clear",
        help="Keep existing database contents before starting",
    )
    return parser


def _terminate_process(proc: Optional[subprocess.Popen]) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=2)
    except Exception:
        pass


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.list_interfaces:
        try:
            check_live_capture_prerequisites()
            ifaces = list_interfaces()
            print("Available capture interfaces:")
            print(format_interfaces_table(ifaces))
            return 0
        except LiveCaptureError as exc:
            print(f"[!] {exc}")
            return 1

    try:
        mode, target_pcap = resolve_mode(args)
    except ValueError as exc:
        print(f"[!] Argument error: {exc}")
        return 2

    if _is_port_in_use(args.host, args.port):
        print(
            f"[!] Error: Dashboard port {args.port} on {args.host} is already in use.\n"
            f"    Stop the existing process or pass --port <other_port>."
        )
        return 1

    dashboard_proc: Optional[subprocess.Popen] = None
    live_capture: Optional[LiveCapture] = None
    capture_thread: Optional[threading.Thread] = None
    stop_event = threading.Event()
    capture_error: list[BaseException] = []
    capture_stats: dict = {}

    def _handle_sigterm(signum, frame):
        stop_event.set()
        if live_capture is not None:
            live_capture.stop()
        raise KeyboardInterrupt()

    try:
        signal.signal(signal.SIGTERM, _handle_sigterm)
    except (ValueError, OSError):
        pass

    try:
        if mode == "offline":
            assert target_pcap is not None
            if not os.path.exists(target_pcap):
                print(f"[!] Error: PCAP file not found: {target_pcap}")
                return 1
            if os.path.isdir(target_pcap):
                print(f"[!] Error: Path is a directory, not a PCAP file: {target_pcap}")
                return 1

            rc = run_analysis(target_pcap, args.db, clear=args.clear)
            if rc != 0:
                print(f"[!] PCAP analysis failed (exit code {rc}).")
                return rc

            dashboard_proc = start_dashboard(args.db, args.port, host=args.host)
            time.sleep(0.5)
            if dashboard_proc.poll() is not None:
                print("[!] Dashboard exited unexpectedly.")
                return dashboard_proc.returncode or 1

            print("\n" + "=" * 50)
            print(f"[*] Offline Dashboard active: http://{args.host}:{args.port}")
            print("[*] Press Ctrl+C to stop the dashboard and exit.")
            print("=" * 50 + "\n")
            dashboard_proc.wait()
            return 0

        # Live capture mode
        try:
            check_live_capture_prerequisites()
            resolved_iface = resolve_interface(args.interface)
        except LiveCaptureError as exc:
            print(f"[!] {exc}")
            return 1

        # Initialize SQLite schema before starting dashboard so _ReadOnlyDB never sees missing tables
        init_store = SQLiteStore(args.db, clear=args.clear)
        init_store.flush()
        init_store.close()

        live_capture = LiveCapture(
            interface=args.interface,
            bpf_filter=args.bpf_filter,
            packet_count=args.count,
            timeout=args.timeout,
        )
        iface_label = (
            getattr(resolved_iface, "name", None)
            or getattr(resolved_iface, "description", None)
            or str(resolved_iface)
        )
        print(f"[*] Live capture interface: {iface_label}")
        if args.bpf_filter:
            print(f"[*] BPF filter: {args.bpf_filter}")

        def _capture_worker() -> None:
            try:
                stats = run_capture_pipeline(
                    live_capture,
                    args.db,
                    clear=False,
                    stop_event=stop_event,
                )
                capture_stats.update(stats)
            except BaseException as exc:
                capture_error.append(exc)

        capture_thread = threading.Thread(
            target=_capture_worker, name="snsa-live-capture", daemon=True
        )
        capture_thread.start()

        dashboard_proc = start_dashboard(args.db, args.port, host=args.host)
        time.sleep(0.5)
        if dashboard_proc.poll() is not None:
            print("[!] Dashboard exited unexpectedly; stopping live capture.")
            stop_event.set()
            live_capture.stop()
            capture_thread.join(timeout=5)
            return dashboard_proc.returncode or 1

        print("\n" + "=" * 50)
        print(f"[*] Live SNSA Capture & Dashboard active: http://{args.host}:{args.port}")
        print("[*] Press Ctrl+C to stop capture, flush state, and exit.")
        print("=" * 50 + "\n")

        while dashboard_proc.poll() is None:
            if capture_error:
                raise capture_error[0]
            time.sleep(0.3)

        # Dashboard closed on its own
        stop_event.set()
        live_capture.stop()
        capture_thread.join(timeout=5)
        return dashboard_proc.returncode or 0

    except KeyboardInterrupt:
        print("\n[*] Shutting down SNSA cleanly...")
        stop_event.set()
        if live_capture is not None:
            live_capture.stop()
        if capture_thread is not None and capture_thread.is_alive():
            capture_thread.join(timeout=5)
        _terminate_process(dashboard_proc)
        if capture_stats:
            print(
                f"[*] Live session summary: {capture_stats.get('total_packets', 0)} packets, "
                f"{capture_stats.get('findings', 0)} findings."
            )
        return 0
    except LiveCaptureError as exc:
        print(f"\n[!] {exc}")
        stop_event.set()
        if live_capture is not None:
            live_capture.stop()
        if capture_thread is not None and capture_thread.is_alive():
            capture_thread.join(timeout=5)
        _terminate_process(dashboard_proc)
        return 1
    finally:
        stop_event.set()
        if live_capture is not None:
            live_capture.stop()
        if capture_thread is not None and capture_thread.is_alive():
            capture_thread.join(timeout=5)
        _terminate_process(dashboard_proc)
        _remove_session_db(args.db)


if __name__ == "__main__":
    sys.exit(main())

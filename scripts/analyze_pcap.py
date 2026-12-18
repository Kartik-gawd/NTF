#!/usr/bin/env python3
"""SNSA — Offline PCAP Analysis Pipeline.

Reads a PCAP file, parses DNS packets, extracts features, runs
detection rules, and persists all events and findings to SQLite.

Usage:
    python scripts/analyze_pcap.py <pcap_file> [--db snsa.db]

After analysis completes, launch the dashboard:
    python -m snsa.dashboard.server --db snsa.db
"""

import argparse
import os
import sys
import time

# Ensure src/ is on the Python path when run as a script
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(_PROJECT_ROOT, "src"))

from snsa.capture.pcap_reader import PCAPReader, PCAPReadError
from snsa.pipeline import build_pipeline, run_capture_pipeline


def analyze(pcap_path: str, db_path: str, clear: bool = False) -> dict:
    """Run the offline analysis pipeline."""
    if not os.path.exists(pcap_path):
        print(f"[ERROR] PCAP file not found: {pcap_path}")
        sys.exit(1)

    print(f"+==================================================+")
    print(f"|  SNSA -- Selective Network Security Analyzer      |")
    print(f"|  Offline PCAP Analysis                            |")
    print(f"+==================================================+")
    print(f"|  Input:  {pcap_path:<40s} |")
    print(f"|  Output: {db_path:<40s} |")
    print(f"+==================================================+")
    print()

    print("[1/4] Reading packets and parsing network traffic (mDNS, DNS, TLS, ARP, ICMP, DHCP)...")
    reader = PCAPReader(pcap_path)
    try:
        stats = run_capture_pipeline(reader, db_path, clear=clear)
    except (FileNotFoundError, PCAPReadError) as exc:
        print(f"[ERROR] {exc}")
        sys.exit(1)
    elapsed = stats.get("elapsed_seconds", 0.0)

    print(f"[2/4] Feature extraction complete.")
    print(f"[3/4] Detection rules evaluated.")
    print(f"[4/4] Results persisted to {db_path}.")
    print()
    print(f"=================== RESULTS ===================")
    print(f"  Total packets read:     {stats['total_packets']}")
    print(f"  DNS events parsed:      {stats['dns_events']}")
    print(f"  TLS events parsed:      {stats['tls_events']}")
    print(f"  ARP events parsed:      {stats['arp_events']}")
    print(f"  ICMP events parsed:     {stats['icmp_events']}")
    print(f"  mDNS events parsed:     {stats['mdns_events']}")
    print(f"  DHCP events parsed:     {stats['dhcp_events']}")
    print(f"  Skipped packets:        {stats['skipped_packets']}")
    print(f"  DNS queries:            {stats['queries']}")
    print(f"  DNS responses:          {stats['responses']}")
    print(f"  TLS ClientHellos:       {stats['tls_client_hellos']}")
    print(f"  Unique domains / SNIs:  {stats['unique_domains_count']}")
    print(f"  Unique source IPs:      {stats['unique_sources_count']}")
    print(f"  ---------------------------------------------")
    print(f"  Total findings:         {stats['findings']}")
    if stats["findings_by_severity"]:
        for sev, count in sorted(stats["findings_by_severity"].items()):
            print(f"    {sev:20s}  {count}")
    if stats["findings_by_rule"]:
        print(f"  ---------------------------------------------")
        print(f"  Findings by rule:")
        for rule, count in sorted(stats["findings_by_rule"].items()):
            print(f"    {rule:30s}  {count}")
    print(f"  ---------------------------------------------")
    print(f"  Elapsed time:           {elapsed:.2f}s")
    print(f"===============================================")
    print()
    print(f"  Launch dashboard:")
    print(f"    python -m snsa.dashboard.server --db {db_path}")
    print()

    return stats


if __name__ == "__main__":
    ap = argparse.ArgumentParser(
        description="SNSA -- Offline Network Security Analysis (DNS & TLS)"
    )
    ap.add_argument("pcap", help="Path to PCAP file to analyze")
    ap.add_argument("--db", default="snsa.db",
                    help="SQLite database path (default: snsa.db)")
    ap.add_argument("--clear", action="store_true", default=True,
                    help="Clear existing events and findings in the database before analysis (default: True)")
    ap.add_argument("--no-clear", action="store_false", dest="clear",
                    help="Do not clear existing events and findings in the database before analysis")
    args = ap.parse_args()
    analyze(args.pcap, args.db, clear=args.clear)

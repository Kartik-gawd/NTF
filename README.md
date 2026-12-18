# Selective Network Security Analyzer (SNSA)

A lightweight, SIEM-like multi-protocol network security monitoring tool that supports both **live packet capture** and **offline PCAP analysis**. It parses selected network protocols into normalized events, extracts security-relevant features, runs a configurable rule-based detection engine with pre-calibrated models, stores results in SQLite, and presents alerts through a local web dashboard.

## Supported Protocols & Detection Rules (6 Protocols, 27 Rules)

| Protocol | Rules | Rule IDs |
| --- | :---: | --- |
| **DNS** | 6 | `dns_tunneling`, `dns_dga`, `dns_nxdomain_anomaly`, `dns_unusual_query`, `dns_suspicious_pattern`, `dns_tunneling_volume` |
| **TLS** | 1 | `tls_sni_dga` |
| **ARP** | 5 | `arp_spoofing`, `arp_flood`, `arp_recon`, `arp_gratuitous_anomaly`, `arp_mac_cloning` |
| **ICMP** | 5 | `icmp_tunneling`, `icmp_flood`, `icmp_recon`, `icmp_covert_channel`, `icmp_redirect` |
| **mDNS** | 5 | `mdns_spoofing`, `mdns_recon`, `mdns_cache_poisoning`, `mdns_flood`, `mdns_service_anomaly` |
| **DHCP** | 5 | `dhcp_rogue_server`, `dhcp_starvation`, `dhcp_spoofing`, `dhcp_lease_anomaly`, `dhcp_fingerprint_anomaly` |

## Architecture Pipeline

```text
Packet / PCAP
  -> Capture / Reader (LiveCapture / PCAPReader)
  -> Protocol Parser (DNS, TLS, ARP, ICMP, mDNS, DHCP)
  -> NormalizedEvent
  -> Feature Extraction
  -> Detection Engine (27 rules + optional ML boundary)
  -> Alert & Event Storage (SQLite)
  -> Web Dashboard
```

## Project Layout

```text
src/snsa/
├── capture/       # PCAP reader and live Scapy capture
├── dashboard/     # Local HTTP API server and web UI (static/)
├── detection/     # DetectionEngine, findings models, and 27 rules
│   └── rules/     # arp/, dhcp/, dns/, icmp/, mdns/, tls/, rule_states.json
├── events/        # NormalizedEvent schema
├── features/      # Per-protocol feature extractors and domain helpers
├── ml/            # Optional ML interface boundary
├── protocols/     # Wire parsers for arp/, dhcp/, dns/, icmp/, mdns/, tls/
├── storage/       # SQLite event & alert persistence
└── pipeline.py    # Shared live & offline packet processing pipeline
scripts/
└── analyze_pcap.py  # CLI runner for offline PCAP analysis
launcher.py          # Unified launcher for live capture & PCAP analysis
start.bat            # Windows launcher (double-click for live, drag-and-drop PCAP)
tests/               # Unit, protocol, and integration test suite
```

## Quick Start

### 1. Install Dependencies

```powershell
pip install -r requirements.txt
```

### 2. Run on Windows (`start.bat`)

- **Live capture + dashboard**: Double-click `start.bat` (runs `python launcher.py --live`).
- **Offline PCAP analysis + dashboard**: Drag and drop a `.pcap` / `.pcapng` file onto `start.bat`.

### 3. Run via CLI

```powershell
# Offline PCAP analysis (standalone)
$env:PYTHONPATH = "src"
python scripts/analyze_pcap.py path/to/capture.pcap --db snsa.db

# Launcher (live capture or PCAP analysis + dashboard)
python launcher.py --live
python launcher.py path/to/capture.pcap
```

### 4. Run Tests

```powershell
python -m pytest
```

## Extensibility

- **Adding Protocols**: Add a new `<protocol>` package under `src/snsa/protocols/`, `src/snsa/features/`, and `src/snsa/detection/rules/`, then wire it into `src/snsa/pipeline.py` and `src/snsa/dashboard/server.py`.
- **Dynamic Rule Tuning**: Rule enable/disable states are persisted in `src/snsa/detection/rules/rule_states.json`, and rule thresholds are backed by pre-calibrated `*_model.json` files inside each protocol's `helper function/` directory.
- **Optional ML**: ML logic sits behind the interface in `src/snsa/ml/` without making it a hard runtime dependency of the deterministic detection engine.

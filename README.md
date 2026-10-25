# DNS Security Analyzer

A lightweight **DNS traffic analysis and threat detection tool** developed as a university project.

The project analyzes DNS traffic from PCAP/PCAPNG files, extracts relevant features, and applies rule-based detection techniques to identify potentially suspicious DNS activity.

## Features

- PCAP/PCAPNG-based DNS traffic analysis
- DNS query parsing and normalization
- Feature extraction for DNS security analysis
- Rule-based threat detection
- Stateful analysis for behavioral patterns
- Detection of:
  - DGA-like domains
  - DNS tunneling
  - NXDOMAIN abuse
  - Unusual DNS queries
  - Suspicious DNS patterns
- Detection findings stored in SQLite
- Web-based dashboard for reviewing analysis results

## Architecture

```text
PCAP/PCAPNG
     ↓
PCAP Reader
     ↓
DNS Parser
     ↓
Normalized Events
     ↓
Feature Extraction
     ↓
Detection Engine
     ↓
Security Findings
     ↓
SQLite Database
     ↓
Dashboard
```

## Technology

- **Python 3**
- **Scapy**
- **SQLite**
- **HTML / CSS / JavaScript**

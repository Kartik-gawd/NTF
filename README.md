# Selective Network Security Analyzer

## Project Purpose
This project is a lightweight, SIEM-like network security monitoring tool that analyzes selected protocols, extracts security-relevant events, applies a rule/behavior-based detection engine, and is designed for later ML component integration without rebuilding the core.

## Minor vs Major Scope
- **Minor Scope (Current)**: Offline DNS analyzer with a detection-ready and ML-ready architecture. It reads from PCAP files, processes DNS traffic, extracts features, applies rules, and generates findings.
- **Major Scope (Future)**: Extends the same architecture to a live multi-protocol analyzer supporting DNS, ARP, DHCP, mDNS, and ICMP.

## Five Planned Protocols
1. DNS (Current)
2. ARP
3. DHCP
4. mDNS
5. ICMP

## Architecture Core Pipeline
Packet/PCAP -> Capture/Reader -> Protocol Parser -> Normalized Event -> Feature Extraction -> Detection Engine -> Alert -> Event Storage -> Dashboard/Report

## Extensibility
- **Adding Future Protocols**: A new <protocol> package can be added to src/snsa/protocols/ and src/snsa/detection/rules/ without modifying the core NormalizedEvent schema or the detection engine.
- **Adding Live Capture**: A LiveCapture implementation of CaptureSource will be provided. The rest of the pipeline simply accepts the parsed output via NormalizedEvents.
- **Optional ML**: ML logic sits behind the MLModel interface. The deterministic detection engine can consume its MLSignal without relying on it as a core dependency.

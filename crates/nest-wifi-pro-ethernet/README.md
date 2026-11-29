# Nest WiFi Pro Ethernet Packet Analyzer

This tool detects and reports on specific packets emitted by Nest WiFi Pro units to support Ethernet backhaul discovery. It identifies devices using the Google OUI (`b8:7b:d4`) and extracts diagnostic metadata to help troubleshoot wired backhaul issues.

## Features

- **Detailed STP (Spanning Tree Protocol) Analysis**:
  - Detects 802.3 LLC frames with DSAP/SSAP `0x42`.
  - Identifies protocol versions (e.g., 802.1D, RSTP).
  - Displays **Root Bridge ID** and **Bridge ID** including their configured **priorities**.
  - Extracts the **Root Path Cost** (crucial for debugging Ethernet vs Wireless backhaul elections).
- **Specialized DHCP "Rouge" Probes**:
  - Detects DHCP Discovers containing the `gwifi_rouge_dhcp_detection` string.
  - Extracts and displays the **Transaction ID (XID)**.
- **mDNS Service Identification**:
  - Monitors multicast DNS traffic on port 5353.
  - Identifies specific services like **Matter**, **Google Cast**, **IPP**, and **Sleep Proxy**.
- **IPv6 Fabric Diagnostics**:
  - Detects ICMPv6 Router Advertisements (Type 134).
  - Extracts and displays the **Source IPv6 Link-Local Address**.
- **SSDP & ARP Monitoring**:
  - Detects SSDP discovery broadcasts and extracts the **Server** HTTP header.
  - Detects general ARP queries and extracts the **Sender IP** and **Target IP**.

## Usage

### Analyze a PCAP File
```bash
cargo run -p nest-wifi-pro-ethernet -- --pcap data/nest_backhaul.pcap
```

### Live Capture
```bash
just nest-check <interface>
```

You can optionally add the `--log-details` flag to print real-time debugging information about every MAC address (and its OUI vendor) observed on the network.

```bash
just nest-check <interface> 65 --log-details
```

### Privileges

Packet capture needs `CAP_NET_RAW`. The [`dev-runner`](../dev-runner/README.md) supplies it, so no
sudo is needed for each build. Install it once with `just bless-dev-runner`.

Building needs the libpcap linker name, from `libpcap-dev`. `just build` falls back to a symlink to
the runtime library if that package is missing.

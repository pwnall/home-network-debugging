# Network Debugging Project

The analysis and tools included here can guide an AI agent to configure a
TRENDnet TEG-3102WS switch to serve as Ethernet backhaul for a wireless mesh
made of Google Nest WiFi Pro units.

## Problem Statement

This project aims to diagnose and resolve issues with wired backhaul connections for Google Nest WiFi Pro units.

For more details on the context and methodology, see:
* `prompt/goal.md` - The primary objective of this investigation.
* `prompt/approach.md` - The methodology for solving the problem.

## Network Topologies

Depending on the testing phase, the network operates in one of the following configurations:

* `prompt/live-setup.md` - The final home networking setup.
* `prompt/direct-setup.md` - A temporary setup for directly analyzing a Nest WiFi Pro unit.

## Collected Information and Documentation

We have gathered extensive documentation and performed analyses on the network hardware:

### Hardware Analyses
* `docs/switch-basics.md` - Basic information about the managed switch.
* `docs/switch-analysis.md` - In-depth analysis of the switch's admin interface and API.
* `docs/gateway-basics.md` - Basic information about the AT&T Fiber gateway.
* `docs/gateway-analysis.md` - Analysis of the gateway's admin interface.
* `docs/modem-basics.md`, `docs/modem-analysis.md` - The previous ISP's cable modem, no longer in use.
* `docs/nest-wifi-analysis.md` - What the Nest WiFi Pro units send on Ethernet, and what they say about themselves.

### Manuals
Manuals are copyrighted, so they are not distributed. Download links are in the `-basics.md` files.
* **Switch:** `docs/switch-manual/all.pdf` (original) | `docs/switch-manual/all.txt` (`pdftotext -layout` output)
* **Gateway:** `docs/gateway-manual/admin-help.txt` (the help texts of its administration pages) is the one to read
  first. `docs/gateway-basics.md` lists the others.
* **Modem:** not collected. The link is in `docs/modem-basics.md`.

## Utility Code (Rust Crates)

The project directory is a Cargo workspace hosting custom tools to interact with and monitor the network hardware.
The tools need Rust 1.100.1 or later. `just check` is what every commit has to pass, and `just audit` reports
known vulnerabilities in dependencies.

* [`crates/att-bgw320-config`](crates/att-bgw320-config/README.md) - Monitors and configures the AT&T gateway.
* [`crates/connection-check`](crates/connection-check/src/lib.rs) - Notices when a change breaks the connection. A library for the other tools.
* [`crates/dev-runner`](crates/dev-runner/README.md) - Runs the other tools with packet capture privileges, without sudo.
* [`crates/host-network`](crates/host-network/README.md) - Monitors and configures the primary host's own Ethernet and WiFi connections.
* [`crates/meet-workload`](crates/meet-workload/README.md) - A synthetic Google Meet call, to measure the network without a real one.
* [`crates/nest-wifi-pro-ethernet`](crates/nest-wifi-pro-ethernet/README.md) - Watches what Nest WiFi Pro units send on Ethernet, and reads their status.
* [`crates/netgear-cm3000-config`](crates/netgear-cm3000-config/README.md) - Reads and configures the previous ISP's Netgear cable modem. Cannot be tested any more.
* [`crates/trendnet-teg3102ws-config`](crates/trendnet-teg3102ws-config/README.md) - Monitors and configures the TRENDnet switches.

# Switch Basics: TRENDnet TEG-3102WS

## Model
- **Name:** TRENDnet TEG-3102WS (10-Port Multi-Gig Web Smart Switch)
- **Ports:** 8 x 2.5GBASE-T, 2 x 10G SFP+

## Manuals
- **User's Guide:** [Download PDF](https://www.trendnet.com/download_manager/default.asp?iFile=43001)
  (the PDF's title is "PoE Web Smart Switch Series User's Guide", and it covers this model)
- **Support Page:** [TRENDnet Support Detail](https://www.trendnet.com/support/support-detail.asp?prod=110_TEG-3102WS)

## High-Level Entry Points
- **Web Interface:** HTTP on port `80`. The React frontend talks to `/api` endpoints.
- **Command Line Interface (CLI):** SSH on port `22` (Telnet is disabled). The manual's hardware list for this model has no
  console port. The reset button is the documented recovery path.
- **Factory default management address:** `192.168.10.200`, mask `255.255.255.0`.
- **Default credentials:** see [`switch-analysis.md`](switch-analysis.md#factory-reset).

## Reaching the Management Page

The host needs an address in `192.168.10.0/24`. The switch did not answer ARP from a host address
outside its subnet.

```bash
nmcli connection modify <profile> ipv4.method manual ipv4.addresses 192.168.10.2/24
nmcli device reapply <interface>
```

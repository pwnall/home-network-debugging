# Gateway Analysis: AT&T Fiber BGW320-500

Observed on software version 6.40.4, November 2026. No tool in this repository talks to the
gateway yet. `curl` is enough for the read-only pages.

## Pages

Pages are server-rendered HTML tables under `/cgi-bin/<name>.ha`. There is no JSON API.

### Readable Without the Access Code

| Page | Contents |
| :--- | :--- |
| `home` | Broadband, WiFi and VoIP status, and connected devices |
| `sysinfo` | Model, software version, uptime |
| `broadbandstatistics` | WAN addresses, MTU, packet and error counters, PON state |
| `fiberstat` | SFP module identity, temperature, transmit and receive power, with alarm thresholds |
| `lanstatistics` | DHCP range, IP Passthrough status, per-port link speed and error counters |
| `devices` | Every LAN device: MAC, name, last activity, link speed |
| `firewall` | Whether Packet Filter, IP Passthrough, NAT Default Server and Firewall Advanced are on |
| `logs` | Firewall log only: packets with source, destination, protocol and reason |
| `diag` | Ping, traceroute and lookup form |

### Behind the Access Code

`dhcpserver`, `ippass`, `nattable` and `speed` returned a login page.

## Reading a Page

```bash
curl -s --interface wlp170s0 http://192.168.1.254/cgi-bin/broadbandstatistics.ha
```

## Signals Worth Checking

1.  **Link speed** (`lanstatistics`): the Nest router's port should show 1 Gbps. Nest WiFi Pro
    ports do not go faster.
2.  **Counters** (`broadbandstatistics`, `lanstatistics`): the WAN and LAN error counters were
    zero, with a small LAN transmit drop count.
3.  **Optical health**: `fiberstat` showed temperature, voltage and power inside their alarm thresholds.
    `broadbandstatistics` showed the PON link in the operational state (O5).
4.  **Logs**: most events sampled were `Policy (filtersets, etc.)` entries for ICMPv6 to public
    DNS servers and other hosts. Their effect on call quality has not been assessed.

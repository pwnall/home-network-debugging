# Gateway Basics: AT&T Fiber BGW320-500

The gateway is the ISP-provided device that connects the home to AT&T Fiber. It replaced the
Netgear CM3000 cable modem described in [`modem-basics.md`](modem-basics.md).

## Product Information

*   **Model:** HUMAX BGW320-500
*   **Software Version:** 6.40.4 (November 2026)
*   **WAN:** XGS-PON fiber, through an SFP module
*   **Admin Console URL:** `http://192.168.1.254` (redirects to `/cgi-bin/home.ha`)
*   **Credentials:** a single "Device Access Code", printed on the device label. There is no
    username. Most read-only status pages need no access code; see
    [`gateway-analysis.md`](gateway-analysis.md).

## Operating Mode

*   **IP Passthrough** is on. The Nest router's WAN interface holds the public IPv4 address, so
    there is no double NAT, even though the gateway's own LAN is `192.168.1.0/24`.
*   **IPv6** is native. The gateway delegates a `/64` prefix to the Nest router.
*   **WiFi** is disabled on both bands. All WiFi comes from the Nest units.
*   The Nest router uses the gateway (`192.168.1.254`) as its DNS server.
*   The Nest router's WAN port is plugged into LAN port 1, and links at 1 Gbps.

## Reaching the Admin Console

The gateway is upstream of the Nest router. Hosts on the home network reach `192.168.1.254` by
routing through the Nest router.

**Pitfall:** a host that has any `192.168.1.0/24` address on another interface sends this traffic
to that interface instead. The primary host had this problem. Either remove that address, or bind
to the right interface: `curl --interface wlp170s0 http://192.168.1.254/cgi-bin/home.ha`.

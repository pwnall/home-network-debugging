# Gateway Basics: AT&T Fiber BGW320-500

The gateway is the ISP-provided device that connects the home to AT&T Fiber. It replaced the
Netgear CM3000 cable modem described in [`modem-basics.md`](modem-basics.md).

## Product Information

*   **Model:** HUMAX BGW320-500
*   **Software Version:** 6.40.4 (November 2026)
*   **WAN:** XGS-PON fiber, through an SFP module
*   **Admin Console URL:** `http://192.168.1.254` (redirects to `/cgi-bin/home.ha`)
*   **Credentials:** a single "Device Access Code". There is no username. Most read-only status pages
    need no access code; see [`gateway-analysis.md`](gateway-analysis.md). `data/network.json` has two
    codes under `gateway`:
    *   `access-code` is the current code. It was changed, and is not the one on the label.
    *   `default-access-code` is the code printed on the side or bottom of the device. It does not
        need to be read off the device again after a reset.
*   **Resetting the code:** `att-bgw320-config access-code reset` sets the code back to
    `default-access-code`, without the current one. It does what the login page's "Forgot your Access
    Code?" link does.

## Manuals

Nobody publishes a manual of the administration pages of this model, as far as a search in November 2026 could find.
What there is, in `docs/gateway-manual/`, which is not in the repository:

*   `admin-help.txt`: the help texts of 38 pages, from the gateway itself, so they fit its model and software. Each page
    has them in the element with the ID `help`. After new software, get them again from the files of
    `att-bgw320-config capture`, which contain secrets outside of that element.
*   `humax-install-guide-0.9.2.pdf` (2022, [PDF](https://fccid.io/m/ea39fe21c1f08e933e70a28c3ab9a1e936a802ae72ee177469430231ae525975.pdf))
    and `humax-install-guide-0.8.7.pdf` (2019, [PDF](https://fccid.io/O6ZBGW320/User-Manual/User-Manual-4522445.pdf)): 30
    pages each, from the two FCC filings of the model. Hardware, installation, lights, and how to reset it. Nothing about
    the pages. The FCC ID on the label tells which filing a device belongs to.
*   `att-lights-2024.pdf` ([PDF](https://www.att.com/scmsassets/support/internet/bgw320_what-do-the-lights-mean_2024_english.pdf)):
    what the lights mean.
*   `arris-nvg599-handbook-1.pdf` and `-2.pdf` (2014,
    [part 1](https://fccid.io/GZ5NVG599/Users-Manual/User-Manual-Part-1-2415885.pdf),
    [part 2](https://fccid.io/GZ5NVG599/User-Manual/User-Manual-Part-2-2415886.pdf)): the administrator's handbook of a
    gateway two generations older, with similar firewall and diagnostics pages. For background only.

All have text versions (`pdftotext -layout`). Of the other model BGW320-505 by Nokia, there only are installation guides.

## Operating Mode

*   **IP Passthrough** is on, and only for the Nest router's MAC address (`dhcps-fixed`). The Nest router's
    WAN interface holds the public IPv4 address, so there is no double NAT, even though the gateway's own LAN
    is `192.168.1.0/24`. Other devices on the gateway's ports get addresses in that network.
*   **The gateway's DHCP lease is 10 minutes**, and has to stay short. A longer one can leave the Nest router
    with a private address for hours after a restart. See [`gateway-analysis.md`](gateway-analysis.md).
*   **IPv6** is native. The gateway delegates a `/64` prefix to the Nest router.
*   **WiFi** is disabled on both bands. All WiFi comes from the Nest units.
*   The Nest router uses the gateway (`192.168.1.254`) as its DNS server.
*   The Nest router's WAN port is plugged into LAN port 1, and links at 1 Gbps. The primary host is plugged into
    LAN port 2, also at 1 Gbps. The other ports are free.

## Reaching the Admin Console

The gateway is upstream of the Nest router. Hosts on the home network reach `192.168.1.254` by
routing through the Nest router. The primary host reaches it through its own cable, with a static address
below the gateway's DHCP pool. When that cable is unplugged, NetworkManager removes the address, and the
host uses the path through the Nest router again.

**Pitfalls:**

*   A host that has any `192.168.1.0/24` address on another interface sends this traffic to that interface.
*   That the primary host reaches the gateway says nothing about the Nest router or WiFi any more.
*   The gateway's IPv6 address on its home side (`fe80::...`) does not answer on ports 80 and 443. If its IPv4
    side is set up wrongly, there is no other way in.

Use [`att-bgw320-config`](../crates/att-bgw320-config/README.md) rather than `curl`. Every request without a
session cookie takes one of the gateway's few sessions.

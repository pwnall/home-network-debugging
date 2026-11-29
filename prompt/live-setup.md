# Live network topology

## High-level description

You are running on an Ubuntu system called the primary host.

The primary host has two network connections.

1. WiFi, provided by the Nest WiFi Pro mesh. It provides Internet access.
2. A wired connection to a managed Ethernet switch (the main connection), through a USB Ethernet
   adapter. It only has a static IPv4 address in the switches' management subnet, and does not provide
   Internet access.

If the home network is unstable, the host may use a separate backup WiFi network instead.

The internal network's main router is a Google Nest WiFi Pro with WiFi 6E. Its WAN port is connected
to an AT&T Fiber gateway (see `docs/gateway-basics.md`). The gateway is in IP Passthrough mode, and its
WiFi is disabled. The main router also works as a wireless Access Point.

The internal network has three more Google Nest WiFi Pro units, which are the leaves of the mesh.

The internal network has a managed Ethernet switch, a TRENDnet TEG-3102WS. It is reachable at the
factory default management address. A second switch of the same model is connected to it with a 10Gbps
SFP+ link. Two Ethernet cables are connected to the second switch, but the outlets at their far ends
are not used.

The primary host has one Ethernet adapter connected to each switch. Both adapters have static addresses
in the same management subnet, and neither has a default route. Use `curl --interface` to choose one.

### Verified in November 2026

* The gateway, its passthrough mode, and the four Nest units.
* The main connection negotiates 2.5 Gbps and reaches one switch's management page.
* The second switch's management page, at the address in `switch2`. The second adapter negotiates 2.5 Gbps.
* Energy Efficient Ethernet is off on all ports of both switches, and saved to flash. It caused packet loss.
  Do not turn it on. See `docs/switch-analysis.md`.
* All four Nest units are wired to the first switch, each on its own 1G port. Do not judge this from the
  units' status APIs. See `docs/nest-wifi-analysis.md`.

### Not verified since June 2026

Check these before relying on them:

* The backup WiFi connection.

## Machine-readable file schema

`data/network.json` in the project root contains an object with the following
keys:

* `primary` - object with keys:
    * `hostname` - name advertised via mDNS (without the `.local` suffix)
    * `eth-main` - object with keys
        * `interface` - interface name, such as `eth0`
        * `ip` - local IPv4 address, in the switches' management subnet
    * `eth-switch2` - the adapter connected to the second switch, with the same keys as `eth-main`

* `switch` - object representing the primary Ethernet switch, with keys:
    * `ip` - IPv4 address accessible from the main Ethernet connection
    * `username`, `password` - credentials for the admin console

* `switch2` - object representing the secondary Ethernet switch, with the
  same keys as `switch`

* `router` - object with keys:
    * `ip` - IPv4 address on the home network

* `gateway` - object representing the AT&T gateway, with keys:
    * `ip` - IPv4 address, reached by routing through the main router
    * `access-code` - current Device Access Code. Only needed for changes and protected pages
    * `default-access-code` - Device Access Code printed on the device. Not in use. The admin console can
      reset the code to this value

* `wifi` - object with keys:
    * `ap-name` - the Nest WiFi Pro's SSID
    * `password` - the Nest WiFi Pro's WPA2 password

* `backup-wifi` - object with keys:
    * `ap-name` - the backup WiFi's SSID
    * `password` - the backup WiFi's WPA2 password

The `modem` key (cable modem, same keys as `switch`) is only used by
`crates/netgear-cm3000-config`, and is not needed while the AT&T gateway is in use.

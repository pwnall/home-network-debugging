# Live network topology

## High-level description

You are running on an Ubuntu system called the primary host.

The primary host has these network connections.

1. WiFi, provided by the Nest WiFi Pro mesh. It provides Internet access, and is the only connection with a
   default route.
2. A wired connection to a managed Ethernet switch (the main connection), through a USB Ethernet
   adapter. It only has a static IPv4 address in the switches' management subnet, and does not provide
   Internet access.
3. The same to the second switch.
4. A wired connection to the AT&T gateway's LAN port 2. It only has a static IPv4 address in the gateway's
   network, below the gateway's DHCP pool. It keeps the gateway reachable when the Nest router or WiFi does
   not work. It could provide Internet access, but must not: measurements would then bypass the Nest units.

If the home network is unstable, the host may use a separate backup WiFi network instead.

The internal network's main router is a Google Nest WiFi Pro with WiFi 6E. Its WAN port is connected
to an AT&T Fiber gateway (see `docs/gateway-basics.md`). The gateway is in IP Passthrough mode, and its
WiFi is disabled. The main router also works as a wireless Access Point.

The internal network has three more Google Nest WiFi Pro units, which are the leaves of the mesh.

The internal network has a managed Ethernet switch, a TRENDnet TEG-3102WS. It is reachable at the
factory default management address. A second switch of the same model is connected to it with a 10Gbps
SFP+ link. Two Ethernet cables are connected to the second switch, but the outlets at their far ends
are not used.

The two adapters for the switches have addresses in the same management subnet. A program that does not
choose an adapter uses the main connection, so reaching the second switch takes a choice. Use
`trendnet-teg3102ws-config -s switch2`, which makes it. Do not change the switches with other programs.

On all three wired adapters, IPv6 is off, and no DNS server or default route is set. Otherwise an adapter that
NetworkManager sets up by itself takes over: the gateway's port offers a better default route than WiFi, and
its IPv6 router advertisements even attract the Nest units' own prefix.

Use `crates/host-network` for the primary host's connections. `host-network health` checks all of the above, and
`host-network apply` sets the wired adapters up as `data/network.json` says.

### Verified in November 2026

* The gateway, its passthrough mode, and the four Nest units.
* The main connection negotiates 2.5 Gbps and reaches one switch's management page.
* The second switch's management page, at the address in `switch2`. The second adapter negotiates 2.5 Gbps.
* The cable to the gateway, which negotiates 1 Gbps.
* Energy Efficient Ethernet is off on all ports of both switches, and saved to flash. It caused packet loss.
  Do not turn it on. See `docs/switch-analysis.md`. `trendnet-teg3102ws-config health` checks it.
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
    * `eth-gateway` - the adapter connected to the AT&T gateway, with the same keys. `ip` is in the gateway's
      network. So `nest-check` judges captures from it by other rules

* `switch` - object representing the primary Ethernet switch, with keys:
    * `ip` - IPv4 address accessible from the main Ethernet connection
    * `username`, `password` - credentials for the admin console
    * `mac` - optional, but recommended. The switch's Ethernet address. The tool refuses to change a switch with
      another one
    * `interface` - optional. The adapter that leads to the switch, if it is not `eth-main`

* `switch2` - object representing the secondary Ethernet switch, with the
  same keys as `switch`. Its adapter is `eth-switch2`, if it has no `interface`

* `router` - object with keys:
    * `ip` - IPv4 address on the home network
    * `leaves` - optional list of the other Nest units' IPv4 addresses, for `nest-check units`. They come from
      DHCP, so they can change

* `gateway` - object representing the AT&T gateway, with keys:
    * `ip` - IPv4 address, reached through `eth-gateway`, or by routing through the main router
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

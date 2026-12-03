# Nest WiFi Pro Ethernet Backhaul Analysis

What a Nest WiFi Pro unit (WiFi 6E) sends on Ethernet, what it says about itself, and what that means for a
wired backhaul. The addresses in this document are made up.

Not everything here is known equally well. "Captured" means that a frame of a real unit was decoded.
"Not verified" marks conclusions, and what comes from elsewhere.

## Messages on Ethernet

### 1. Spanning Tree Protocol (STP)

The units send BPDUs, which are captured.

*   **Every 2 seconds**, to `01:80:c2:00:00:00`, from an address with the prefix `b8:7b:d4` (Google).
*   **Version 0** (802.1D), not RSTP. The max age is 6 s, the hello time 2 s, and the forward delay 3 s. The
    root's times apply in the whole network, so these only do when a unit is the root.
*   **Priorities** use all 16 bits: 30976 (`0x7900`) and, at another time, 31488 (`0x7b00`) for the router, and
    31232 (`0x7a00`) for a leaf. A switch, which follows 802.1t, reads 30976 as 28672 plus the system ID 2304. The
    election compares all bits either way.
*   **The root.** Without a switch, the router makes itself the root, and the leaves name it in their BPDUs.
*   **Addresses.** A leaf sends BPDUs from one address, and everything else from the address of the bridge inside
    of it, which is in the BPDUs. The router uses one address for both.
*   **A leaf's root path cost was 100** (port `0x8003`), when it was plugged directly into the primary host. Its
    way to the router was WiFi then.

Not verified: the numbers fit the bridge of the Linux kernel, whose cost for a port of unknown speed is 100.
If that is what runs, a cost of 100 only says that the way to the root is not a fast Ethernet port. What the
units use the BPDUs for is not known either. Loop detection, and finding out whether there is a wired path
between units, fit what was seen.

### 2. DHCP Probes

The router sends a DHCP Discover **every 30 seconds** that no other device sends. It is captured.

*   The server name is `gwifi_rouge_dhcp_detection`, with that spelling. The name says what it is for: finding
    another ("rogue") DHCP server.
*   It comes from 0.0.0.0 with a TTL of 2, is 244 bytes long, and asks for a broadcast as the answer. So the
    answers are visible on the whole segment.
*   The transaction ID is the unit's clock, in seconds since 1970. That holds for all IDs of three captures in
    November 2026. `nest-check` shows how far that clock is off.

### 3. Multicast DNS (mDNS)

*   The router answers for `_matter._tcp.local` on port 5540. The answer is captured.
*   `_googlecast._tcp.local` and `_ipp._tcp.local` were seen in mDNS messages of units. Whether the units
    offer these, or look for them, is not known: the search at the time did not tell questions from answers.

### 4. IPv6 Router Advertisements

The router sends them to `ff02::1`, from its link-local address. One is captured. An earlier note says that
several parts of a unit do, from link-local addresses that are derived from Google's Ethernet addresses.

*   It offers itself as the default router for 3600 s, and says that other settings come from DHCPv6. It has no
    prefix, and a route to a `/64` of unique local addresses with low preference, for 1800 s.
*   Not verified: bit `0x02` of the flags is the flag of stub routers (RFC 10075, by a web search), which fits a
    router that leads to a Thread network. A pure stub router would not offer itself as the default router.
    An earlier version of this document called this the "fabric" between mesh units. Nothing shows that.

### 5. Simple Service Discovery Protocol (SSDP)

The router announces that it is an Internet gateway **every 60 seconds**, to `239.255.255.250:1900`, for
UPnP. The software calls itself `MiniUPnPd/1.9`, and an announcement is valid for 120 s. MiniUPnPd sends one
message for each kind of service, so the interval only holds for each kind. It sends each twice, 0.3 s apart.
Captured.

### 6. Address Resolution Protocol (ARP)

The router asks for the addresses of devices on the local network, every 1 to 10 seconds in bursts.

### 7. Protocols That Were Not Seen

On one software version, in captures of a leaf and of a router, there was no **LLDP**, no **IEEE 1905.1**
(EasyMesh), and no **IGMP** from the units. `nest-check` counts these, so that later versions can be compared.

So STP is the only protocol that was seen on the wire that says something about the topology. That does not
prove that it alone decides about the backhaul: what the units tell each other over WiFi is not visible.

### 8. Broadcasts of Applications

These come from Google's addresses, do not affect the backhaul, and are only counted:

*   **UDP port 9999**, `{"system":{"get_sysinfo":{}}}`: Google Assistant looking for smart plugs.
*   **UDP ports 9478 and 9487**, `GoogleNPE_...`: the synchronisation of Cast audio between speakers.

### 9. Local Status API

Each Nest WiFi Pro unit answers `GET http://<unit-ip>/api/v1/status` without authentication. The
response is JSON. It worked on software version 3.78.518349. Use `nest-check units`. Fields that matter here:

| Field | Meaning |
| :--- | :--- |
| `system.groupRole` | `root` for the router, `leaf` for the other units |
| `system.uptime` | Seconds since boot |
| `system.lan0Link` | Named like a LAN port link; unreliable, see below |
| `wan.ethernetLink` | Named like a WAN port link; unreliable, see below |
| `wan.localIpAddress` | The WAN address; on the root this shows whether double NAT exists |
| `meshInfo.mesh-interface`, `meshInfo.mesh-channel` | Radio and channel used by the mesh |

Not verified, from posts of other people: `software.softwareVersion` and other fields under `software`,
`setupState`, `dns.mode` and `dns.servers`, the value `none` of `system.groupRole`, and that the mesh channel is
a number. The tool treats every field as optional. How units answer to many requests is not known.

**Request nothing but `/api/v1/status`.** Other paths of the API change a unit: setting it up again, its WAN
configuration, its light, joining a group. Some tell private things.

Do not use the two link fields to decide whether a leaf is wired. Observed in November 2026: the root
had links on both ports, one leaf had `lan0Link` true, and two leaves reported no Ethernet link on
either field. In the switch's MAC table, though, each of the four units was learned on its own port,
every one of those ports had a 1G link, and each had received BPDUs. The table also listed WiFi clients
behind the leaves' ports. So the leaves that reported no link are cabled. What the fields do measure is
unknown. All units reported a `mesh-6000mhz` mesh interface, which also does not rule out wired
backhaul. To check the wiring, look at the switch's ports and its table of addresses, with
`trendnet-teg3102ws-config`.

## Three-Second Stalls on WiFi Clients (November 2026)

WiFi clients of two leaves stop receiving or sending for tens of milliseconds, sometimes 100-200 ms, on
a 3.000 s cycle. Almost nothing is lost: the packets arrive late. **The cause is not known.** No effect
on a real Google Meet call has been shown. The MacBook that made two calls on 2 December 2026 did not have
the cycle, while the Linux laptop on the same leaf did: see
[below](#two-real-calls-from-the-wired-side-december-2026).

Found with `meet-workload` from a Linux laptop on a leaf's 5 GHz radio (channel 149), and then with pings
and ARP probes sent from a wired host to devices on every unit:

| Target | Cycle |
| :--- | :--- |
| Linux laptop, first leaf, 5 GHz | Yes. In a 30-minute call the fitted period was 3.0001 s, and 18 of 20 upload freezes fell in the same third of the cycle. The download had it too, but weaker |
| Three Google devices, first leaf | Yes, in the same slot as the laptop |
| Three devices, second leaf | Yes, in the same slot as the first leaf |
| MacBook, first leaf, awake and idle | No, in 217 s. One gap over 40 ms in the slot in 72 cycles, when the laptop had one in most cycles. Its band was not known |
| MacBook, first leaf, in two Meet calls (December 2026) | No, in 58 minutes. Its band was not known |
| A fourth device, second leaf | No, but it sleeps, so this says little |
| Two devices, third leaf | No. Their bands are not known |
| Linux host, router, 6 GHz | No |
| The router and the leaves themselves, over the wire | No |

- The slot is 2.35 to 2.5 s into each cycle of the host's clock, with weaker slots near 0.95, 1.6 and
  1.85 s. It drifts by about 40 ppm, so it is not locked to wall-clock time.
- About half of the cycles delayed the laptop's ping replies by 40 ms or more.
- The time of the stalls is shared by two units, but their severity in a given cycle mostly is not. That
  fits both synchronised work by the units and activity on the channel they share. Neither has been
  shown.
- Ruled out: the tool's polling of `iw` (a call without it had the cycle), any program on the laptop (its
  ping replies had it with no call running), the laptop and the first leaf on their own, the wired path, and
  a broadcast or multicast seen on the wire. A 5-minute call from the host on 6 GHz had no upload freeze
  and no cycle.
- Not tested: the router's 5 GHz radio, and anything that only exists in the air. An over-the-air capture
  on channel 149 would tell the open explanations apart.

Separate bursts of delay, every few minutes and some seconds long, match the WiFi scans of the test
machines. They are not part of this cycle.

### Probing a Device That Ignores Pings

A MacBook ignores pings but answers unicast ARP, so it can be watched from a wired host during a real
call, with nothing to run on it. Use sender address `0.0.0.0`, which leaves its ARP cache alone. Two
precautions:

- Some Google devices answer such a probe with a broadcast, which every radio then has to send. Probe
  those with ICMP instead.
- A sleeping laptop answers every 100-200 ms or not at all. Only its awake time can be judged.
- ARP replies carry no number. A reply that comes late looks like a lost one plus an extra one, so compare
  the counts of probes and replies first. If they are equal, nothing was lost.
- A constant delay of a multiple of the probe interval cannot be told from a normal one by its time alone.

### Two Real Calls, from the Wired Side (December 2026)

Two Meet calls in a row (32 and 27 minutes, from a MacBook on the first leaf, most probably) were recorded
with the probes above, 20 minutes before to 20 minutes after. Nothing ran on the MacBook.

| Part of the path | What was seen in the calls |
| :--- | :--- |
| MacBook, 20 probes per second | 69,980 of 69,980 answered, median 4 ms, p99 10-12 ms. One episode of 11 s, see below |
| Its leaf and the router, over the wire | Nothing lost. Median 0.3 ms, p99 under 2 ms |
| Switches | No error, drop, link change or topology change. The MacBook stayed on its leaf |
| Gateway | Nothing lost, maximum 6 ms. No new drops, fiber levels steady |
| AT&T's first hop | None of 17,430 pings lost, median 5.8 ms, p99 12 ms |
| Internet, IPv4 and IPv6 | 7 of 69,612 pings lost, each alone. Median 11.5-12.4 ms, p99 17-18 ms |

The numbers of the last two rows are without the WiFi scans of the recording host (see below).

- **The episode:** for 11 s, the MacBook's replies came in bursts after gaps of 125-385 ms, 42 times. Nothing
  was lost. The laptop on the same leaf, the leaf itself and the rest of the path were normal in these
  seconds. The MacBook sent no DHCP or ARP announcement, and its delay was the same before and after, so it
  did not roam. Such a pattern fits a WiFi scan by the MacBook, which leaves the channel again and again for
  about 100 ms. That was not shown. It happened once in the calls and once more right after the MacBook had
  been asleep.
- **The 3.000 s cycle:** the MacBook's slowest 2% of probes (450 and 529 events) were spread evenly over the
  cycle. The laptop on the same leaf had it before, after and in the second call (p below 1e-7), and weaker in
  the first. Bands were not known, so the MacBook may have used another radio of the leaf.
- **Of the calls themselves,** only one thing is known: the person in them noticed no problem, the 11 s included.
  Meet's statistics and the MacBook's signal, rate and band were not recorded.

How to do it again:

- The gateway's connection table (`att-bgw320-config nat --all --json`, every 30 s) shows when a call begins
  and ends, as Meet's media addresses are known: UDP port 3478 for nearly all of it, over IPv6 and IPv4 at the
  same time. Two calls in a row differ by new source ports. IPv6 entries last up to 180 s after a call, and
  their lifetimes fall and start again while they are in use. So a falling lifetime does not mean that the
  call has ended. Confirm the end with the rates of the switch port.
- A wired host sees the device's leaf only. Pings to the Internet from a host with its own WiFi measure that
  WiFi too: its scans, 10 s long every 5 minutes, caused nearly all pings over 100 ms. Report the numbers with
  and without the scans.
- Keep the recording host idle. Builds on it stopped the probers for up to 0.2 s, which looks like a stall of
  every device at once. If the wired units "stall" together with the WiFi ones, look at the host first.
- A single "gone" of `nest-check monitor` can be one slow answer of the unit's web server. The router answered
  every ping and ARP probe at the time.
- Judge only what was measured. The first version of the analysis called periods without data good, hid
  lasting delays as a few lost probes, and placed random loss in the wrong part of the path. Put known faults
  into a copy of a recording to test an analysis before trusting it.

## Detection Guide for AI Agents

Use `nest-check` ([`crates/nest-wifi-pro-ethernet`](../crates/nest-wifi-pro-ethernet/README.md)):

```bash
just nest-check <interface>                                # what is on the wire, for 65 seconds
cargo run -q -p nest-wifi-pro-ethernet -- units            # what the units say about themselves
cargo run -q -p nest-wifi-pro-ethernet -- monitor          # restarts, software, mesh, WAN address
```

A capture has to take at least 65 seconds, as announcements come every 60 seconds.

This is what it shows behind the first switch, when everything is as it should be:

```text
412 frames in 65.0 s. Lost: 0.

Spanning tree
  bridge 4096 78:2d:7e:00:00:01 (TRENDnet, Inc.)
    RSTP, 33 times, every 2.0 s (2.0 to 2.0)
    from 78:2d:7e:00:00:01
    port 0x8003, role designated, forwarding
    times of the root: hello 2 s, max age 20 s, forward delay 15 s
    names the root 4096 78:2d:7e:00:00:01 (TRENDnet, Inc.), cost 0
    changes of the root: 0, of the topology: 0

WiFi units on the wire
  b8:7b:d4:00:00:01, seen by its DHCP probes, gateway announcements
    b8:7b:d4:00:00:01 (Google, Inc.)
      addresses: 192.0.2.1
      DHCP probe: 3 times, every 30.0 s (30.0 to 30.0)
      SSDP announcement: upnp:rootdevice: 2 times, every 0.3 s (0.3 to 0.3)
```

What other results mean:

| Result | Meaning |
| :--- | :--- |
| The root is a Nest unit, and the BPDUs come from the switch | The switch lost the election. Give it the priority `4096` |
| BPDUs come from one Google address | The cable goes to a unit, or the switch floods BPDUs because STP is off |
| BPDUs come from several bridges, with Google addresses among them | A switch on the way floods BPDUs, because STP is off on it. It does not break loops then |
| The root has the priority `4096`, and the BPDUs come from another bridge | The adapter is plugged into the second switch |
| Another device answers as a DHCP server, or with the router's address | A second router, such as a unit that was reset. Not on the gateway's port: the gateway is the DHCP server there, and `nest-check` judges that port by its own rules |
| No BPDU | STP is off on the switch, or the adapter drops them (`--promiscuous` shows which). WiFi never has any |
| Only the router is listed as a unit | Normal behind a switch that takes part in STP: the leaves' BPDUs stay there, and nothing else is known by which a leaf could be recognized |

Two bridges that both believe to be the root cannot be seen from one port. `trendnet-teg3102ws-config` shows the
roles of all ports.

## Detection via an Ethernet Switch

When the units and the monitoring host are connected through an Ethernet switch, and not by a direct cable:

### 1. What the Switch Does

*   **STP**: A switch that takes part in STP never forwards a BPDU. It takes in those of the units, and sends its
    own. These name the root, whatever their source address is.
*   **STP Priority (The Split-Brain Problem)**: A critical issue occurs if the switch priority is set too high (e.g., `61440`). The Nest Router dynamically changes its STP priority between `30976` and `31488`. Meanwhile, secondary points might maintain a priority of `31232`. If the switch has a priority of `61440`, it will elect the point with `31232` as the Root Bridge over Ethernet. However, over the Wi-Fi mesh, the Router might advertise itself as the Root. This creates a split-brain topology where the Ethernet Root is different from the Wi-Fi Root, causing points to block their Ethernet ports and fall back to "Wireless" backhaul. (The priorities were captured. What happens over WiFi was not seen.)
    *   **Resolution**: To permanently fix this and force all Nest units to use wired backhaul, **the Ethernet Switch must be configured as the Global Root Bridge**. Set the switch's STP Priority to `4096`. This low priority guarantees the switch wins the root election against all Nest units. As a result, all Nest units will see the switch as the Root Bridge and select their Ethernet ports as their Root Ports, guaranteeing wired backhaul.
*   **Loop Prevention, Edge Ports, & Path Cost**: Because Nest units maintain a wireless mesh, managed switches will detect a loop between the wired and wireless paths. Secondary Nest units advertise a superior Root Path Cost via their wireless connection compared to the default wired path cost provided by a switch (e.g., 20000 for a 1G link). This causes the switch to yield and place ports connected to secondary units in an `Alternate/Discarding` state.
    *   **Resolution**: First, configure all ports intended for secondary Nest units as **Edge Ports** (Admin Edge). Second, and most critically, artificially lower the switch's perceived distance to the Root Bridge by setting the **Path Cost** of the ports connected to Nest units to `1`. (This matters when a Nest unit is the Root Bridge. A switch at priority `4096` is the Root Bridge itself.) This near-zero path cost forces the switch to become the Designated bridge for all secondary links, causing the secondary Nest units to prefer the wired connection and block their wireless backhaul.
    *   **Edge ports do not stay edge ports.** By the standard, a port that receives a BPDU stops being one until its link goes down. All four ports with Nest units are set to be edge ports, and none is one in effect. So after a restart of a unit, expect its port to listen and learn for up to 30 s, if it gets a BPDU early. That was not tested here.
*   **Network Restart Requirement**: Nest WiFi units cache their topological state (like the known Root Path Cost and established wireless backhaul links). If the switch is reconfigured while the units are running, they will often fail to dynamically renegotiate their backhaul to the new, superior wired path and remain stuck in a "Wireless" state.
    *   **Resolution**: **Always restart the entire Nest WiFi network** (or reboot all units simultaneously) *after* the switch's STP Priority and Path Cost settings have been correctly applied and saved. This forces the mesh to build its topology from scratch and discover the superior wired switch paths during its initial boot sequence.
*   **mDNS and SSDP (Multicast)**: With IGMP Snooping disabled, the switch successfully flooded multicast traffic (`_matter`, `_googlecast` on port 5353, and SSDP on port 1900) to all ports, including the monitoring host.
*   **DHCP/RAs/ARP (Broadcast & IPv6 Multicast)**: These packets (including the `gwifi_rouge_dhcp_detection` probe and standard ARP requests) were observed passing through the switch as expected since they are flooded to the broadcast domain.

### 2. Detection Strategies for Switched Environments

*   **RSTP Port Roles**: The roles of the switch's ports, which the `stp` command of `trendnet-teg3102ws-config` shows, are a highly reliable indicator. With the switch at priority `4096`, ports to Nest units should be **Designated**. A port in the **Root** role means the switch accepted that Nest unit as the Spanning Tree Root, so it lost the election.
*   **Topology changes**: each makes the switches forget behind which port they saw a device, which floods traffic for a moment. `nest-check` counts those that the switch announces.

### 3. Switch-Induced Artifacts

*   **VLAN Tags:** Some switches strip or add VLAN tags (802.1Q). `nest-check` reads frames with and without tags, and counts the VLANs. Linux strips tags before a capture sees the frame, so the tool puts them back in.
*   **Latency/Jitter:** Switches introduce minor timing variations. Avoid relying on precise microsecond inter-packet timing for fingerprinting if a switch is in the path.

## Analysis Methodology

The messages were found by capturing on the `eth-main` interface of the primary host, while it was connected
directly to a Nest WiFi Pro. `tcpdump` was used then. The captures are in `data/`, which is private.

*   **First pass (mesh node):** a unit as a secondary mesh node. `data/nest_backhaul.pcap` and
    `data/nest_backhaul_large.pcap`.
*   **Second pass (router mode):** a unit as the primary router, directly connected to a cable modem.
    `data/router_mode.pcap`, which added SSDP and ARP.

### Packet Emission Periodicity

These intervals were read off the times in `router_mode.pcap` by hand. `nest-check read` shows them now, for each
sender and message:

*   **STP (Spanning Tree Protocol):** Every 2 seconds.
*   **ARP (Address Resolution Protocol):** Frequent bursts (every 1-10 seconds) as the router queries the LAN.
*   **DHCP Rouge Probes:** Every 30 seconds.
*   **SSDP (Simple Service Discovery Protocol):** Every 60 seconds, as a pair that is 0.3 seconds apart.
*   **IPv6 router advertisements:** Every 60 seconds or less.

Five minutes behind the first switch in November 2026 (software 3.78.518349) agree: 10 DHCP probes exactly 30.0 s
apart, 6 pairs of SSDP announcements, 7 router advertisements, and 153 BPDUs of the switch without a change of the
root or the topology.

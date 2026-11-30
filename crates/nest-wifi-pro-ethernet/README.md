# Nest WiFi Pro on Ethernet

A library and a command-line tool, `nest-check`, that watch what Nest WiFi Pro units send on Ethernet, and
read the status that the units tell everybody in the home network. They answer these questions:

*   Which bridge is the root of the spanning tree, does that change, and how often does the topology change?
*   Which WiFi units, DHCP servers and IPv6 routers are on the wire?
*   Did a unit restart, get new software, change its mesh channel, or get a private WAN address?

**Nothing here changes a device.** Captures are passive, and units only ever get `GET /api/v1/status`. So
there are no guards, roll-backs or dry runs, as in the tools for the other equipment.

[`docs/nest-wifi-analysis.md`](../../docs/nest-wifi-analysis.md) has what is known about the units, and how
far it can be trusted.

## Usage

The tool needs Rust 1.100.1, and nothing else. All commands take `--json`, and then print one JSON document,
or one per line for `monitor`.

```bash
# Capturing needs CAP_NET_RAW, which the dev-runner supplies. Once: just bless-dev-runner
just nest-check                        # the interface of the first switch, for 65 seconds
just nest-check eth0 --seconds 120 --events
just nest-check eth0 --write data/switch.pcap

alias nest='cargo run -q -p nest-wifi-pro-ethernet --'

nest read data/switch.pcap             # pcap and pcapng files
nest read data/gateway.pcap --network gateway
nest units                             # the status of units, and what is wrong with it
nest units 192.0.2.1 192.0.2.2
nest monitor --every 60 --log data/nest-monitor.jsonl
nest save-status                       # as it is, to data/nest-status, for testing the parser
```

`just nest-check INTERFACE` passes everything after the interface to `nest-check capture`. The earlier
arguments are gone: `just nest-check eth0 120` is `just nest-check eth0 --seconds 120` now, `--pcap FILE` is
`nest read FILE`, and `--log-details` is `--senders --events`.

Without arguments, `capture` uses `primary.eth-main.interface` in `data/network.json`, and `units`, `monitor`
and `save-status` use `router.ip` and, if it is there, the list `router.leaves`. The router's address is also
how `capture` and `read` recognize another DHCP server. Without it, they say that this was not checked. So the
file can be broken or missing, if an interface or addresses are on the command line.

**The findings are for one of two networks.** On the interface `primary.eth-gateway.interface`, and with
`--network gateway`, they are for the network of the AT&T gateway, where the gateway is the DHCP server and an
IPv6 router. Everywhere else, they are for the home network. A report says which one it was. A file does not
know its interface, so `read` needs the argument.

## Behavior That Matters

*   **The exit code says whether the work could be done**, whatever was found:

    | Command | 0 | 1 |
    | :--- | :--- | :--- |
    | `capture` | Its time is up, or a signal ended it. Also with lost frames, or none: the findings say so | It could not start, the interface went away, or a file could not be written |
    | `read` | The file was read to its end | The file is damaged, cut off, or not a capture |
    | `units` | All units answered | One did not |
    | `save-status` | All answers were saved, understood or not | One was not |
    | `monitor` | It ended, and a unit answered at least once, even if others never did | No unit ever answered, or the log could not be written |

    2 is for wrong arguments. What was seen until an error is still shown.
*   **Ctrl-C, SIGTERM and SIGHUP** end a capture early, and the report is shown. It says "stopped early". They
    end a monitor, too.
*   **Nothing waits for whoever reads the output.** If nobody reads on, as with `| less`, captures and monitors
    go on. After 8 MiB, they leave out events and readings, and say so at their end. Then a capture waits until
    its report is read. Another Ctrl-C ends that wait. SIGTERM and SIGHUP, and all signals to a monitor, limit it
    to a second. A monitor whose reader is gone ends, unless it writes a log.
*   **An adapter that is unplugged or turned off** ends a capture at once. A link that goes down and comes back is
    counted, and is a problem in the findings.
*   **Frames that got lost are counted** (`Lost`), and are a problem in the findings. What is not in a report
    may then just not have been seen. Files usually do not say how many got lost.
*   **What is too much for a report is counted** (`left_out` in the JSON), and is in the findings. Anybody can send
    made-up frames that take the place of what matters.
*   **The kernel filters.** Only what others send to several devices, and their ARP messages, reach the tool.
    `--everything` turns the filter off, and includes what this computer sends. A file of `--write` has what the
    capture has.
*   **The network adapter** is asked for all multicast frames, or for all frames with `--promiscuous`. The kernel
    takes that back when the process ends, also after SIGKILL.
*   **A WiFi unit is recognized by what it does**: BPDUs or gateway announcements from one of Google's
    addresses, or the DHCP probe that only these units send. Phones and speakers have Google's addresses as well.
    A leaf sends BPDUs from another address than everything else. Both are shown as one unit, as the BPDUs name
    both.
*   **Behind a switch, only the switch's BPDUs are there.** It takes in those of the units, and sends its own,
    which name the root. BPDUs from a Google address mean that the switch floods them, or that the cable goes to
    a unit. Those of several bridges, Nest units among them, can only be flooded, which is a problem. Two bridges
    that both believe to be the root cannot be seen from one port. The roles of the switch's ports show the
    rest.
*   **Monitors remember the last value of everything.** Answers can be incomplete, above all when something is
    wrong. A role, for example, is the last one that the unit told. Time is measured by a clock that is never set,
    and that goes on while the computer sleeps. An uptime that is behind the expected one by up to 10 seconds and
    0.1% is not a restart.
*   **Monitors ask units at most every 10 seconds**, and each time with a new connection.
*   **What units say about their Ethernet links** (`lan0Link`, `ethernetLink`) is wrong, so it is not judged and
    only in the JSON, as `unreliable_links`.
*   **Text from the network** is escaped, so that it cannot control a terminal. That includes the log.

### Privacy

Captures and statuses identify the home and the people in it. They belong in `data/`, which is ignored by Git.
Files are created with mode 0600, and are never overwritten. A log is appended to, in whole lines, so that several
monitors can share it.

Reports leave out the list of all senders, unless `--senders` asks for it. They always leave out the names of
mDNS instances, and what SSDP messages are about, unless UPnP defines it. They do have Ethernet and IP addresses,
and the software that devices name in SSDP, as it is. The public address is only in the JSON of `units` and
`monitor`.

The configuration file has passwords. Only the values that are used are kept, and errors do not quote it.

## Testing

| Tier | Command | What it does | When |
| :--- | :--- | :--- | :--- |
| 1 | `just check` | Unit tests, made-up frames and files, the tool, and a fake unit on 127.0.0.1 | Every commit |
| 2 | `just check` with captures in `data/` | The parsers against what real devices sent (`data/*.pcap`, `data/*.pcapng`, `data/nest-status/*.json`) | After changes to parsers, and after the units' software changes |
| 3 | `nest units` | One request to each unit | After changes to `unit.rs` |
| 4 | `just nest-test-read` | The router's status, and two passive captures of 65 seconds | After changes to `socket.rs` or `capture.rs` |
| 5 | By hand | Moving a cable to a unit, as in [`prompt/direct-setup.md`](../../prompt/direct-setup.md) | Rarely, and only with the user |

**Tier 1** needs no privileges. The kernel's filter and the way of receiving frames are tested on a pair of Unix
sockets, and errors of the kernel on a UDP socket. Every frame of the made-up network (`tests/support/mod.rs`) is
cut off at every length and changed in many ways, and nothing may panic.

**Tier 2** shows names of files and no content, and does nothing without files. `NEST_DATA` can name
another directory. It only insists on what is known well. The rest is printed with `--nocapture`.

**Tier 4** uses the dev-runner. It fails if frames get lost, or if not exactly one bridge sends about as many
BPDUs as it should. That shows whether the adapter passes BPDUs on without promiscuous mode.

Tests use made-up values: addresses from the documentation ranges (192.0.2.0/24, 2001:db8::/32), locally
administered Ethernet addresses (02:...), or the real prefix of a vendor with 00:00:NN at its end. Never copy
captured bytes into a test. The shapes of the frames, such as lengths, flags and times, are those of real ones.

### What was tested on real devices

In November 2026, against the router (software 3.78.518349), behind both switches, and on the cable to the gateway:

*   Tiers 2, 3 and 4 pass. The adapters (USB, r8152 and r8153) pass BPDUs on without promiscuous mode, and no frames
    were lost. Nothing is left behind in the adapters' settings after a capture.
*   `units` understands the status of a router and of a leaf.
*   `--everything`, `--promiscuous`, `--write` with `read`, an early end by Ctrl-C, `monitor`, `save-status`, and the
    error without the capability.
*   Three captures at the same time, one per cable. Behind the second switch, the BPDUs come from that switch and
    name the first one as the root. On the cable to the gateway, there only are LLDP, IGMP and mDNS.
*   The transaction ID of all probes was the time. That clock was half a second off.

The shapes of the messages in the tests are from earlier captures of real units: the BPDU of a leaf, the DHCP probe,
an mDNS answer, a router advertisement, and an SSDP announcement.

Not tested: an adapter that is unplugged during a capture (the kernel should then report ENETDOWN, and the tool "went
away"), VLAN tags that the kernel strips, MSTP BPDUs of a real switch, a cable straight to a unit with this version,
and a capture during which a unit restarts.

Looking up a unit's name while DNS does not answer was only tried by hand, with a library that makes the lookup
hang. The tool ended after its own 3 seconds.

### Recovery

There is nothing to undo. If a capture does not start:

*   **"capturing needs the capability CAP_NET_RAW":** use `just nest-check`. `just bless-dev-runner` once, which
    asks for a sudo password.
*   **"has no link":** the adapter is off, or unplugged at one end.
*   **No BPDU:** compare with `--promiscuous`. Then look at the switch's spanning tree, with
    `trendnet-teg3102ws-config`.
*   **"went away":** the adapter was unplugged, or turned off. Look at the cable, and start again.

## Working on This Crate

| File | Contents |
| :--- | :--- |
| `src/frame.rs` | Ethernet, VLAN tags, IP, and which message a frame has |
| `src/bpdu.rs`, `arp.rs`, `dhcp.rs`, `dns.rs`, `ssdp.rs`, `router_ad.rs` | A parser for each kind of message, over `src/bytes.rs` |
| `src/survey.rs` | Sums up frames: bridges, units, routers, servers, senders, events |
| `src/findings.rs` | Judges reports and statuses |
| `src/capture_file.rs` | Reading pcap and pcapng, writing pcap |
| `src/capture.rs` | Interfaces, and the live capture |
| `src/socket.rs` | The packet socket. The only file with unsafe code |
| `src/unit.rs`, `src/monitor.rs` | The status API, and what changes over time |
| `src/cli/` | The tool. `output.rs` writes, `config.rs` has what is used of the configuration file |

*   **Parsers never panic and never fail on what they do not know.** They return `Malformed` for what cannot be
    right, and the survey counts it.
*   **A new message** needs a parser, a variant of `Message`, a name in `signal_name`, and a frame in
    `one_of_each` of the tests. A message that is only counted needs a line in a table of `frame.rs`.
*   **Everything that grows with what is received has a limit** (`MOST_...` in `survey.rs`), and everything that is
    left out because of one is counted in `LeftOut`.
*   **Commands that take over signals must not wait for anything else.** Write with `out!`, `note!` and the
    functions of `output.rs`, and never directly.
*   **After Google updates the software**, `units` says so. `save-status` saves what units answer even if the
    parser does not understand it. Run tiers 2 to 4, correct `docs/nest-wifi-analysis.md`, and then change
    `DESCRIBED_SOFTWARE`.
*   **Name no subcommands of other tools** in findings and documents. They change.
*   **Never request another path** than `/api/v1/status`. Others of the same API reset units or change settings.
*   **Never follow the `LOCATION` of an SSDP message.** Anybody can send one.
*   **The capability is inherited** by threads and children, so the tool starts none of the latter.
*   Only Linux can capture. Everything else also works elsewhere.

Ideas: unicast ARP probes with statistics, which found packet loss between the switch and units
([`docs/switch-analysis.md`](../../docs/switch-analysis.md)). They send forged frames, so they should not be
part of a command that only listens.

# Synthetic Google Meet Call

`meet-workload` sends Meet-like traffic between two machines and reports what a person in the call
would have noticed. It answers "is the network good enough for Meet here?" without needing a call.

One machine stays put and runs the server. The laptop under test runs the client. Both send audio
and video, so each direction is measured on its own.

## Usage

```bash
cargo build --release -p meet-workload

# On the machine that stays put. Its WiFi interface is optional.
target/release/meet-workload serve --collect data --wifi <interface>

# On the laptop. The default is a two-minute group call.
target/release/meet-workload call <server>
target/release/meet-workload call <server> --duration 1800 --quiet --wifi <interface>

# The kinds of call, and their traffic.
target/release/meet-workload profiles
```

To walk around the house, use `--wifi` on Linux. Each second then shows the access point and signal,
and changes of access point are marked `ROAM`. Access points are numbered as they appear, and the
hardware addresses are printed once at the end. `--quiet` prints only the bad seconds and the roaming.
With `--wifi`, results also have the link speeds, the driver's retry counts, the driver's name and
whether WiFi power saving is on.

### Collecting the results

After the call, the client uploads its results to the server over TCP, on the same port number as the
call. Nothing is uploaded during a call: the server makes a client wait until no other call is in
progress. `serve --collect <directory>` stores two files per call. Their names share a prefix:

- `call-<time>-<session>.client.jsonl`: what the client measured, one JSON object per second, and a
  summary. An interrupted call (Ctrl-C) uploads the seconds it has.
- `call-<time>-<session>.server.jsonl`: what the server measured from the client's packets, with the
  server's own WiFi link. It is written even if the client never uploads.

Match the two files by `up.second`. Their `time` fields come from two clocks.

In the server's file, `ended` says why the call ended: `bye` (the client said so), `idle` (no packets
for two minutes), `upload` or `stop`. Seconds after the last packet are counted as
`silent_seconds_at_end`, not as loss: a killed client and a network that never came back look the same.

The upload is not encrypted, and is only taken from local addresses. A failed upload leaves a
`meet-workload-<time>-<session>.jsonl` file in the current directory, or else in the temporary
directory. `--no-upload` turns uploads off, and `--log <file>` writes a copy of the results anyway.

Results contain hardware addresses. Collect them in `data/`, where `*.jsonl` is gitignored.
`meet-workload-*.jsonl` is gitignored everywhere.

Use a static build to run on a Linux machine without a Rust toolchain:

```bash
RUSTFLAGS="-C target-feature=+crt-static" cargo build --release -p meet-workload \
    --target x86_64-unknown-linux-gnu --target-dir target/static
```

### Choosing the server's address

If the server has several network interfaces on the same LAN, use its IPv6 link-local address:
`call '[fe80::...%<laptop interface>]'`. Linux answers ARP for any of its addresses on any interface
(`arp_ignore=0`), so IPv4 traffic can arrive at a different interface from the one that owns the
address, and take a path that a Meet call would not. IPv6 neighbor discovery does not do this.

Prefer a wired interface for the server. With the server on WiFi, the test also measures the server's
own link, and its background scans show up as bursts of delay every few minutes. An interface that is
set up without IPv6 can be given a link-local address until the next reconnect, without adding a
default route: `nmcli device modify <interface> ipv6.method link-local`. Then run the server with
`--listen '[fe80::...%<interface>]:19305'`.

Traffic only crosses what lies between the two machines. With the server inside the house, the test
covers WiFi, the mesh and the switch, and not the Internet connection. To cover that as well, run the
server on a machine outside and start it with `--allow-public`.

## Reading the results

- **lost**: packets that never arrived, or arrived more than 2 seconds late.
- **audio missing**: audio that was lost, or arrived more than 200 ms behind the fastest packet of the
  last minute, which is too late to play.
- **frames damaged**: video frames that were missing at least one packet.
- **freezes**: counted as the W3C defines `freezeCount`. A picture stays up for three times the recent
  average, or for 150 ms longer than that average, whichever is larger.
- **added delay**: delay above the fastest packet of the last minute. The two clocks do not need to
  agree.
- **round trip**: includes both computers' response time. It should be well under 100 ms on a LAN.
- **bad second**: at least 5% of audio missing, any freeze, or fewer than 90% of frames complete. These
  limits are this project's own. Google publishes no limits for loss, jitter or delay.
- **skipped**: a computer fell behind its own schedule. That is the computer, not the network.

A freeze is charged to the second in which it ends.

## How the traffic matches Meet

| Property | Value | Basis |
|---|---|---|
| Bitrates | 1.5 Mbps at 720p, 0.4 Mbps at 360p, 3.4 Mbps at 1080p | [Google's network guide][guide]: 600-1500 kbps per 720p tile, 200-500 kbps per 360p tile, up to 3.6 Mbps at 1080p. Values of each tile are inside that range |
| Totals | 1.5 Mbps up, 3.6 Mbps down for `group` | Same guide: up to 4.0 Mbps down for group meetings |
| Packet sizes | up to 1200 bytes, frames split evenly | Meet's RTP packets averaged 1061 bytes, 5.28 ms apart, at 1.63 Mbps and 24 fps ([arXiv 2009.09786][stadia], table 5). A unit test reproduces this capture |
| Bursts | 5 ms pacing at 2.5 times the bitrate | WebRTC's pacer; from memory, not a published Meet figure |
| Audio | 50 packets/s of 110 bytes; three streams down in a group call | Opus at 20 ms is WebRTC's default. The bitrate is an assumption |
| Frame sizes | 4-frame pattern of varying size, key frame every 20 s | Assumption: Meet uses VP9 with several layers, but publishes no pattern |
| Port | UDP 19305 | Inside Meet's UDP 19302-19309 media range |

Limits:

- **No adaptation.** Meet lowers its bitrate and resolution on a poor network. This workload always
  offers the same load, so that results can be compared.
- **No retransmission.** WebRTC repairs some losses within a round trip. A damaged frame here may have
  been repaired in a real call.
- **No TURN, TLS or TCP fallback**, and no encryption. Packet sizes include the RTP and SRTP overhead.

[guide]: https://knowledge.workspace.google.com/admin/meet/prepare-your-network-for-meet-meetings-and-live-streams
[stadia]: https://arxiv.org/abs/2009.09786

## Server safety

The server only accepts calls from local addresses, unless started with `--allow-public`, and only
accepts results from local addresses. A caller
must prove that it owns its address before the server sends it anything larger than its own request.
There are at most four calls at a time, of at most 30 minutes, and a call that goes silent ends after
two minutes. Traffic is not encrypted.

With `--collect`, a caller can store one upload per call, of at most 8 MiB and less for a short call.
The server never overwrites a file, gives its files mode 0600, and stops storing at 512 MiB until
restarted. Use a directory that nobody else can write to.

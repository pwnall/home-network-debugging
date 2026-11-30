# Host Network

A library and a command-line tool for this Linux computer's Ethernet and WiFi connections. It runs no other
programs and needs no root:

| What | How |
| :--- | :--- |
| Adapters, addresses, routes, neighbors, counters, changes of them | The kernel, over rtnetlink |
| Speed, duplex, Energy Efficient Ethernet, the drivers' own counters | The kernel, over ethtool's netlink and ioctl |
| The WiFi connection, access points, power saving | The kernel, over nl80211 |
| Profiles and settings, bringing adapters up and down, WiFi networks | NetworkManager, over D-Bus |
| DNS servers and lookups, mDNS | systemd-resolved and Avahi, over D-Bus |
| Pings and routes | Unprivileged ICMP sockets |

NetworkManager lets users who are logged in at the computer change connections. Over SSH, it may ask for a
password that this tool cannot enter; `health` says so.

```bash
alias hn=target/debug/host-network   # cargo build -p host-network

hn status                                  # all adapters, and where traffic goes
hn health                                  # what is wrong, and what to do about it
hn show eth-gateway                        # everything about an adapter
hn path 192.168.1.254                      # through which adapter an address is reached
hn ping -i eth-main ADDRESS                # loss and delay through one adapter, with the times of losses
hn watch                                   # what goes down and comes back, per device, and what changes here
hn wifi status; hn wifi list               # the radio, and the access points
hn counters eth-main --every 10            # what is counted, such as errors

hn apply --dry-run                         # what differs from data/network.json
hn apply                                   # sets up the adapters in data/network.json
hn set eth-main ethernet.mtu=1500          # changes a profile. `hn properties` lists what there is
hn set eth-main ipv6.method=link-local --temporary
hn wifi use backup-wifi                    # joins a network from data/network.json
hn profiles save FILE; hn profiles diff FILE; hn profiles restore FILE
hn profiles restore --last                 # takes the last change back
```

Roles such as `eth-main` come from `data/network.json`, and can be used instead of adapter names. `--json`
works with everything.

## How This Computer Should Be Connected

`data/network.json` says which adapter leads to which device (`prompt/live-setup.md` has the format). `apply`
and `health` follow these rules:

*   **WiFi leads to the Internet**, and has the only default routes.
*   **Every `eth-*` adapter leads to one device.** It has one static address, and nothing that attracts other
    traffic: no default route, no DNS servers, no IPv6.

The second rule needs work, because NetworkManager by itself takes everything from whatever is at the other end
of a cable. When the cable to the AT&T gateway was plugged in, it took a better IPv4 default route than WiFi's,
DNS servers, an IPv6 default route, and a route to the whole IPv6 prefix that the Nest units' network is a part
of. All measurements would have bypassed the Nest units, with nothing looking wrong.

## Changes

This computer's connection is also the one over which somebody works on it. So a change

1.  is **shown** first, and `--dry-run` stops there,
2.  **stores all profiles** before it, in `~/.local/state/host-network` (`profiles restore --last`),
3.  is **read back** from NetworkManager,
4.  has to have its **effect** in the kernel: the address is there, there is no default route where there must
    not be one, WiFi joined the right network (`--settle`),
5.  has to **leave the connection alone**: the devices at all adapters, the router, IPv4, IPv6 and DNS are
    watched, if they worked before (`--hold`, `--grace`),
6.  is **undone** if one of these fails, or after Ctrl-C, SIGTERM, SIGHUP or the end of the terminal.

*   The guard runs on this computer, and needs no Internet access. Start a risky change in the background, so
    that it outlives an AI agent's turn, and read its result later.
*   A guard cannot help if it is killed with SIGKILL. Use `profiles restore --last` then.
*   A profile that somebody else changed in the meantime is not overwritten.
*   Passwords are not part of what is read or stored. Changes keep the ones that NetworkManager has. A deleted
    WiFi profile cannot be restored; `wifi use` makes a new one with the password from `data/network.json`.
*   `--temporary` changes the adapter, but not its profile. That is gone when the profile is used again.

## Things to Know

*   **Profiles and adapters differ.** Changing a profile does not change the adapter that uses it. `apply` and
    `set` do both. `health` says when they differ.
*   **`reapply` is gentle:** addresses, routes and DNS can be changed without taking the adapter down. Changes
    to WiFi or Ethernet itself take it down for a few seconds.
*   **NetworkManager sends addresses, routes and DNS servers in an old and a new form**, and ignores the new
    one if it gets both back. The library drops the old form when reading.
*   **On Ubuntu, profiles end up in `/etc/netplan`,** also those that are made here. A profile called
    `Wired connection N` with the priority -999 was made by NetworkManager for a cable without a profile, and
    becomes a stored one with the first change.
*   **Two adapters in the same network:** programs that choose no adapter use only one of them. Both adapters
    for the switches are in the same network, so reaching the second switch takes a choice (`path -i`,
    `ping -i`).
*   **A default route that is missing from a list can still be there for IPv6:** it comes with router
    advertisements. Only `ipv6.method` `disabled` or `link-local` stops that.
*   **Unplugging a cable removes its address and routes.** Its device is then reached through the router, if it
    can be.
*   **Choosing an adapter** (`SO_BINDTODEVICE`) needs no privileges, unless another one was chosen before.
*   **Standard D-Bus errors** come as another variant of `zbus::Error` than others. Use `dbus_name`.
*   **A request to NetworkManager that was given up can still be carried out.** So storing a profile is never
    interrupted, and undoing looks twice.

## Testing

| Tier | Command | What it does | When |
| :--- | :--- | :--- | :--- |
| 1 | `just check` | Unit tests, the kernel's loopback adapter, and the library and tool against a fake NetworkManager | Every commit |
| 2 | `just host-test-read` | Reads everything from the real services | After changes to a client |
| 3 | `just host-test-write` | Guarded and other changes to an adapter that only exists for the test | After changes to `manager`, `guard` or `profile` |
| 4 | By hand: `apply`, `set` on an adapter that leads to a switch | Changes what this computer can do without | After that |
| 5 | By hand: `wifi use`, `set` on WiFi | Interrupts this computer's Internet access | Rarely. In the background, and with the guard |

*   **The fake NetworkManager** (`tests/support/mod.rs`) is on a private socket. Tests of the tool give it to the
    tool as the system's D-Bus, so that the real one is out of reach. It has the behaviors that were observed:
    defaults that are left out, the old form of addresses, versions, refused reapplies, objects that disappear.
    When the real one does something unexpected, first teach it to the fake.
*   **Tier 3 is harmless:** NetworkManager makes a `dummy` adapter, its profile is only in memory, its address is
    from a documentation range, and everything else is compared before and after.
*   **Compare with other tools** when something looks wrong: `ip`, `iw`, `ethtool`, `nmcli` and `resolvectl` read
    the same sources.
*   Tests use made-up names, documentation addresses and locally administered MAC addresses.

## Working on This Crate

| File | Contents |
| :--- | :--- |
| `src/kernel.rs`, `src/kernel/` | Adapters, addresses, routes, rules, neighbors, path lookups, events |
| `src/ethernet.rs` | Cables |
| `src/wifi.rs`, `src/wifi/` | Radios |
| `src/manager.rs` | NetworkManager |
| `src/profile.rs`, `src/value.rs` | Settings, and their D-Bus types |
| `src/guard.rs`, `src/snapshot.rs` | Changes that are undone, all profiles at one time |
| `src/layout.rs` | `data/network.json`, and what has to be done to follow it |
| `src/facts.rs`, `src/health.rs` | Everything that is known, and judgement |
| `src/resolver.rs` | DNS and mDNS |
| `src/ping.rs`, `src/ping/`, `src/trace.rs` | Measurements |
| `src/cli/` | The tool |

*   **A new setting** needs a line in `PROPERTIES`, and in `DEFAULTS` if NetworkManager leaves it out when it has
    its default.
*   **A new rule** in `src/health.rs` should say what to do about it.

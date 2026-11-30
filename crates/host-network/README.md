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
hn health                                  # what is wrong, and what to do about it. Exits with 3 then
hn show eth-gateway                        # everything about an adapter
hn path 192.168.1.254                      # through which adapter an address is reached
hn ping -i eth-main ADDRESS                # loss and delay through one adapter, with the times of losses
hn watch                                   # what goes down and comes back, per device, and what changes here
hn watch --no-events | grep -m1 DOWN       # waits for the first outage
hn wifi status; hn wifi list               # the radio, and the access points
hn counters eth-main --every 10            # what is counted, such as errors

hn apply --dry-run                         # what differs from data/network.json
hn apply                                   # sets up the adapters in data/network.json
hn set eth-main ethernet.mtu=1500          # changes a profile. `hn properties` lists what there is
hn set eth-main ipv6.method=link-local --temporary
hn use PROFILE -i eth-main; hn disconnect eth-main
hn wifi use backup-wifi                    # joins a network from data/network.json
hn profiles save FILE; hn profiles diff FILE; hn profiles restore FILE
hn profiles restore --last                 # takes the last command that changed something back
```

Roles such as `eth-main` come from `data/network.json`, and can be used instead of adapter names. The file is
named by `--config`. If it is not, and there is none, commands that can do without it do so and say so. Guarded
changes cannot, as they would not know what to watch, unless `--check` says that.

`set` and `profiles show` also take roles for profiles. They mean the profile that the adapter uses, even if
another one has that name. `use` and `profiles delete` take the profile's own name, as the adapter may use none or
another one. They refuse it if it is the role of another adapter, and `profiles delete` also if the role's adapter
uses another profile.

`--json` works with everything. A command that changes something prints one document, with what it did in
`steps`, what it could not do in `problems`, and what else there is to say in `notes`, even if it could not begin.
Each step has `what`, `diffs` and an `outcome`: `planned`, `made` (without a guard), `kept`, `undone` (with a
`reason`, whether that is `complete` as far as it can be compared, and what cannot in `notes`) or `failed`.

*   **What could not be read** is never taken for what is not there. It is `null` in JSON or missing from a list,
    and named in `unread`, or on the standard error. For `health`, that is a problem by itself, and neither good
    nor bad otherwise.
*   **Times:** `ping`, `counters --every` and `watch` print one document per line with `--json`. All of them have
    `unix_time`, in seconds and with fractions, to compare them with other logs. Text has the date and the time in
    UTC. It is the time of what a line is about: when a ping was sent (a loss is known later), when a check began
    (one that fails can take seconds), and when a kernel's message came. For `counters`, it is the end of the
    interval, which `elapsed_seconds` is the length of.
*   **`counters --every` goes on** when an adapter disappears (`gone`) and comes back with other counters
    (`back`). Counters that are lower than before are in `lower`, with their value.
*   **Commands that only read end when their reader is gone**, also while they have nothing to say, and fail if
    their output cannot be written. Those that change something go on, so that a guard can finish its work.
*   **Exit codes:** 0 is success, 1 a failure, 2 a wrong command line, and 3 a problem that `health` found.
    `--help` of a command says what else 1 stands for, such as that there was no answer to a `ping`.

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

`health` judges this, and more:

*   **WiFi:** there is an adapter, it is on, and it is in the right network. Monitors and access points are not
    judged.
*   **The way to the Internet** and to the router leads through WiFi, with IPv4 and IPv6. The kernel is asked for
    it, without sending anything, so that rules, other tables and VPNs count. The router is not judged in the
    backup network, which has another one.
*   **Every port** has a good cable, its address, the right profile, and nothing else. This is about the main table
    of routes. What other tables lead to the Internet shows in the way to it.
*   **Every port's device answers through it**, on TCP port 80. A refusal is an answer too. If it answers through
    another port instead, the cables may be swapped. The router is asked as well.
*   But **swapped cables of the two switches do not show**, and `health` says so. The switches are connected to each
    other, so that both answer through both adapters.
*   **Other adapters** that are not in the file are worth a notice if they have default routes, routes that their
    networks announced, or DNS servers. So are rules that are not the usual ones.

## Changes

This computer's connection is also the one over which somebody works on it. So a change

1.  is **shown** first, and `--dry-run` stops there,
2.  **stores all Ethernet and WiFi profiles** before it, in `~/.local/state/host-network`
    (`profiles restore --last`). That is done once per command, and the file is removed again if nothing was
    kept,
3.  is **read back** from NetworkManager,
4.  has to have its **effect** in the kernel: the address is there, there is no default route where there must
    not be one, WiFi joined the right network, and saves power or does not if the change is about that or brings WiFi
    up (`--settle`). A profile that no adapter uses has no effect to wait for,
5.  has to **leave the connection alone**: the devices at all adapters, the router, IPv4, IPv6 and DNS are
    watched, if they worked before (`--hold`, `--grace`),
6.  is **undone** if one of these fails, or after Ctrl-C, Ctrl-\\, SIGTERM, SIGHUP or the end of the terminal. A
    command that consists of several changes does not go on then.

This is the same for `apply`, `set`, `set --temporary`, `use`, `disconnect`, `wifi use` and `profiles restore`.

**If one of several changes is undone** for another reason, the next one is only made if that was complete, and
once all that worked before works again (`--grace`). Otherwise, nothing would notice what the next one breaks.

**What is watched** does not include what cannot survive the change: devices behind an adapter that is taken
down or loses its address in their network, and the router and IPv6 when WiFi changes to another network. What
counts is what the adapter has, which can be other settings than those of its profile. `--ignore
router` leaves out more, and `--check ADDRESS:PORT` replaces the whole list. Only **one change is watched at a
time**. Another one fails at once, as two guards would notice the same failure, and undo each other's changes.

**An IPv4 address from the network** is only expected where there was one before, unless the change is that it
comes from there now. Many cables lead to something without a DHCP server. `profiles restore` never expects one,
as it does not know if there was one, and does not watch devices that need the address that it takes away.

**Undoing** does not depend on how far the change got. It compares the profile, the adapters, their
settings and whether NetworkManager may use them with what there was before, puts back what differs, and looks
again until nothing does, for up to 15 minutes. That is also how long it waits for an adapter that is gone or has
no link, for example because a switch restarts. What cannot be put back does not keep the rest from being put
back, and is reported. If an adapter cannot go back to what it used, it is taken down, rather than left with what
was to be undone. So is an adapter that NetworkManager used by itself because the change let it do so, unless
something else configured it.

Nothing is deleted on disk, and nothing is moved from there to memory. A new profile that got to disk stays there
with `connection.autoconnect=no`, so that it is not used by itself, and is reported. `profiles delete` deletes it,
and `apply` and `wifi use` make it one that is used by itself.

A profile that was not in use before is not used by itself once its change or its use is undone, until it is used on
purpose, a cable is plugged in for it, or NetworkManager restarts. Nor is one that NetworkManager started because of
the change, as taking its adapter down does that too. NetworkManager does not say whether it could use such a profile
by itself before, for example as a fallback. So the guard names it. Everything else can be as it was then, and the
next change is made.

*   The guard runs on this computer, and needs no Internet access. Start a risky change in the background, so
    that it outlives an AI agent's turn, and read its result later. With `nohup`, it also outlives its terminal.
    It does not wait for anybody to read what it says, and Ctrl-Z does not stop it.
*   Undoing needs the same rights as the change. NetworkManager only gives them to users who are logged in at
    the computer. So do not log out or switch users until the guard is done.
*   A guard cannot help if it is killed with SIGKILL, or stopped with SIGSTOP. Use `profiles restore --last` then.
*   Without a guard (`--no-guard`), profiles are stored on disk at once, so that they are there after a restart even
    if no adapter comes up with them now. A change that fails is not undone. `profiles restore --last` takes back
    what it did. If NetworkManager refused it, nothing is different, and it does not count as the last one.
*   A profile that somebody else changed after it was read is not overwritten. What somebody else changes in it
    while the change is watched stays, also if the change is undone. If NetworkManager refuses a change, nothing
    is undone.
*   Passwords are not part of what is shown or stored. Changes keep the ones that NetworkManager has. A change
    of a password takes WiFi down and up, so that it is really tried, and is undone like other changes. For
    that, all the old ones are kept in memory, as NetworkManager forgets them when it gets a new one. If they
    cannot be read, the change is refused. A deleted WiFi profile cannot be restored; `wifi use` makes a new one
    with the password from `data/network.json`. Nor does `profiles restore` take back a password that a command was
    about to change, and it says so. All that the file has for that is the UUID of the profile.
*   `--temporary` changes the adapter, but not its profile. That is gone when the profile is used again, which
    `use PROFILE` does.
*   An adapter that was configured by something else than NetworkManager, such as `ip`, cannot be put back once
    NetworkManager uses a profile on it or changes the one that describes it. The guard says so before and after.
*   `apply` sets up an adapter without a cable too, for when there is one, but then fails, as it is not as it
    should be. It also brings an adapter back to its profile if something else gave it addresses or routes. These
    are gone then, and cannot be put back either. It makes a new profile for an adapter that something else
    configured, and leaves adapters alone whose profile this user may not read.
*   `profiles restore` takes adapters down that were down, and lets NetworkManager use them by itself if it could,
    and only then. It also puts profiles back on disk. In the end, it compares the profiles and the adapters with the
    file once more. It only says that all is as it was if nothing differs, apart from profiles that came later and
    are not used. What it cannot take back is a problem, also for the exit code: a profile that only was in memory
    stays on disk, an adapter that something else configured cannot go back to that, and an adapter that had no link
    when the file was made keeps the profile that it uses, as it would have used one with a link.
*   `profiles restore` cannot compare passwords. It only relies on them being as they were with `--last`, if the
    command that is taken back changed none. Otherwise it says that they were not compared. Older files do not
    say whether a command changed passwords, which adapters were down, and what others configured.

## Things to Know

*   **Profiles and adapters differ.** Changing a profile does not change the adapter that uses it. `apply` and
    `set` do both. `health` says when they differ.
*   **But idle adapters can come up by themselves.** NetworkManager reconsiders a profile that was changed, even
    if it had given up on it. If such a change is undone, the adapter is taken down again.
*   **`reapply` is gentle:** addresses, routes and DNS can be changed without taking the adapter down. Changes
    to WiFi or Ethernet itself take it down for a few seconds. It ignores passwords, and changes of a profile's
    name and of `connection.autoconnect` until the profile is used again.
*   **NetworkManager sends addresses, routes, DNS servers and hardware addresses in an old and a new form**, and
    mostly ignores the new one if it gets both back. The library drops the old form when reading.
*   **NetworkManager leaves out what has its default**, and adds what a profile needs. Netplan adds `pmf=required` to
    WPA3 profiles, and drops it from others. When a change is read back, all that was sent has to be there, and
    nothing must come back that was removed. Only these can be added: anything in `connection`, `ipv4.method` and
    `ipv6.method`, `802-11-wireless.mode`, and `pmf=required` with WPA3 or OWE.
*   **NetworkManager drops `may-fail` together with a family** that is `disabled`. `set` does the same.
*   **On Ubuntu, profiles end up in `/etc/netplan`,** also those that are made here. A profile called
    `Wired connection N` with the priority -999 was made by NetworkManager for a cable without a profile, and is
    only in memory. It becomes a stored one with the first change that is kept, by `apply` or by `set`. If a change
    is undone, it stays in memory, but NetworkManager does not mark it as its own any more.
*   **A profile that only is in memory is gone after a restart.** Guards that were killed or could not undo
    everything leave such profiles too. `apply`, `set` and `wifi use` store them on disk, also if nothing else is to
    be changed. `set` and `wifi use` leave the adapter alone then, also if it has other settings than its profile.
*   **A profile with `connection.autoconnect=no` is not used after a restart.** `wifi use` changes that, as it is
    meant to last, and so does `apply`. It shows this difference.
*   **Deleting a profile on disk makes netplan rewrite all files in `/etc/netplan`.** It reads them, and writes
    them back without comments. A file goes away if it only had adapters that other files define too, and its
    settings move to these others. That happened to the installer's file of the computer that this was made on, in
    a test that deleted its own profile. Nothing that has an effect was lost: files with the same sizes could be
    made with netplan elsewhere, and they led to the same profiles. But a file that somebody wrote can be gone. So
    new profiles, and those that only are in memory, get to disk last, after the change was kept, and undoing
    does not delete anything there. That last step can still fail, for example if netplan does not store all
    settings, and somebody else can store a profile on disk while it is watched. `profiles delete` warns,
    also for a profile in memory, if NetworkManager did not make it by itself: it can hide one on disk, which is
    deleted with it. `nmcli connection delete` does the same without a warning.
*   **NetworkManager adds what it keeps track of to the settings that it answers**: when a profile was used last, and
    the access points that were seen. It has these elsewhere, so that it does not have to write the profile. If they
    are sent back, netplan stores them with it. So they are left out. Comparisons leave them out too, and did not
    show that. The sizes of netplan's files did.
*   **WiFi's power saving made no difference that could be measured** (`iwlwifi`, 6 GHz, 160 MHz, November 2026). Pings
    to the router every 50, 200 and 1000 ms had medians of 2.6, 2.6 and 2.5 ms with it, and 2.5, 2.7 and 2.9 ms without.
    Frames that were sent to the WiFi adapter from one at a switch, after gaps of up to 3 seconds, took 1.3 to 1.6 ms
    either way. One of about 2300 packets took more than 100 ms in each case. So it was left on, as Ubuntu has it
    (`/etc/NetworkManager/conf.d`). Whether the radio slept at all in the gaps is not known, as other programs used the
    network too. Other drivers can differ.
*   **A profile that was stored in memory can hide one on disk**, which comes back after a restart. That is another
    reason to move it to disk last.
*   **A profile is used by one adapter only.** Using it on another one takes it away from the first.
*   **An adapter that was taken down is not used any more** until it is told to, not even when a cable is
    plugged in. Nor is the profile that it used, by itself, until a cable is plugged in at another adapter that it is
    for. Undoing makes use of that: if the old profile does not come up, NetworkManager would go back to the one
    that was used last, which is the undone one.
*   **When a cable is plugged in, NetworkManager considers all profiles for that adapter**, also those that it had
    given up on or must not use by itself. That is from its source.
*   **A profile that was used on purpose is used by itself later**, even if NetworkManager had given up on it or it
    was taken down before: when its adapter has a link again, or on another adapter. One that was changed is
    considered again too, if NetworkManager had given up on it. If the use of a profile is undone, its adapter is
    taken down before it goes back, which changes nothing on disk. If no adapter uses the profile any more, it is
    stored once more as it is, with the flag `block-autoconnect` (0x20), and read back, as netplan can lose settings
    with that. NetworkManager does not use the profile by itself then, until it is used on purpose. A change without
    the flag does not end that. Tier 3 tests all of this. If that is refused, the guard says that the profile can be
    used by itself later. New profiles of `Manager::add` have the flag too.
*   **`Disconnect` takes down whatever the adapter uses by the time it is carried out**, which can be the old profile
    again. So undoing uses `DeactivateConnection`, which names one use of a profile. If that is over or was replaced,
    NetworkManager refuses it with `ConnectionNotActive`. Otherwise it keeps the profile from being used by itself, as
    `Disconnect` does. But other profiles can use the adapter at once, unless its `Autoconnect` is turned off first.
    All of that was tried on a real one, with `dummy` adapters.
*   **An adapter that only exists in software goes away when it is taken down.** A request to use a profile on it at
    that moment is denied, as if this user did not have the right to do so. NetworkManager's log has `Authorization
    request cancelled`. The guard tries again.
*   **Profiles of the loopback adapter, bridges and tunnels** describe what other programs set up. NetworkManager
    makes them anew when it starts, and deletes them when the adapter uses another profile. They are not part of
    what is stored.
*   **Two adapters in the same network:** programs that choose no adapter use only one of them. Both adapters
    for the switches are in the same network, so reaching the second switch takes a choice (`path -i`,
    `ping -i`).
*   **Routes are not all that decides.** Rules lead to other tables, and VPNs use them, or two routes that are half
    of the Internet each. `path` asks the kernel, and `status` and `routes` show rules that are not the usual ones.
*   **A default route that is missing from a list can still be there for IPv6:** it comes with router
    advertisements. Only `ipv6.method` `disabled` or `link-local` stops that.
*   **Unplugging a cable removes its address and routes.** Its device is then reached through the router, if it
    can be.
*   **Choosing an adapter** (`SO_BINDTODEVICE`) needs no privileges, unless another one was chosen before.
*   **Standard D-Bus errors** come as another variant of `zbus::Error` than others. Use `dbus_name`.
*   **A request to NetworkManager that was given up can still be carried out.** So none is. Only the waiting
    afterwards ends early. If NetworkManager does not answer, undoing looks several times. No answer is not a
    refusal, so it is no reason to take an adapter down.

## Testing

| Tier | Command | What it does | When |
| :--- | :--- | :--- | :--- |
| 1 | `just check` | Unit tests, the kernel's loopback adapter, and the library and tool against a fake NetworkManager | Every commit |
| 2 | `just host-test-read` | Reads everything from the real kernel, drivers, NetworkManager, systemd-resolved and Avahi, and judges it | After changes to a client, `facts` or `health` |
| 3 | `just host-test-write` | Guarded, stopped and other changes to an adapter that only exists for the test | After changes to `manager`, `guard` or `profile` |
| 4 | By hand: `apply`, `set` on an adapter that leads to a switch | Changes what this computer can do without | After that |
| 5 | By hand: `wifi use`, `set` on WiFi | Interrupts this computer's Internet access | Rarely. In the background, and with the guard |

*   **The fake NetworkManager** (`tests/support/mod.rs`) is on a private socket. Tests of the tool give it to the
    tool as the system's D-Bus, so that the real one is out of reach. It has the behaviors that were observed, or
    found in the source or the documentation of NetworkManager 1.54: defaults that are left out, old forms,
    versions, refused and incomplete reapplies, secrets, what is on disk and in memory, profiles that are used by
    themselves, also when another one fails, objects that disappear, answers that come late or never. When the real
    one does something unexpected, first teach it to the fake.
*   **The kernel is the real one.** The fake has an adapter called `lo` for changes of the tool that have to have
    an effect, and others with names that no computer has. With `--check`, nothing on the Internet is needed.
    `--retry 0` makes undoing faster.
*   **Ports that are closed on purpose** are at random loopback addresses (`support::listener`), so that nobody else
    opens them in the meantime.
*   **Tier 1 needs no network.** The way to the Internet is only asked for. Devices are this computer itself, or
    behind adapters that it does not have. `watch` and changes get `--check` with an address of this computer.
    Pings are skipped where users must not send them.
*   **The judgement** has one table for each kind of rule in `tests/health.rs`. Each starts from facts that are all
    good, and lists everything that is not good after a change. What could not be read is another table.
*   **Tier 3 should be harmless:** NetworkManager makes a `dummy` adapter, its profile is only in memory, its
    address is from a documentation range, and everything else is compared before and after, as are the names,
    sizes and times of the files in `/etc/netplan`. It once moved its profile to disk and back, and the list of the
    files showed what netplan does then. Do not add that again. That a kept change gets to disk is tested with the
    fake, and by hand in tier 4.
*   **What was tested on the real computer** (NetworkManager 1.54.3, Ubuntu's netplan 1.2): tiers 2 and 3, and tier
    4 on the adapter of the second switch. There, a change was stopped with SIGTERM and with SIGINT, one cut the
    connection to the switch, one was kept and taken back with `profiles restore --last`, one was `--temporary` and
    taken back by `apply`, and five commands were refused while another one was being watched. Every time,
    the profiles, the addresses, the routes, and the names and sizes of netplan's files were the same in the end.
    Of tier 5, a setting of WiFi was changed and taken back with `profiles restore --last`. WiFi was down for 6 to 7
    seconds each time. IPv6 takes a moment longer, which the guard waited for.
    Not tested: `wifi use`, `use` and `disconnect` on an adapter with a cable, also undone, changes of passwords, and
    new profiles on disk, as deleting them again makes netplan rewrite its files.
*   **Tests of signals:** start the tool with `setsid -w` and its output in files. A shell that runs a command which
    ends by SIGINT ends too, and `setsid` without `-w` may not wait.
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
| `src/guard.rs`, `src/guard/undo.rs` | Changes that are undone, and how |
| `src/effect.rs` | What a change is meant to lead to |
| `src/snapshot.rs` | All profiles at one time |
| `src/layout.rs` | `data/network.json`, and what has to be done to follow it |
| `src/facts.rs`, `src/health.rs` | Everything that is known, and judgement |
| `src/resolver.rs` | DNS and mDNS |
| `src/ping.rs`, `src/ping/`, `src/trace.rs` | Measurements |
| `src/cli/` | The tool. `session.rs` has what all commands that change something share, `output.rs` how text gets out, and `events.rs` the lines with times |

*   **A new setting** needs a line in `PROPERTIES`, with its default if NetworkManager leaves it out then. A test
    makes sure that this is not forgotten.
*   **A new secret** needs a line in `SECRETS`, which is libnm's list.
*   **A new rule** in `src/health.rs` should say what it looked at, and what to do about it. It needs lines in the
    tables of `tests/health.rs`, also for when its facts could not be read.
*   **A new fact** is `None` if it could not be read.

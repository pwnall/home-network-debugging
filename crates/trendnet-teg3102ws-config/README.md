# TRENDnet TEG-3102WS Switch

A library and a command-line tool that monitor and configure the managed switches. They use the HTTP API of the
switch's own web page, which TRENDnet does not document. The firmware is v1.00.16.

[`docs/switch-analysis.md`](../../docs/switch-analysis.md) has what is known about the switch and its API.

## Usage

The tool needs Rust 1.100.1. It reads `ip`, `username` and `password` under `switch` or `switch2` in
`data/network.json`. All commands take `--json`, and then print one JSON document, or one per line for
`monitor`. Secrets are never printed.

```bash
alias sw='cargo run -q -p trendnet-teg3102ws-config --'

# Monitoring. -s switch2 is the second switch. These take both: -s switch -s switch2
sw status; sw health
sw monitor --every 60 --log data/switch-monitor.jsonl --quiet

# One area in full.
sw system; sw ports; sw counters; sw counters --every 10; sw mac-table --port 1-4
sw stp; sw loops; sw sfp; sw igmp; sw lldp; sw logs --last 20; sw clock

# Anything that can be read, also without a command of its own.
sw areas
sw show vlans

# Settings.
sw settings get rstp.1-3
sw settings save data/switch-before.json       # to a file here, not to the switch's flash
sw settings diff data/switch-before.json

# Changes. Without --yes, they are only shown.
sw set system systemContact=somebody
sw set rstp.1-3 edgePortConf=Yes pathCost=1 --yes
sw eee off 1-8 --yes
sw settings restore data/switch-before.json --dry-run

# Changes are gone after a power cycle, until they are saved to the switch's flash.
sw flash status
sw flash save --yes

# If a run was ended in the middle of a change, as with SIGKILL.
sw unfinished show; sw unfinished undo --yes

# Tests by the switch itself.
sw ping 192.168.10.2; sw trace 192.168.10.2
sw cable-test 3 --yes

# The rest.
sw clock set --yes                             # to this computer's time, in UTC
sw clear-counters 1-4 --yes
sw restart --yes
sw password check
sw password change --yes < file
sw address set 192.168.10.201/24 --yes
```

Exit codes: 0 is success, 1 a failure or a change that was not confirmed, 2 a wrong use of the command line, and
3 a problem that `health` found. A switch that cannot be reached is a problem, and does not hide the other one.
`settings save`, `diff` and `restore` exit with 1 if an area of the settings could not be read, and say which.

### Two Switches

Both switches can be in one subnet, and both have the same address after a factory reset. So the tool chooses
the network adapter: `eth-main` under `primary` in `data/network.json` leads to `switch`, and `eth-switch2` to
`switch2`. `interface` in the switch's own entry, or `--interface`, choose another one. The connection is bound
to the adapter and to its address. `-s` goes before or after the command, not both. Each plan, each result and each
error names the switch.

Before each login, the device has to say that it is a TEG-3102WS. This needs no login. `--any-model` skips this.

Before anything is changed, the switch's Ethernet address has to be the one in `mac` of its entry, or else the one that
the tool saw the first time. `--new-switch` forgets that one. The address is looked at again before each step of a
change, before each step of undoing it, and after each login, as a switch that does not know the session may be another
one. **Put `mac` into the configuration.** The other address is in a file of the user, which another account, or a
program with another `XDG_STATE_HOME`, does not have. If that file is damaged, nothing is changed until somebody looks
at it.

## Changing Settings Safely

**Nothing is changed without `--yes`.** A command without it shows what it would do, says that nothing was
changed, and exits with 1. With `--dry-run` it exits with 0. The client that such a command uses refuses to send
requests that change something, so that a mistake in the tool does not help either. `ping` and `trace` are not
changes.

`set`, `eee` and `settings restore` do the following. The library does the same in `Switch::plan` and
`Switch::apply`.

1.  **Check** names and values without the switch. Then look at the switch: is it the right one, does the port
    exist, does it belong to a trunk, does this computer use it, and what is different at all?
2.  **Write down** what is about to be changed, in case the tool is killed.
3.  **Change** one thing at a time. Nothing is sent twice, except when the switch says that the session had ended, and
    nothing else. Not even then for what is worse when it is done twice: a restart, a password, an address, a cable
    test.
4.  **Wait** for the change. EEE and the frame size are jobs that the switch does later, and it says in a file how
    they went. Nothing cancels a job. So one whose end is not known is never called unchanged.
5.  **Read back** the settings. The switch answers success to some changes that it ignores. Something else in the
    same area that changed at the same time, and can do harm, is a failure: a port that went off, EEE, a speed,
    spanning tree. Something harmless is reported.
6.  **Wait for the port** if its link was reset. It has to be up again, and one of the Google devices that were there
    has to be back, before the next port is touched. Other devices may sleep, so they are waited for for half a minute
    only.
7.  **Put everything back** in reverse order, with the same waits, if the switch refuses a change, ignores it,
    fails to make it, or loses a port. Old values are only believed after they were seen for some seconds. The error
    says whether the old values are back, and which ports are still down nevertheless. An answer that got lost is
    not an error if the settings turn out right. This needs no login, unless the session ended.

Changes that reset links, change paths, or can keep devices from reaching each other are also **guarded**, or
all changes with `--guard`. The tool watches two things, and puts the old settings back if something is wrong for too
long (`--grace`). It looks after each port, before it touches the next one, and then for a while (`--hold`).

*   **What the switch says.** Ports must not lose their link or get slower, and some of the same Google devices have to
    be there. Spanning tree must not block what it forwarded, and must have the same root, unless it was what changed.
    There must not be more than a few frames with errors, however they are spread. A Nest unit that loses its cable goes
    on over its radio, so that the Internet works all the time, only worse.
*   **What this computer can reach:** the switches, the gateway and the router, each through its adapter, and IPv4,
    IPv6 and DNS.

A change is kept when everything was good for the last minute without a break, and when its values are still in
effect. One that makes links come and go is undone, as is one after which the switch restarted. After undoing, the
tool looks whether the network is what it was, and says what is still worse: undoing settings does not bring every link
back.

A false alarm makes an outage twice as long. So nothing that gets better counts, and at a port that the change has
nothing to do with, only Google devices and the link to the other switch count. Somebody may just have turned off a
television.

Ctrl-C, SIGTERM and SIGHUP also put the old settings back, as does the end of the terminal. While that happens,
they have no effect.

*   The guard runs on this computer, and needs no Internet access. An AI agent that loses its own connection
    because of a change gets it back without help. Start such a change in the background, so that it outlives the
    agent's turn, and read its result later.
*   Undoing EEE or a speed resets the link again. So `--grace` is longer than a reset takes (90 s for links, 120 s
    for paths). Do not shorten it. Less than 60 s are refused for it and for `--hold`.
*   Only one run of the tool can change a switch at a time, and the guard is such a run. `flash save` and `restart`
    refuse to work in the meantime. On Linux, this holds for all accounts of this computer. It does not hold for other
    computers.
*   **Do not change anything on the switch's web page while a change is guarded.** The page saves everything to
    flash after each of its changes, also what is guarded.
*   Changes to spanning tree may show no effect until the whole Nest network is restarted. Nest units remember
    their paths. See `docs/nest-wifi-analysis.md`.
*   The guard cannot help if the switch cannot be reached for 15 minutes. See [Recovery](#recovery).
*   If the tool is killed with SIGKILL, or this computer loses power, what it was changing stays written down. `set`,
    `settings restore`, `flash save` and `clock set` refuse to work, and `health` reports a problem, until
    `unfinished undo --yes` put the old values back, `unfinished accept --yes` took the new ones for what is meant, or
    the switch restarted.
*   A password that stops working during a run, or a login that fails for an unclear reason, is tried three times, and
    not at once. Five wrong passwords lock all logins. An answer that says nothing about the password, such as HTTP
    status 500, does not make it a wrong one. But a run waits for 30 seconds before it sends the password again.

Some things need a confirmation of their own: `--force-own-port` for the port that this computer is connected to,
and `--i-know` for turning spanning tree off, as a guard cannot undo a broadcast storm.

**Not possible with this tool on purpose:** a factory reset, uploads of firmware and configurations, turning DHCP
snooping on, and changes of VLANs, trunks, HTTP and HTTPS. `{"factoryReset": true}` is one word away from a restart,
and erases the switch. The word is a constant, and everything that is sent is checked for it.

`settings restore` refuses settings of another switch, and leaves SSH and Telnet alone unless `--area cli` is
given. It goes on with other areas if one cannot be restored, and says so. It stops after a signal, and when an area
had to be undone. An area that the switch does not have now cannot be compared, such as the ports of spanning tree while
it is off. It is looked at again once the rest is restored. If it is still not there, the command fails.

If a change also changes something else that can do harm, and that belongs together, name both: `set ports.3
linkSpeedConf=1G flowControl=off`.

A rejected password is remembered, and not tried again until `--retry-password`, as five wrong tries lock all
logins for five minutes. The memory is in `~/.local/state/trendnet-teg3102ws-config`, together with the Ethernet
address, the last settings that were saved to flash, and what was changed since.

### Flash

Nobody can read the contents of the flash as settings. `flash status` shows what this tool changed since it saved
last, and how the settings differ from what it saved. Others can save, too.

That the switch saved is the word of the switch, which says success about some things that it ignores. `flash save
--compare` downloads the flash before and after, to see whether it changed. If it did not, although there was something
to save, the command fails and nothing counts as saved. If the answer to a save gets lost, it is not known whether a
power cycle still undoes anything. The command fails, `flash status` says so, and another `flash save` settles it.

`flash backup` stores the flash in a file. Both transfer the password, so they are not part of every save.

### Password and Address

`password change` checks the new password with a login of its own. It says when to keep both. Put the new one into
`data/network.json` right away, or the old one is tried.

`address set` refuses addresses that this computer could not reach, and ones that another device has. Then it looks
for the switch at the new address, by its Ethernet address. It uses the request that does not save to flash. The web
page only uses that one for DNS servers, and another one for the address, which also saves.

### Clock

`clock` shows the switch's clock, and how far it is off from this computer's, as well as that can be told: the switch
only tells whole seconds. `clock set` sets it to this computer's time, in UTC. It sends what the web page sends, which
also turns time servers (SNTP) off and sets the zone to `+00:00`. If that is a change, it is shown before. The settings
of time servers and daylight saving time are left alone. The log has its times in UTC in any case.

*   Nothing is sent if the clock is right, as far as can be told: not certainly off by more than a second. Nor if this
    computer's clock is clearly wrong (before 2026), or if the clock or its settings changed after they were shown.
*   The clock has to be within three seconds of what it was set to, and nothing else in its area may change. A switch
    that says success and ignores it is an error. So the clock also has to have jumped, as one that is off by two
    seconds is close before as well. The request is sent when a second begins, as it has no parts of seconds.
*   **It is not undone**, whatever goes wrong. A clock that runs cannot be put back exactly, the old time was wrong, and
    neither does anything to the network. What is different after a failure is told. So there is no guard, either, and
    nothing is left for `unfinished undo`.
*   Sessions may end when the clock jumps, as their tokens expire at a time. The tool logs in again. If the switch does
    not take that login, whatever it says, it is tried once more after a while, and then left to later. By itself, that
    never makes the tool call the password wrong.
*   Restarts are noticed by the uptime and by this computer's clock, and never by the switch's. The uptime did not
    go along with the clock on the real switches. If it does, the tool says so, does not take that for a restart, and remembers
    by how much. From then on, it shows and uses the real one. `show status` has what the switch shows.
*   If the clock goes back by more than the switch was up, the uptime is 0 for a while. The clock tells that from a
    restart. If it does not get lost in restarts, the tool only notices a restart at that very moment a minute later.
*   What the tool does not know is an uptime that went along when somebody used the web page, or another user or
    computer used this tool. With one of years, a guard takes the errors of a cable that always was bad for new ones, as
    they would be rare in so long a time, and undoes a good change. One that went back looks like a restart, to
    `monitor` as well, and the tool forgets what is not saved to flash. A restart of the switch ends all of that.
*   `settings save`, `diff` and `restore` leave the clock out, as it runs. Nothing sets it back.

## Testing

| Tier | Command | What it does | When |
| :--- | :--- | :--- | :--- |
| 1 | `just check` | Unit tests, and the library and tool against a fake switch | Every commit |
| 2 | `sw capture -s switch -s switch2`, then `just check` | The parsers against answers of the real switches | After new firmware, and after changes to parsers |
| 3 | `just switch-test-read` | Reads everything of both switches through their adapters, and has one ping this computer | After changes to the client |
| 3 | `just switch-test-backup` | Has the second switch write its flash to a file twice | Before relying on `flash save --compare` |
| 4 | `just switch-test-write` | Changes inert settings of the second switch, and changes them back | After changes to how settings are changed |
| 5 | By hand, see below | Resets links, restarts, changes paths | Rarely, and when the user expects it |

**The fake switch** (`tests/support/mod.rs`) has the behaviors that were observed on the real one, or that the web
page's code expects, odd ones included: success for changes that are ignored, jobs that fail later or that the switch
gets to when it wants, sessions that end, locked logins, refusals that leave half a change, links that are reset, stale
answers, a flash of its own. What is a guess has a knob. When the real switch does something unexpected, first teach it
to the fake switch so that a test fails, and then fix the library.

**Captured answers** go to `data/switch-answers`, which is not in the repository. Secrets and serial numbers are left
out, but the addresses of everybody's devices are in them. Never copy them into tests.

**Live write tests** follow these rules. New ones should as well.

*   Only touch what does nothing: the name of the responsible person, the description of a port without a link and
    without devices. Use the second switch, which has no Nest units.
*   Save a snapshot of all settings to `data/switch-before-*.json` first, so that a failed test can be undone with
    `settings restore`. Do not overwrite the snapshot of a failed test.
*   Put the old value back before asserting or unwrapping anything.
*   Compare all settings with the snapshot at the end, from another session.
*   Never save to flash. A power cycle is the last resort.
*   Do not try wrong passwords.

**Tier 5** is for what resets links, changes paths, or restarts, and for what cannot be undone exactly. From harmless
to risky:

1.  `clock set` on the second switch. Read `clock`, `show status` and `logs` before and after, and what the tool notes:
    whether the session ended, and whether the uptime went along. `settings diff` may show `time.timezone_state` and
    nothing else. Once more, it has to say that the clock is right. Read `clock` again after a minute, and after the
    power cycle and the restart below.
2.  EEE on and off on an unused port without a link, on the second switch. This tests jobs.
3.  Not `cable-test`. It crashed the switch, see below.
4.  A forced speed of this computer's own port on the second switch, with `--force-own-port`.
5.  `address set` and `password change` on the second switch, then a power cycle by the user instead of
    `flash save`.
6.  `restart` of the second switch.
7.  EEE off on a port of a Nest unit, if it is on at all. Spanning tree settings.

For each: store the settings, read `sw health`, and tell the user what will be interrupted. Put everything into a
script that runs detached (`setsid nohup`) with its output in a file, and that does not need the Internet. Use a copy
of the tool, so that building does not replace it. Have the script check for **the effect that the change is meant to
have**, and fall back by itself. Compare `sw settings diff` and `sw health` at the end, and save to flash only after it
has held for a day.

### What was tested on the real switches

**Reading** works on both switches (firmware v1.00.16, November 2026). Tiers 2 and 3 pass: the parsers, the model
check without a login, the way through the right adapter, sessions, snapshots, and a ping by the switch. That taught
the following, and the fake switch does what matters of it:

*   Refusals come with HTTP status 400, and 404 for what the switch does not have, with the reason in the body.
*   A second login does not end the first session, and a logout does not end others.
*   Two snapshots without a change are the same.
*   Counters of bytes have 64 bits, in `rx_64_octets`, whose name suggests something else. Those of frames may have 32.
*   There is no temperature sensor. The module in port 9 is a copper cable, which has no readings.
*   The switch uses the Ethernet address that it calls its own as its spanning tree address.
*   Ports have no switch for spanning tree of their own, although the page's simulator has one.
*   The counters of sent BPDUs are 0 for ports 4, 8 and 9, which do send some. Do not rely on them.
*   Ping by the switch once counted 6 answers to 4 requests. Other pings at the same time may be in it.

**Changing** harmless settings works on the second switch. Tier 4 passes: the contact, the description of a port, a
refused change that is rolled back, and a guarded change that is undone, with all settings compared from another
session. The backup and the seven-minute test of a session pass, too.

*   A refused change leaves its first part behind. The description was changed, although the same request had a speed
    that the port does not have (HTTP status 400, code 814). The tool put it back.
*   A session goes on for longer than its 300 seconds while it is used.
*   Two backups of the same flash differ in the header and in the time of `passwd_j`, and their files are the same. So
    `flash save --compare` compares the files.

**Tier 5**, on the second switch unless it says something else (30 November 2026):

*   EEE on and off at a port without a link. The jobs took a few seconds. 18 looks in three minutes found nothing wrong.
*   This computer's own port to 1 Gbps and back to `Auto`. The link was down for 3 seconds each time.
*   The counters of a port were cleared.
*   **`cable-test` of a port without a cable crashed the switch.** Its links went down 32 seconds later, and it restarted.
    The tool did not notice at that time. It does now, and wants `--i-know`. Do not try it on a switch that is in use.
*   `clock set`, on both switches: the session went on, and the uptime did not go along. `settings diff` showed
    `time.timezone_state`.
*   `flash save --compare`, on both switches: the contents changed, as they should. Nothing else happened.
*   `restart`: the switch answered again after 82 seconds, with the same settings. The clock was 76 s behind.

**Not tested:** links that are reset where devices are, frame sizes, spanning tree, power cycles, and changes of the
password and the address. On the first switch, only the clock was set and the settings were saved.

| Request | What is known |
| :--- | :--- |
| EEE | The same as the web page's and the earlier version's |
| Spanning tree of the switch | The web page's. The earlier version sent the same object, not always with all of its values |
| Spanning tree of ports | The web page always sends seven values. The earlier version sent the ones that change, like this one |
| Ports | The web page sends some of the values in two places. Which values the switch takes by themselves is not known |
| Address | The earlier version sent two more values to the same place. The web page uses that for DNS servers only |
| Password | The web page's. The earlier version's was another one |
| Clock | The web page's, for a time that is typed in and a zone that is chosen by hours and minutes |
| All others | The web page's |

That the switch leaves alone what a request does not have is an assumption. The tool checks it after each change, for
the area that it changed.

An earlier version of the tool changed spanning tree, edge ports and path costs, EEE, the address and the password.

After new firmware, run tiers 2 and 3 first. They answer these questions again, and print what they find:

*   Does `/static/js/module_name.js` tell the model without a login? If not, `--any-model` is needed.
*   Do all answers have the names that the web page's code expects? A value under another name is reported as not
    there, and tier 2 fails.
*   Which HTTP status do refusals have? The client understands any, if the body has a reason. A 401 without one is the
    end of a session, and a 403 without one means that the user may not do this. The web page does not look at the body
    of these two.
*   Does a second login end the first session, and does a logout end others?
*   Are the counters wider than 32 bits? At 10 Gbps, 32 bits are full after three seconds.
*   Are two snapshots without a change the same? What differs is a state that has to be left out.
*   Do two backups without a change have the same files? `flash save --compare` fails otherwise.
*   Is there a temperature sensor? Are there readings of the SFP+ modules?
*   Does the switch use the Ethernet address that it calls its own as its spanning tree address? `health` does not
    rely on it.

Not known yet: how long old settings are shown, whether
sessions survive a change of the address, and whether a password can be changed like the web page does it. How a wrong
password is answered should not be tried out. The tool treats an error code of 2600 to 2605 as certain, and everything
else as worth two more tries.

### Recovery

*   **Wrong settings, switch reachable:** `sw unfinished undo --yes` if a run was ended in the middle, or else
    `sw settings restore FILE --yes`.
*   **Settings undone, and still something wrong:** look at what the tool says. A port without its link needs a look at
    the cable, or `sw set ports.PORT enable=off --yes` and `on` again. Nest units that stay on their radio need a restart
    of the Nest network.
*   **Wrong settings, switch not reachable:** a power cycle brings back what is in the flash. Anybody who can pull the
    plug can do it. It does not help if the change was saved, by this tool or by the web page. Do not use the reset
    button for it: more than 5 seconds erase the switch.
*   **Password lost:** a power cycle, if the new one was not saved. Otherwise a factory reset (hold the reset button
    for more than 5 seconds) sets the password to `password` and the address to `192.168.10.200`. Both switches then
    have the same address, so keep choosing the adapter. EEE may be on again.
*   **"takes no logins":** wait for five minutes, and find out which program has a wrong password.
*   **"did not take the login":** wait for as long as it says. If it goes on, check the password, and use
    `--retry-password`.
*   **"another switch", or "is damaged":** look at the cables and addresses before using `--new-switch`.
*   **HTTPS was turned on in the switch:** that can turn HTTP off, which this tool needs. Use the web page at
    `https://`.
*   **After a factory reset:** change the password, then `sw settings restore` with a stored file, EEE off, and
    `sw flash save --yes --compare`. `sw settings diff` with the same file has to exit with 0 and show nothing but what
    the tool does not change. Then restart the Nest network.

## Working on This Crate

| File | Contents |
| :--- | :--- |
| `src/area.rs` | What can be read, and which settings can be changed, with their values and risks |
| `src/api.rs` | The only place that builds requests that do something, with a test of each body |
| `src/client.rs`, `src/route.rs` | HTTP, logins, sessions, jobs, and the way to the switch |
| `src/settings.rs` | Plans, changes, undoing, snapshots. Explains how the switch takes changes |
| `src/guard.rs` | Undoing changes that do harm |
| `src/flash.rs`, `src/archive.rs`, `src/store.rs` | Saving, comparing what is in the flash, and what runs remember |
| `src/actions.rs` | Tests, restarts, password, address |
| `src/clock.rs` | Reading and setting the clock |
| `src/status/`, `src/monitor.rs`, `src/health.rs` | Typed views of areas, changes over time, judgement |
| `src/config.rs` | `data/network.json` |
| `src/cli/` | The tool. `change.rs` has the commands that change something |

*   **A new area** needs a line in `src/area.rs`. `show` then works on it. Never add a `GET` that acts: the cable test,
    the backup, `/diagnostic/connection_diag`, `/immortal`.
*   **A new setting** needs a `Field` with a risk in `src/area.rs`, an arm in `Request::settings`, and a row in the
    test next to it. The risk also decides what happens if it changes without being asked for: more than `Inert` is
    undone. The kind decides how it is sent and compared: a text of digits stays a text. Send what the web page sends. The web page's code is the only documentation, see
    `docs/switch-analysis.md`.
*   **A new area with a list** may need a line in `ids` in `src/area.rs`, which names the values that tell the entries
    apart. Otherwise entries get lost in snapshots, or all of them seem to change when one is added.
*   **A new value** goes into the structure in `src/status/` whose area shows it. Missing values are `None`.
*   **A new rule** in `src/health.rs` should say what to do about it, and needs a row in the test of the rules. Do not
    call something good that the switch did not tell.
*   **A new command that changes something** has to check `--yes`, and to be listed in `Command::is_confirmed` and in
    `CHANGING` in `tests/cli.rs`.
*   **Never run a command that can change a switch just to see whether its arguments parse.** A test in `src/cli/mod.rs`
    has all documented commands.

Ideas: a time server (SNTP) in the local network, as the clock falls behind in restarts; mirroring, for captures of any
port; RMON counters, which count CRC errors and fragments; DHCP snooping's trusted ports; restoring settings onto a
replacement.

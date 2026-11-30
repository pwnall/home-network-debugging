# AT&T BGW320-500 Gateway

A library and a command-line tool that monitor and configure the AT&T Fiber gateway. The gateway has no
API, so they read its web pages and submit its web forms. Tested with the HUMAX unit, software version
6.40.4.

[`docs/gateway-analysis.md`](../../docs/gateway-analysis.md) has what is known about the gateway itself.

## Usage

The tool needs Rust 1.100.1. It reads `ip`, `access-code` and `default-access-code` under `gateway` in
`data/network.json`. All commands take `--json`, and then print one JSON document, or one per line for
`monitor`. Secrets such as Wi-Fi passwords are never printed.

```bash
alias gw='cargo run -q -p att-bgw320-config --'

# Monitoring. Most of it needs no access code.
gw status                              # the most important values
gw health                              # what is wrong, and what could be better
gw broadband; gw fiber; gw lan         # one area in full
gw devices; gw nat; gw logs --last 20; gw speed
gw monitor --every 60 --log data/gateway-monitor.jsonl
gw connection                          # when the gateway, IPv4, IPv6 and DNS go down and come back

# Tests by the gateway itself.
gw ping 8.8.8.8; gw trace 8.8.8.8; gw diagnose
gw speed-test --yes                    # fills the connection for about 20 seconds

# Any page, also those without a command of their own.
gw pages
gw show wconfig

# Settings.
gw settings get ippass                 # names, values and choices
gw settings save data/gateway-before.json
gw set ippass passmode=dhcps-fixed passmac=02:00:00:00:00:01 --dry-run
gw set dosprotect algsip=off
gw settings diff data/gateway-before.json
gw settings restore data/gateway-before.json --dry-run

# Lists and other forms, step by step: NAME=VALUE fills in a field, @NAME presses a button.
gw form services Service=game extMinPort=7000 extMaxPort=7000 intStartPort=7000 protocol=udp @Add

# Interruptions. These need --yes.
gw reset connection --yes
gw reset restart --yes
gw access-code check
```

`--yes` is needed for everything that interrupts the network, discards data, erases settings or opens the
gateway to others.

## Changing Settings Safely

`set` and `settings restore` do the following. The library does the same in `Gateway::apply`.

1.  **Check** names and values against the page's form. Nothing is sent if they are wrong, or if the
    settings already have the values.
2.  **Save** the form, pulldowns that unlock other fields first. Nothing is submitted twice.
3.  **Read back** the settings, after leaving the page. The gateway shows stale values otherwise.
4.  **Roll back** if the gateway refused the change, kept something else, or asks a question that the tool
    does not know. It can keep part of a refused change. The error says whether the old values are back. An
    answer that got lost is not an error if the settings turn out right.

Changes on pages that can cut the connection are also **guarded**, or all changes with `--guard`. The tool
watches the gateway, IPv4, IPv6 and DNS for a while (`--hold`), and puts the old settings back if one of
them fails for too long (`--grace`). Ctrl-C, SIGTERM and SIGHUP also put them back, as does the end of the
terminal. While the settings are put back, these have no effect.

`settings restore` goes on with other pages if one cannot be restored, and says so. It stops after a signal,
and when a page had to be undone.

*   The guard runs on this computer, and needs no Internet access. An AI agent that loses its own
    connection because of a change gets it back without help. Start such a change in the background, so
    that it outlives the agent's turn, and read its result later.
*   Changes to IP Passthrough and DHCP are watched for 12 minutes. Devices keep their old address until
    its lease ends, which takes 10 minutes for IP Passthrough.
*   Guarded changes and monitors have sessions of their own, so that other commands work in the meantime.
*   A guard cannot help if the gateway itself cannot be reached for 15 minutes, or if the tool is killed
    with SIGKILL. Use `settings restore` then, or see [Recovery](#recovery).

`form` has neither verification nor a guard. Prefer `set` where both work.

A rejected access code is remembered, and not tried again, so that nothing that runs on a schedule locks the
gateway. Use `--retry-code` once the code is right.

## Testing

| Tier | Command | What it does | When |
| :--- | :--- | :--- | :--- |
| 1 | `just check` | Unit tests, and the library and tool against a fake gateway | Every commit |
| 2 | `gw capture`, then `just check` | The parsers against pages captured from the real gateway | After the gateway's software changes, and after changes to parsers |
| 3 | `just gateway-test-read` | Reads every page, and has the gateway run a ping | After changes to the client |
| 4 | `just gateway-test-write` | Changes inert settings, and changes them back | After changes to how forms are submitted |
| 5 | By hand, see below | Interrupts the network | Rarely, and when the user expects it |

**The fake gateway** (`tests/support/mod.rs`) has the behaviors that were observed on the real one, odd ones
included: stale views, partly kept changes, few sessions. When the real gateway does something unexpected,
first teach it to the fake gateway so that a test fails, and then fix the library.

**Captured pages** go to `data/gateway-pages`, which is not in the repository, because they have passwords,
addresses and serial numbers. Never copy them into tests. Write short markup with the same structure
instead, with addresses from the documentation ranges (192.0.2.0/24, 2001:db8::/32) and locally
administered MAC addresses (02:...).

**Live write tests** follow these rules. New ones should as well.

*   Only touch what does nothing: a checkbox about a notification, a service definition that is not
    assigned to a device, syslog without a server.
*   Save a snapshot of all settings to `data/gateway-before-*.json` first, so that a failed test can be
    undone with `settings restore`. Do not overwrite the snapshot of a failed test. Lists are not restored.
*   Put the old value back before asserting or unwrapping anything.
*   Do not add to a list that has entries, as it may not be clear which one to remove.
*   Compare all settings with the snapshot at the end, from a new session. The session that made a change
    can show what it wants to see.
*   Use few sessions. The gateway has about 20, and they last for 10 to 15 minutes. Each write test takes
    one or two.

**Tier 5** is for restarts, resets, and changes that can cut the connection.

1.  Save the settings, and read `gw health`.
2.  Tell the user what will be interrupted and for how long. Check with `gw monitor` that the connection
    is quiet. A steady upload with little download is cameras. A call has both.
3.  Put everything into a script that runs detached (`setsid nohup`) with its output in a file, and that does
    not need the Internet. Run `gw connection` next to it. Use a copy of the tool, so that building does not
    replace it.
4.  Have the script check for **the effect that the change is meant to have**, and fall back by itself if it
    does not come about: `gw settings restore` with the file from step 1, and another restart. That the
    Internet works is not enough. A change to IP Passthrough once looked good, but the router had become
    private.
5.  Keep watching for 20 minutes. After a restart the gateway sets up its home side again, and what worked
    before that may not work after it.
6.  Compare `gw settings diff` and `gw health` with step 1.

### What was tested on the real gateway

All of tiers 3 and 4, `speed-test`, `access-code change`, and `access-code reset` (the printed code, without
the current one). Guarded changes of `dosprotect`, `ippass` and `dhcpserver` were kept, and one was undone after
SIGHUP. None interrupted the network by itself. `reset restart`.

Not tested: the other resets, changes on other pages that `set` guards, a guard on a connection that really
breaks, packet filter rules, port forwarding, Wi-Fi settings (the radios are off), IP allocation, MAC filters, remote
access. Uploading software is not possible on purpose.

### Recovery

*   **Wrong settings, gateway reachable:** `gw settings restore FILE`.
*   **Access code lost:** `gw access-code reset --yes` sets it to the printed one. Put it into `access-code`,
    and then `gw access-code change --yes < file` sets another one.
*   **"The code was changed, but could not be checked":** keep both codes, and try them with
    `gw --retry-code access-code check`.
*   **"All web sessions are in use":** wait for 10 to 15 minutes. Other tools that do not keep the session
    cookie cause this, such as `curl` in a loop.
*   **Gateway not reachable through the Nest router:** use a computer that is plugged into one of the
    gateway's Ethernet ports. The primary host is (`eth-gateway` in `data/network.json`).
*   **Factory reset** (holding the reset button): the code is the printed one, Wi-Fi is on, and IP
    Passthrough is off. The Nest router then still has Internet access, but behind a second NAT.
    `settings restore` brings back everything but lists and secrets.

## Working on This Crate

| File | Contents |
| :--- | :--- |
| `src/page.rs` | The list of pages, and what their buttons can do |
| `src/document.rs` | HTML to headings, tables, forms and messages |
| `src/form.rs` | Filling in forms like a browser |
| `src/client.rs`, `src/session.rs` | HTTP, logins, and the session that runs share |
| `src/settings.rs` | Changing settings, snapshots. Explains how the gateway's forms behave |
| `src/guard.rs` | Undoing changes that cut the connection |
| `src/actions.rs` | Tests, resets, access code, forms step by step |
| `src/status/`, `src/monitor.rs`, `src/health.rs` | Typed views of pages, changes over time, judgement |
| `src/cli/` | The tool |

*   **A new page** needs a line in `src/page.rs`. `show`, `set` and `form` then work on it. Give buttons
    that do more than save a risk in `button_risk`.
*   **A new value** goes into the structure in `src/status/` whose page shows it. Missing values are
    `None`, because the gateway leaves rows out.
*   **A new rule** in `src/health.rs` should say what to do about it.
*   **After AT&T updates the software**, `health` says so. Run tiers 2 and 3, and then change
    `TESTED_SOFTWARE`.

Do not follow links on the gateway's pages. `restarting.ha`, `crestart.ha`, `wrestart.ha` and `vrestart.ha`
restart things on a plain `GET`. The library only requests pages from its list, and where the gateway sends it
after a reset was pressed.

Ideas: typed commands for port forwarding and packet filters once somebody needs them, and long-term
statistics from the monitor's log.

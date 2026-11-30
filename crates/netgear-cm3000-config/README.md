# Netgear CM3000 Cable Modem

A library and a command-line tool that read and configure the previous ISP's Netgear Nighthawk CM3000 cable
modem. The modem has no API, so they read its web pages and submit its web forms.

**The modem is retired, and nothing here can be tested on it.** The tool was rewritten in November 2026 against
a fake modem. It sends the same forms as its first version, byte for byte, which was written in May 2026 while the
modem was in use. No record says which commands were ever run against it, nor that any change worked. The first
version's `set-lacp` cannot have worked: it crashed when it was run as documented, and a release build could only
send `off`. So this tool has never sent the form for `on`.

[`docs/modem-analysis.md`](../../docs/modem-analysis.md) has what is known about the modem itself.

## Usage

The tool needs Rust 1.100.1. It reads `ip`, `username` and `password` under `modem` in `data/network.json`. The
modem's address is always 192.168.100.1.

```bash
alias modem='cargo run -q -p netgear-cm3000-config --'

# Reading.
modem status
modem docsis
modem logs
modem show Login                       # does not log in
modem show RouterStatus > data/modem-RouterStatus.html    # any page as it is. Can have secrets

# Changes. All of them need --yes.
modem reboot --yes
modem factory-reset --yes              # erases all settings
modem set-frequency 525000000 --yes    # in Hz. Only values that the provider asks for
modem set-lacp on --yes                # port aggregation on LAN ports 1 and 2
modem set-password --yes < file        # 6 to 32 ASCII characters. Switches password recovery off
```

Run it in the top directory of the repository, and keep what it shows in `data/`, which git ignores. The repository
is public, and the pages have addresses and can have passwords.

| Exit status | Meaning |
| :--- | :--- |
| 0 | A page was read |
| 1 | That failed, or a change failed and was not sent |
| 2 | Wrong arguments |
| 3 | A change was sent, and the modem did not answer as expected, or the tool was stopped. It may have been made |
| 4 | A change was sent, and the modem answered. That does not mean that it was made |

With `--json`, all commands that read something print one JSON document. So do changes that were sent, with `sent`,
`confirmed` (always false), `http_status` and `error`, which is `null` for exit status 4. Other errors are text on
the standard error. An empty standard output with exit status 1 means that nothing was sent. If the tool was killed,
its standard error says whether it had started sending.

## What to Expect

*   **Changes are never confirmed**, so no exit status means success. The tool says "Sent, not confirmed" when the
    modem answers. No page is known to show whether a change was made. `pTrunking_nv` on the LACP page might, but its
    value may be part of a template that a script fills in.
*   **The modem's answers are not known.** If one has the login form, the words Login.htm, or a script with `alert(`,
    the tool says so, with exit status 3. Those are guesses at what a refusal looks like.
*   **Nothing is sent twice.** A change whose answer got lost, or is odd, may have been made or not. Right before a
    change is sent, the tool says so, with what to do if it is stopped. The answer can take a minute.
*   **Nothing is requested after `reboot` and `factory-reset`.** The manual warns that loading another page can
    corrupt the firmware. If the modem answers with a redirect, it is not followed. The first version did that.
*   **Nothing is sent to an unknown form.** The page has to have one form tag with the documented address. Otherwise
    the tool lists the forms that it found, and stops. The form's fields are not compared, as scripts can add some.
*   **The model is not checked.** Nothing that is known tells this modem apart from others with the same forms.
    Addresses outside of local networks are refused, and so are incomplete ones.
*   **One run at a time.** Runs with the same configuration file wait for each other, as each new page can make the
    form number and the cookie of another run invalid. Do not use the web pages meanwhile.
*   **A wrong password is noticed late.** How the modem answers one is not known, so the answer is not judged.
    The next page then lacks what it should have, and the tool says that the login is a possible reason. It logs
    in once per run, and does not try again.
*   **New passwords are ASCII**, without spaces at the ends. The manual has no rule, but others may not be the same
    when they are typed again, and then only a factory reset helps.
*   **Values are text.** There are too few samples to know how they vary. A page that has less than it should is
    an error. `null` and "the modem left this empty" mean what they say, except for `ofdm` and `ofdma`, which nobody
    has seen: `null` there means that they are not on the page, or a warning says why they cannot be read. More
    values than expected, and a time or address that does not look like one, are warnings. Values are found by
    their position only, so other changes of a page cannot be noticed.
*   **Plain HTTP only.** The password is sent in clear text, as by the modem's own pages. Proxies are not used,
    and redirects are only followed on the modem itself.
*   **Forced HTTPS locks this tool out**, so it has no command for that.
*   Pages are read as UTF-8. Other bytes become U+FFFD, and `show` says so. It shows error pages too, with exit
    status 1.

## What Is Known

| What | Evidence |
| :--- | :--- |
| One form tag (`SetPassword`), the value list, the rows of both channel tables, one log entry | Observed. Very likely captured in May 2026, as the values agree with the findings of that time. Shortened, partly filled with zeros. The MAC addresses in the tests are made up |
| Positions of the time and the uptime, columns of the channel tables | Observed. They fit the captured values |
| Pages, addresses of forms, names and values of fields, login, positions on the dashboard | Written down in `docs/modem-analysis.md`, without samples |
| Length of passwords, risks of `factory-reset` and `set-lacp` | The user manual |
| `pTrunking_nv` as the opposite of the new state, the fixed `timestamp_value`, the browser's `User-Agent`, the login that is accepted for its HTTP status | Guesses of the first version, kept because nothing better is known |
| `set-lacp on` | Never sent by the first version's tool, which could not do it |
| Answers to wrong passwords, expired sessions and changes; lockouts; number of sessions; columns of OFDM and OFDMA | Not known |

## Testing

`cargo test -p netgear-cm3000-config` runs everything there is, without a modem.

*   `tests/status.rs` reads the captured samples, and damaged ones.
*   `tests/modem.rs` runs the library against a fake modem. `requests_are_what_they_always_were` has all requests
    in full. Do not change its values without a modem to try them on.
*   `tests/cli.rs` runs the tool against the fake modem.
*   `tests/support/mod.rs` has the samples and the fake modem, which only does what is written down. Everything
    else is a knob, and several answers are tested. When something becomes known, replace the knob.

**Nothing was tested on hardware.** If the modem, or one like it, is used again, go from harmless to risky:

1.  **Read.** Start with `show Login`, which sends no password. Then `show` each page into `data/`, and compare
    `status`, `docsis` and `logs` with the web pages. Check that each form is there.
2.  **Learn the answers** to one wrong password and to an expired session, in a browser. Its developer tools have
    all requests and answers (Network, "Preserve log"), which this tool does not keep. Delete the modem's cookies to
    end the session. Write the answers down in `docs/modem-analysis.md`, and teach them to the fake modem.
3.  **Change things by hand**, with the user present and a computer with a static address (192.168.100.2 to
    192.168.100.254) on LAN port 1. First make the change in the browser, and compare what it sends and how the
    modem answers with `requests_are_what_they_always_were`. Start with `set-lacp on`, and back. It is
    not inert: LAN port 2 can stop passing traffic, and setting what is already set is not known to do nothing.
    Its fields are guesses in part, and `on` was never sent before.
    Then `set-password` (keep both passwords), `reboot`, and `set-frequency` only with a value from the provider.
4.  **`factory-reset` last**, and only if it is wanted.

## Recovery

*   **Password lost:** hold the reset button on the modem's back until it restarts, which erases all settings.
    The password is then the one on the label.
*   **LAN port 2 is dead:** use LAN port 1, and `set-lacp off`.
*   **Forced HTTPS is on:** use a browser.
*   **`factory-reset` was sent:** leave the modem alone for some minutes, and its power on. The manual warns that
    its firmware can get corrupted.

## Working on This Crate

| File | Contents |
| :--- | :--- |
| `src/page.rs`, `src/form.rs` | The pages, and finding their forms |
| `src/script.rs` | Finding values in their scripts, and skipping comments |
| `src/client.rs` | HTTP, login, reading pages, submitting forms |
| `src/action.rs` | The changes, with their forms' fields |
| `src/status.rs` | Typed views of pages |
| `src/main.rs`, `src/print.rs` | The tool |

Without a modem, more features are guesses. Verification, rollback and monitoring, as in `att-bgw320-config`, only
make sense once they can be tried. `docs/modem-analysis.md` also has the fields for forced HTTPS, password recovery,
and refreshing and clearing the log.

# Gateway Analysis: AT&T Fiber BGW320-500

Observed on software version 6.40.4, November 2026. Use
[`crates/att-bgw320-config`](../crates/att-bgw320-config/README.md) to read and change the gateway.

## Pages

Pages are server-rendered HTML tables and forms under `/cgi-bin/<name>.ha`. There is no JSON API, and no
script that loads data. `att-bgw320-config pages` lists all 41 known pages, and `show` prints any of them.
Most have a place in the menus. `wconfig` (advanced Wi-Fi options) and the `*diag` pages are only linked from
other pages.

These can be read without the access code: `home`, `sysinfo`, `devices`, `broadbandstatistics`, `fiberstat`,
`lanstatistics`, `voice`, `voicestat`, `firewall`, `logs`, `diag` and its details, and `sitemap`.

**Pitfall:** `crestart.ha`, `wrestart.ha` and `vrestart.ha` restart the Internet connection, Wi-Fi and voice
lines. The status page's Wi-Fi buttons open `wrestart.ha` with a plain `GET`. Do not crawl links.

## Sessions

*   Every answer to a request without a session cookie (`SessionID`) starts a session, also on pages that
    need no login.
*   There is room for about 20 sessions. It ran out after about 21 had been started in 10 minutes. Protected pages then say "all
    web server sessions are in use". Open pages and existing sessions still work.
*   A session ends when it is not used. It lasted 10 minutes, and was gone after 15. No way to log out was
    found.
*   A login belongs to its session. Other clients, also on the same computer, still get the login page.
*   The gateway once dropped a connection. Trying again worked.

## Logging In

1.  Request a protected page twice. The first answer only sets the cookie. The second has the login form,
    with a `nonce`.
2.  `POST` to `/cgi-bin/login.ha` with the fields `nonce`, `password` (one `*` per character of the code),
    `hashpassword` (hex MD5 of the code followed by the nonce) and `Continue=Continue`.
3.  Success is a redirect (302) to the protected page. Failure is a redirect to `login.ha`.

Try a code once. It is not known whether the gateway locks out repeated failures.

**A forgotten code** can be set back to the printed one. Without a login, `routerpasswd.ha?999` has a form
with the fields `defpassword` and `hashdefpassword`, which work like those of the login form, and the button
`DefContinue`. The printed code becomes the current one at once, and the session has to log in with it.

**Changing the code** sends the old and the new one as plain text. Codes are 8 to 32 characters.

## Forms

Every form has a `nonce` from the same page view. A `POST` is answered with a redirect, and the page that it
leads to has the outcome in a box (`error-message`). Failures have an icon in it.

*   **Pulldowns** with `onchange` submit the form without a button. This only stages the change. The page
    then shows fields that depend on the pulldown. Staged changes belong to the session. Other sessions do
    not see them, and they are gone when the session requests another page.
*   **Save** stores the form. The message is "Changes saved".
*   **A refused Save can store part of the form.** Turning syslog on without a server address is refused
    ("() is an invalid IP address."), but syslog stays on.
*   **Cancel** sends the browser to an earlier page. It does not take back what is stored.
*   **Stale views:** a session that keeps requesting one page sees it as it was the first time, also after
    somebody else changed it. Requesting another page in between refreshes it.
*   Fields that do not apply are `disabled`, and browsers do not submit them.
*   Some pages open a form inside a table. Parsers must attach the controls after it to the form, as
    browsers do.
*   Wi-Fi passwords are plain text, and the printed one is in a label. `remoteaccess` proposes another
    random port each time.

## Actions

*   **Ping, traceroute** (`diag`): the page reloads itself every 2 seconds (`<meta http-equiv="refresh">`)
    until the output is in its text area. NSLookup never gave any output. "IPv6" as the preferred protocol
    was ignored for names.
*   **Full diagnostics** take about 2 seconds. Details are on `etherdiag`, `authdiag`, `ipdiag` and `dnsdiag`.
*   **Speed test** (`speed`): takes 27 seconds. The page also had results from 4 to 9 days apart, which
    AT&T may have started.

## Values

*   `broadbandstatistics` counters are 64 bits, and include IPv6 despite their heading. Byte counters of the
    LAN ports on `lanstatistics` are 32 bits, so they wrap around every 34 seconds at 1 Gbps.
*   `fiberstat` gives power in tenths of a dBm. The supply voltage is cut off to whole volts.
*   `nattable` lists connections that are only routed as well, so it is also full of IPv6 and passthrough
    traffic. There is room for 32767.
*   `devices` guesses names. It took the Nest router for a phone.
*   `lanstatistics` and `home` take the gateway more than 3 seconds.

## State in November 2026

*   Internet: 1296 Mbps down and 1290 Mbps up, with 25 and 15 ms of latency under load. A ping to 8.8.8.8
    from the gateway takes 8 ms. So AT&T's side adds little delay when it is full.
*   The Nest router's port links at 1 Gbps, which is less than the Internet connection. 0.008% of the
    packets to it were dropped, and no other counter shows errors. Port 1 can do 5 Gbps, but the Nest
    cannot.
*   Received light is -24.0 dBm. Warnings start at -28.5 dBm.
*   IP Passthrough is in `dhcps-fcfs` mode: the first device that asks gets the public address. Nothing else
    is plugged into the gateway, so this works, but `dhcps-fixed` with the router's MAC address would be
    safer. Not changed, as a mistake interrupts the Internet connection.
*   SIP ALG, ESP ALG and Reflexive ACL are off, packet filters are off, and both radios are off. This is
    good for a gateway in front of a router.
*   The log only has `Policy (filtersets, etc.)` entries: ICMPv6, and UDP from the home to private
    addresses that do not exist there. Their effect on call quality has not been assessed.

## Not Studied

Lockouts after wrong codes, resets, packet filter rules, port forwarding, IP allocation, public subnets,
remote access, and everything about Wi-Fi.

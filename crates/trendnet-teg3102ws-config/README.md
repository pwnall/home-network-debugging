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

# Firmware. Never tried on a real switch. Read the section about it first.
sw firmware check fw.zip --sha1 0000          # needs no switch
sw -s switch2 firmware status
sw -s switch2 firmware install fw.zip --sha1 0000 --dry-run
sw -s switch2 firmware install fw.zip --sha1 0000 --yes --i-know
sw -s switch2 firmware activate 2 --yes --i-know
sw -s switch2 restart --yes
sw -s switch2 firmware verify; sw -s switch2 firmware watch
sw -s switch2 firmware trust 1 --dry-run       # only where the tool asks for it

# Tests by the switch itself.
sw ping 192.168.10.2; sw trace 192.168.10.2
sw cable-test 3 --yes --i-know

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
one. `mac` in the configuration is optional. Without it, the tool remembers the address in this user's state directory.
With it, the address also protects other accounts and computers, which do not have that, but it has to be changed when a
switch is replaced. If the file in the state directory is damaged, nothing is changed until somebody looks at it.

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

**Not possible with this tool on purpose:** a factory reset, uploads of configurations, writing both firmware
partitions or the one that runs, older firmware, boot loaders, TFTP, turning DHCP snooping on, and changes of VLANs,
trunks, HTTP and HTTPS. `{"factoryReset": true}` is one word away from a restart, and erases the switch. The word is a
constant, and everything that is sent is checked for it. Of the requests about firmware, exactly the ones that are
needed can be sent, with exactly the values that are needed, and nothing near them.

`settings restore` refuses settings of another switch, and leaves SSH and Telnet alone unless `--area cli` is
given. It goes on with other areas if one cannot be restored, and says so. It stops after a signal, and when an area
had to be undone. An area that the switch does not have now cannot be compared, such as the ports of spanning tree while
it is off. It is looked at again once the rest is restored. If it is still not there, the command fails.

If a change also changes something else that can do harm, and that belongs together, name both: `set ports.3
linkSpeedConf=1G flowControl=off`.

A rejected password is remembered, and not tried again until `--retry-password`, as five wrong tries lock all
logins for five minutes. The memory is in `~/.local/state/trendnet-teg3102ws-config`, together with the Ethernet
address, the last settings that were saved to flash, and what was changed since. What was done to firmware is in a file
for each Ethernet address.

### Flash

Nobody can read the contents of the flash as settings. `flash status` shows what this tool changed since it saved
last, and how the settings differ from what it saved. Others can save, too.

After a start with other firmware, `flash save` refuses to work until `firmware verify` found all to be good:
settings that got lost would be the saved ones then. `--unverified` insists.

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

## Firmware

**None of this was tried on a real switch.** It is from the code of the web page, and from reading TRENDnet's file, and
the fake switch only confirms what was read. Both switches run v1.00.16 and have it in both partitions, which is the
newest there is (November 2026). So there is nothing to install now, and TRENDnet advises against installing anything
that does not help with a problem that one has. This is for the next version.

A switch that does not come back needs somebody to walk to it, or to send it in. Nobody here knows whether it starts
from the other partition by itself. So this refuses to work rather too often. If it refuses without need, find out why,
change the code, and test that. **Do not get around it with the web page or with other tools.** The web page suggests
to overwrite the partition that runs, as does TRENDnet's description, and takes some failures for successes.

### What It Does

*   `firmware check FILE` looks at TRENDnet's .zip file, or at the .imag file in it. It needs no switch. It finds
    damage, other models and hardware, boot loaders, what version 1.00.16 does not have, scripts that are not the ones
    of 1.00.16, and files that are too large, or too small to have a kernel. `--sha1` compares the .zip with what
    TRENDnet publishes. `--with-switch` compares the versions, and only reads.
*   `firmware status` shows what runs, what is in both partitions, what this tool did, and why nothing can be installed
    now, if that is so. If a restart could be the last one, it says that first, and does not advise any. It only reads.
*   `firmware install FILE` writes the partition that does not run. Without both `--yes` and `--i-know`, it only shows
    what it would do. It neither restarts the switch, nor chooses the partition for the next start.
*   `firmware activate 1` or `2` chooses the partition for the next start, and reads that back. It does not restart.
*   `firmware verify` looks after a restart whether all is good: what runs, whether the settings are the saved ones,
    what `health` says, and the log. It only reads, and remembers it if all is good.
*   `firmware watch` waits for the end of a write whose run was ended, as with SIGKILL, or of one by somebody else, if
    the switch says that one goes on. It only reads.
*   `firmware trust 1` or `2` takes your word for it that the active partition starts, where the tool cannot know. It
    sends nothing. See below.

Commands that write need `-s`, also for the first switch, and so do `verify`, `watch` and `trust`. What they print to go
on with has it as well. `restart --yes` without it is refused if another switch has firmware that waits for a start, or
if it is not known whether it has.

**A file** has to be TRENDnet's .zip, with `--sha1`. Files for other models of the family look the same inside, and list
this model as well, and the switch does not refuse them. So the names, which have to be in the forms that TRENDnet used,
the release history in the .zip, and its hardware version count. If a script changed, that is a problem until somebody
read all of it: the switch runs the scripts as root, and no tool can tell what they do. Unpack the .zip, look with `tail
-c +65 FILE.imag | tar -xO image/NAME` (never run any of it), and compare it with that of the version that runs. Then
name its SHA-256 with `--accept`. The same goes for a list with models that 1.00.16's does not have, and for another
version of the boot loader that goes with the file. Not to be accepted are: damage, also such that other programs would
find something else in the .zip, a file that is not for this model or hardware, boot loaders under any name, in the .zip
or in the file in it, lines of scripts that are about the boot loader and not under the conditions that 1.00.16 has for
them, anything but text next to the kernel, and older versions. If a good file has such things one day, the code has to
be changed, with care. What else is in the .zip is told, as it may be a notice. `--same-version` is for trying this out.

**The partition** is the one that is neither active nor running. The switch only tells which one is active, which is
probably the one for the next start. Somebody may have chosen that one on the web page since the last start. And if the
switch cannot start from it, it may run the other one. So it has to be shown which one runs, or nothing is installed:

*   **This tool made the last start,** and the same partition was active before and after it, and still is. Otherwise,
    `restart --yes`. A power cut, a restart from the web page, and a clock that jumped since then end that. So does a
    long time in which nobody used the tool, as clocks drift apart by more than a restart takes.
*   **It really started from there.** If the version that runs is only in that partition, and `firmware verify`
    found all to be good, that is certain. If both have that version, as now, it is not: a switch that fell back
    looks the same. Then it has to be the trusted one: the one that was active when this tool first restarted the
    switch, if it did nothing to its firmware before, or the one that was known to run when this tool last installed
    something, or from which a version that only this one had ran since. Any other one has to be given up first:
    `firmware activate` the trusted one, and `restart --yes`.
*   **Nothing was written or chosen since,** whoever did it, as far as can be seen. The end of somebody else's write
    is all that there is to see of it: if the switch tells of one, or of one that goes on, no partition is trusted
    any more.

**Where the tool cannot know, a person can say so:** after somebody else wrote firmware, after a first choice that
came before any restart by this tool, after a start that nothing shows (see [If Something Goes
Wrong](#if-something-goes-wrong)), and if its memory is damaged. `firmware trust 1 --yes --i-know` takes the active
partition, whose version has to run, for one that starts. It is refused while the switch may not have restarted
since the last write or choice, and if the other one is known to start, which can be chosen then. After that, it needs a
`restart --yes` like any other. **If the partition does not start
after all, the next installation can overwrite the only one that does.** Do not use it to get around a refusal.

A partition that was to start, and did not, as the version of the other one ran then, is neither chosen nor started
again before it was written again.

What is remembered about that is in a file for each Ethernet address, `firmware.ADDRESS.json`. It stays after
`--new-switch`, and when switches are called something else or change places. It is not known what else the boot loader
does, nor whether the partition that was active at first was the one that ran. Somebody who chose it on the web page
before this tool was ever used, and whose choice does not start, cannot be told from that. Nor can a write by somebody
else after which the switch restarted before this tool looked, or which ended after one of this tool, if the partitions
show the same then.

**Before anything is sent**, all settings have to be saved to flash, by this tool, as only these survive the restart.
Nothing may be unfinished, the switch has to be up for an hour, and the image that is to be overwritten has to have had
three days in which the other one ran, if they differ. No upload and no upgrade may be going on, nor the end of an
earlier one still be there. The way has to be a cable. The other switch must not have got firmware within the last two
days, and it has to be found to be good with it twice: after its start, and when it was up for two days. That is looked
at again directly before the write. Only one run installs firmware at a time, whichever switch it is for. Then the flash
and the settings are stored in `data/firmware-backup/`, or in `--backup`. The flash has the password.

**Then**, however long that took, the switch has to be as it was, and nobody may have begun to upload or write: an
upload deletes the file that somebody else's write reads, which is worse than no firmware at all. If somebody did,
nothing is sent. Otherwise, the file is uploaded, checked by the switch, and its version compared, and the switch
has to be as it was once more. If anything goes wrong until here, or on Ctrl-C, the switch is told to forget the
file, and nothing was written. `--upload-only` stops here in any case, and fails if the switch may still have the
file. The switch holds the file for 12 seconds. The last thing before the write is to look whether that is so, also
after this computer slept, and whether somebody said to stop. Nothing that could take long comes between this and
the request.

**From the moment when the switch is told to write**, Ctrl-C, SIGTERM and SIGHUP have no effect, and the tool says
so. The request is sent once. A lost answer is not a failure. The end only counts if the switch says several times
in a row, and in both ways, that it is done, and not within 20 seconds. After 45 minutes, the end is called not
known. What is being written is noted before, so that until the end is known, no other run of the tool changes,
saves or restarts anything, also if this one was killed. No clock ends that by itself: a restart only counts if the
uptime fits to this computer's clock, and shows another time of the start by the switch's own clock. Then both
partitions are read again: the one has to show the version, size and time of the file, the other one what it had,
and the switch has to say which one the next start is from. If it chose the new partition by itself, that is told,
with exit code 1.

**`restart`, `cable-test`, `flash save` and `firmware activate`** refuse to work while the switch says anything else
than that nothing goes on, or how that ended. That it is finished does not count, as that stays so until the next
start, whoever writes then. Nor do they work while it is too busy to tell. What it says can be left over, for
example from a download that was given up. `firmware watch` finds that out: if the switch says the same for 45
minutes without a break, nothing can be going on, and this does not stop these commands any more, until it says
something else or restarts. `health` reports all of this, and a write by somebody else.

Firmware that does not know these questions can be left again: nothing can be installed then, but `firmware
activate` and `restart` work. `verify` says whether there is a way back, and all is not good without one, unless the
other partition has nothing.

**What the switch shows proves little.** It is from the file that was uploaded, or from the first 100 bytes of the
partition. The switch says success whatever was written. Only a start tells, and that is why the other partition must
stay as it is until the new one has run for days.

### The Safe Order for Two Switches

1.  **Is it worth it?** Read the release notes in the .zip. Take the file and its SHA-1 from TRENDnet's support page,
    and `firmware check` it. Also keep the .zip of the version that runs, as no image can be read back from the switch.
2.  **Prepare.** Close all pages of both switches' web interface. A page with an uploaded file writes it by itself
    after ten seconds, into the active partition. Stop `monitor`, and anything else that talks to the switches. No
    cable tests. Keep this computer from sleeping, and work over the cable. Have the passwords, this file, and somebody
    who can walk to the switch. Run everything detached (`setsid nohup`), with a copy of the tool, as for tier 5: a
    restart of either switch can cut off an AI agent.
3.  **The second switch first.** All commands with `-s switch2`. `flash save --yes --compare`, `settings save`,
    `health`, `firmware status`. Both partitions have the same version now, so the tool has to see a start first:
    `restart --yes` when an outage is no problem. That also shows that the saved settings survive one. Wait for an hour,
    and `firmware verify`. Then `firmware install --dry-run`, `--upload-only`, and in earnest.
4.  **Start it** when an outage is no problem: `firmware activate 2`, `flash status`, `restart --yes`, and `firmware
    verify`, still with `-s switch2`. The first start can take longer than others. `flash save` is refused before
    `verify` says that all is good. Change nothing on the web page, which saves by itself: both partitions use the same
    settings.
5.  **Wait for days.** At least two, with a look at `health` and `logs`, and then `-s switch2 firmware verify` again. The
    tool insists on that. Run tiers 2 and 3 of the tests again, see below.
6.  **The first switch** in the same way, with `-s switch`. All Nest units are at it, and it has to be the root of
    spanning tree. While it restarts, the second one is. Before that, pull all cables of Nest units but one, or be ready
    to: if it came up with the settings of the factory, spanning tree would be **off**, and the mesh a loop. Restart the
    Nest network afterwards.
7.  **Leave the old image where it is.** The next version goes there. Do not write the second partition "to have it in
    both".

Both switches are never updated at the same time, nor on the same day. The tool insists on that for all runs of one
user. Other users and computers do not know about each other.

### If Something Goes Wrong

Name the switch with `-s` in all of these commands.

*   **"no firmware was written":** nothing was. If the switch may still have the file, a restart clears that. If
    `restart` refuses, as the switch says that it is writing: `firmware watch` first.
*   **"SOMEBODY ELSE IS WRITING FIRMWARE", or "the switch says that it is writing firmware":** do not restart the
    switch, and do not pull its plug. `firmware watch` waits for the end, or finds out that there is none, which
    takes 45 minutes. Find out who it was. After its end, `firmware status` says what can be done.
*   **"firmware may be being written":** do not touch the switch, and do not pull its plug. `firmware watch`. If
    there is no end for two hours, there will be none: pull the plug, wait for ten minutes, and look at `firmware
    status`. The tool notices the restart by the uptime, and by the switch's clock, and allows changes again. The
    partition that was written is not good then. If the tool does not notice it, as the clock happened to go on from
    where it was at the last start: `firmware trust` the active one.
*   **"PARTITION 1 CHANGED, WHICH WAS NOT TO BE WRITTEN"** (or 2), or "neither is known to start": do not restart
    the switch, and do not pull its plug. Neither partition is known to start. What runs, runs from the memory, and
    may be all that is left. The tool refuses to restart it, or to choose a partition, as long as it knows of no
    start since then. Keep it running, and ask TRENDnet, or somebody who knows more. Writing both again with the web
    page may be the only way, and the one who does it has to know that it may be the end. If the switch was
    restarted nevertheless, and runs, and the tool does not notice that: `firmware trust` the active one, and
    `restart --yes`.
*   **"somebody else wrote firmware, and that did not end well":** the next start may be from the partition that it
    was about. Find out who it was, and which one. Have it written again, or choose the other one. Only then, `restart
    --yes` works.
*   **"somebody else wrote firmware":** with the web page, or another account or computer. `restart --yes` when an
    outage is no problem, or if it did restart already, and `firmware verify`. If the new version is only in the
    partition that is active, that shows which one runs, and all is as after an installation by this tool. If both
    have it, it cannot be shown. Do not install anything, or `firmware trust` the active one if you know that it was
    started and runs.
*   **The file "is damaged, so it is not known what was done to the firmware":** there may have been an open write
    in it. Wait for two hours after the last installation, look at what the switch says (`show firmware`, the web
    page), and `firmware trust` the active partition. That replaces the file.
*   **The partition is not good** (any other end than good): the switch still starts from the other one, unless the
    tool says that the choice moved. Then `firmware activate` the other one first, before anything restarts. Then
    `restart --yes`, wait for an hour, `firmware verify`, and write it again.
*   **"IT IS NOT KNOWN WHICH PARTITION THE NEXT START IS FROM":** do not restart the switch. `firmware status` until it
    tells, then as above. If it goes on not telling, `firmware activate` cannot be used either, and only the web page is
    left.
*   **It comes up with other settings:** `firmware verify` shows the differences. Save nothing. Go back to the other
    partition, or `settings restore` with the file from before, look at `settings diff`, and then `flash save --yes
    --unverified`, which puts them into the flash. `firmware verify` again. It may have the address and the password of
    the factory, see [Recovery](#recovery).
*   **`verify` says that it is not known which partition runs:** both have the same version, and the tool was told to
    start the one that is not known to. It may have fallen back. Nothing can be installed then. Choose the other one
    again, and restart.
*   **"which was to start before, with the same contents, and did not":** the switch took the other partition. Go on
    with that one (`firmware activate`, `restart --yes`, `firmware verify`), or write the bad one again.
*   **It comes up and is bad:** `firmware activate` the other one, `restart --yes`, `firmware verify`. If the tool
    cannot log in any more, the web page can do the same (Tools, Firmware, Dual Image), and it may be at `https://`.
*   **It does not come up.** Wait for 15 minutes: the power LED blinks while it starts. Look for its Ethernet address
    at its address and at `192.168.10.200`, through its own adapter. Pull the plug once, for ten seconds. Then press
    the reset button for 1 to 3 seconds, which restarts. As a last resort, press it for more than 5 seconds. That
    erases the settings, and is not known to choose the other partition. The switch has no console port outside. Then
    it has to be sent in. The network goes on with the cables in the other switch, and that is why only one of them
    gets firmware at a time.

There is more about the format, the requests and the traps in `docs/switch-analysis.md`.

## Testing

| Tier | Command | What it does | When |
| :--- | :--- | :--- | :--- |
| 1 | `just check` | Unit tests, and the library and tool against a fake switch | Every commit |
| 2 | `sw capture -s switch -s switch2`, then `just check` | The parsers against answers of the real switches | After new firmware, and after changes to parsers |
| 2 | TRENDnet's .zip in `data/switch-firmware`, then `just check` | `firmware check` against the real file of 1.00.16 | After changes to it |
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

**Firmware** was not tried at all. What could be, on the second switch, from harmless to risky, and one step a day:

1.  `firmware status` of both switches (tier 3 does that as well). It asks two things that were not asked before:
    whether an upload or a write is going on. If the answers are not the expected ones, nothing can be installed, and
    the fake switch has to learn them.
2.  `firmware check` of the file, also `--with-switch --same-version`.
3.  `firmware install --upload-only --same-version` with the version that runs. The switch gets the file into its
    memory, unpacks it and forgets it. Nothing is written. Learn how long it takes, what the switch calls the version,
    what it says about uploads and about upgrades before and afterwards, how the memory is (`system`), and whether it is
    clean 20 seconds later. A text about upgrades that stays (`Firmware Check`) is in the way of `restart` until
    `firmware watch` waited for 45 minutes. While the file is there, it is in the way of any installation.
4.  `firmware install --same-version` into the partition that does not run. This erases and writes 20 MB of flash.
    Learn what the switch says while it writes and at the end, when it answers, how long it takes, whether it goes on
    forwarding frames, and whether the choice moves. Both partitions have the same version, so that the start is the
    only proof.
5.  `firmware activate 2`, `restart --yes`, `firmware verify`: the first start from partition 2, which was never
    seen to start. Learn how long it takes, whether the settings are there, and whether the switch forgot the end of
    the write (`firmware status`): if not, the tool takes it for somebody else's. Both have the same version, so
    that a switch that falls back to partition 1 looks the same: this shows that it comes up, and not that partition
    2 is good. Then go back in the same way. Nothing can be installed before that.
6.  The new version, when there is one. Its start from partition 2 shows itself.

Steps 4 to 6 can end with a switch that has to be sent in. Nothing is gained by them without a new version, other than
knowing. Ask the user each time.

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
*   `restart`: the switch answered again after 82 seconds, with the same settings. The clock was 76 s behind. When this was
    done again four hours later, it was four hours behind: it goes back to when the settings were last saved to flash.

**Not tested:** links that are reset where devices are, frame sizes, spanning tree, power cycles, changes of the password
and the address, and **everything that writes or chooses firmware**. On the first switch, only the clock was set and the
settings were saved.

| Request | What is known |
| :--- | :--- |
| EEE | The same as the web page's and the earlier version's |
| Spanning tree of the switch | The web page's. The earlier version sent the same object, not always with all of its values |
| Spanning tree of ports | The web page always sends seven values. The earlier version sent the ones that change, like this one |
| Ports | The web page sends some of the values in two places. Which values the switch takes by themselves is not known |
| Address | The earlier version sent two more values to the same place. The web page uses that for DNS servers only |
| Password | The web page's. The earlier version's was another one |
| Clock | The web page's, for a time that is typed in and a zone that is chosen by hours and minutes |
| Firmware | The web page's, but for the partition, which the page suggests to be the active one, and for JSON being called that. The file has another name |
| All others | The web page's |

That the switch leaves alone what a request does not have is an assumption. The tool checks it after each change, for
the area that it changed.

An earlier version of the tool changed spanning tree, edge ports and path costs, EEE, the address and the password.

After new firmware, keep copies of `data/switch-answers` and `data/switch-ui` before they are captured again, as they
are the only ones of the old version. Then run tiers 2 and 3 first. They answer these questions again, and print what
they find:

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
    the cable, or `sw set ports.PORT enable=off --yes` and `on` again. Nest units that stay on their radio need a
    restart of the Nest network.
*   **Wrong settings, switch not reachable:** a power cycle brings back what is in the flash. Anybody who can pull the
    plug can do it. It does not help if the change was saved, by this tool or by the web page. Do not use the reset
    button for it: more than 5 seconds erase the switch.
*   **Password lost:** a power cycle, if the new one was not saved. Otherwise a factory reset (hold the reset button
    for more than 5 seconds) sets the password to `password` and the address to `192.168.10.200`. Both switches then
    have the same address, so keep choosing the adapter. EEE may be on again.
*   **"takes no logins":** wait for five minutes, and find out which program has a wrong password.
*   **"did not take the login":** wait for as long as it says. If it goes on, check the password, and use
    `--retry-password`.
*   **"another switch", or "is damaged, so it is not known which switch this has to be":** look at the cables and
    addresses before using `--new-switch`.
*   **HTTPS was turned on in the switch:** that can turn HTTP off, which this tool needs. Use the web page at
    `https://`.
*   **After new firmware:** see [If Something Goes Wrong](#if-something-goes-wrong).
*   **After a factory reset:** spanning tree is off in this model's factory settings (from reading the firmware), so do
    not connect more than one Nest unit until it is on. Change the password, then `sw settings restore` with a stored
    file, EEE off, and `sw flash save --yes --compare`. `sw settings diff` with the same file has to exit with 0 and
    show nothing but what the tool does not change. Then restart the Nest network.

## Working on This Crate

| File | Contents |
| :--- | :--- |
| `src/area.rs` | What can be read, and which settings can be changed, with their values and risks |
| `src/api.rs` | The only place that builds requests that do something, with a test of each body |
| `src/client.rs`, `src/route.rs` | HTTP, logins, sessions, jobs, and the way to the switch |
| `src/settings.rs` | Plans, changes, undoing, snapshots. Explains how the switch takes changes |
| `src/guard.rs` | Undoing changes that do harm |
| `src/flash.rs`, `src/archive.rs`, `src/tar.rs`, `src/store.rs` | Saving, comparing what is in the flash, and what runs remember |
| `src/actions.rs` | Tests, restarts, password, address |
| `src/clock.rs` | Reading and setting the clock |
| `src/age.rs` | How long ago something was, also if this computer slept |
| `src/firmware/` | Firmware. `image.rs` explains the format of files, `state.rs` has what speaks against an installation, `install.rs` the installation, `follow.rs` what counts as its end |
| `src/status/`, `src/monitor.rs`, `src/health.rs` | Typed views of areas, changes over time, judgement |
| `src/config.rs` | `data/network.json` |
| `src/cli/` | The tool. `change.rs` and `firmware.rs` have the commands that change something |

*   **A new area** needs a line in `src/area.rs`. `show` then works on it. Never add a `GET` that acts: the cable test,
    the backup, `/diagnostic/connection_diag`, `/immortal`.
*   **A new setting** needs a `Field` with a risk in `src/area.rs`, an arm in `Request::settings`, and a row in the
    test next to it. The risk also decides what happens if it changes without being asked for: more than `Inert` is
    undone. The kind decides how it is sent and compared: a text of digits stays a text. Send what the web page sends.
    The web page's code is the only documentation, see `docs/switch-analysis.md`.
*   **A new area with a list** may need a line in `ids` in `src/area.rs`, which names the values that tell the entries
    apart. Otherwise entries get lost in snapshots, or all of them seem to change when one is added.
*   **A new value** goes into the structure in `src/status/` whose area shows it. Missing values are `None`.
*   **A new rule** in `src/health.rs` should say what to do about it, and needs a row in the test of the rules. Do not
    call something good that the switch did not tell.
*   **A new version of the firmware** needs a look at what `firmware check` says about its file, and `KNOWN_FIRMWARE` in
    `src/health.rs`. Once it has run for long, its scripts can take the place of those in `src/firmware/image.rs`: their
    SHA-256, and those of their blocks about the boot loader, never their text, as TRENDnet's files are copyrighted.
*   **Nothing about firmware may rely on one clock.** The uptime may go along with the switch's clock, and this
    computer's can be wrong, or stand still while it sleeps. `Moment` in `src/firmware/memory.rs` has what counts as a
    restart, and what as none, and `Event` what is remembered since when.
*   **Whoever asks whether firmware is being written uses `Switch::look_at_firmware`,** which also notes what others
    did. What it says once may be gone with the next start.
*   **A text that advises a restart** must not be shown while `FirmwareStatus::danger` says something.
*   **A new command that changes something** has to check `--yes`, and to be listed in `Command::is_confirmed` and in
    `CHANGING` in `tests/cli.rs`.
*   **Never run a command that can change a switch just to see whether its arguments parse.** A test in `src/cli/mod.rs`
    has all documented commands.

Ideas: a time server (SNTP) in the local network, as the clock is wrong after restarts; mirroring, for captures of any
port; RMON counters, which count CRC errors and fragments; DHCP snooping's trusted ports; restoring settings onto a
replacement.

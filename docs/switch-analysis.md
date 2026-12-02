# Switch Analysis: TRENDnet TEG-3102WS

## System Overview
- **Model**: TRENDnet TEG-3102WS (10-Port Multi-Gig Web Smart Switch), firmware v1.00.16
- **Web page**: React-based (Single Page Application).
- **API**: JSON over HTTP, at `/api/`. The web page uses nothing else, but for files (see [Firmware](#firmware)).
- **CLI**: Standard networking CLI accessible via SSH (port 22), if turned on.
- **Tool**: [`crates/trendnet-teg3102ws-config`](../crates/trendnet-teg3102ws-config/README.md) monitors and configures
  both switches. Its README has the rules for changing them safely.

Where a statement is from is marked like this:

- *(measured)*: seen on the real switches, in November 2026 unless noted.
- *(page)*: from the code of the web page, which is for a whole family of products. What it sends is strong evidence.
  What it expects to get can differ on this model.
- *(firmware)*: from reading TRENDnet's file with version 1.00.16: its format, its scripts, the texts in its programs, and
  some of the machine code of its main program. Nothing of it was run. What a text stands for, and when it is reached, is a
  conclusion.
- *(guess)*: none of these.

## The API

The switch's web page comes with a list of all 263 operations (158 paths), with the code that builds each request,
with a simulator that has a sample answer for most of them, and with some 2800 error messages. It is the only
documentation. See [Reverse Engineering](#reverse-engineering-the-switch-api). `src/area.rs` and `src/api.rs` of the
tool have the operations that are worth using.

### Answers

- Every answer is `{"restful_res": {..., "errCode": 0, "message": "OK"}}`. `errCode` 0 is success *(measured)*.
- A refusal has another `errCode`, and an HTTP status that is not a success *(measured: 400, and 404 with code -1 for
  what the model does not have)*. Look at the body first, and at the status only if the body is something else.
- HTTP status 401 means that the session ended, and 403 that the user may not do this. The page does not look at the
  body of these two. A wrong password may also be 401: the login is the only request for which the page looks at the body
  in any case *(page)*. The tool believes a reason in the body more than the status *(guess)*.
- Code 1 means that this model does not have the feature. 2712 and 6003 mean that spanning tree is off, 2715 that it is
  in MSTP mode, and 6004 and 6100 that it is in RSTP mode.
- The switch answers success to some requests that it ignores, such as ones with a `{"body": ...}` around them
  *(measured in May 2026)*. Always read back.

### Sessions

- `PATCH /api/system/login` with `{"user": "admin", "password": "..."}` returns a `token` (a JSON Web Token), and
  `timeout` in seconds *(measured: 300)*. All other requests need `Authorization: Bearer <token>`. Logging in is
  a `PATCH`, not a `POST`.
- `timeout` follows the web session timeout (0 to 10000 minutes), and 0 is endless *(page)*.
  `PATCH /api/token_refresh` with `{"user": "admin"}` gives a new token, and `PATCH /api/system/logout` ends the
  session *(page)*. Neither a logout nor a second login ends other sessions *(measured)*.
- `forceChangePassword` is 1 for a switch that still has the default password *(page)*.
- `utctimestamp` in the answer is the switch's clock. Around 946688727, the clock is at 1 January 2000: it was never
  set. See [Clock](#clock).
- Five wrong passwords lock all logins for five minutes *(page)*, or until a power cycle *(measured in May 2026)*.
  Code 2603 is a wrong password, 2606 is locked.
- `/static/js/module_name.js` tells the model without a login *(measured)*. It looks like JSON with single quotes.

### Saving

- The API changes the running settings only. They are in flash after `POST /api/system/save` *(measured: an EEE
  change appeared in the backup only after that)*. A power cycle undoes what was not saved.
- **The web page saves by itself** after nearly every change *(page)*. That is why the manual says that Apply stores
  the settings. It also saves what others changed and did not want to keep.
- `GET /api/system/config/backup` has the switch write its flash to a file, and returns a `backupURL`. Download it
  with the same token. It is a 64-byte header and a tar archive *(measured)*. It holds password data, so keep it out of
  the repository. Compare a backup from before and after saving to see what it wrote. Two backups without a change
  differ in the header and in the time of one file, and have the same files *(measured)*: `SNCSR.conf`, `passwd_j`,
  `privil` and `users`.

### Jobs

The operations that end in `_extended` (EEE, frame size, cable test) answer before they are done. The answer has a
`fileURL`, without `/api`. The page waits 5 seconds, and then asks for that file until it is JSON. Its `errCode` is the
real result *(page)*. EEE can have an error while it is still running. A file that is not there may be answered with the
web page itself *(guess)*, and an old result may still be there. Read back the setting in any case.

Nothing cancels a job. If its file does not appear, it may still be done later, and reset a link when nobody expects it.
How long jobs can take is not known.

### Names of Ports

- Most of the API uses texts: `"1"` to `"10"`, and `"t1"` to `"t8"` for trunks.
- EEE, counters, storm control, rate limits, loopback detection and the cable test use numbers, where trunks are 53 to
  60 *(page)*. A few lists use numbers under the name that is a text elsewhere.
- Ports 1 to 8 are copper, 9 and 10 are SFP+.
- `linkSpeed` `"Disabled"` means that there is no link, also on a port that is turned on.
- Trunks without ports can say either for `enable`: false on one switch, and true on the other *(measured)*.

### Counters

- `rx_64_octets` and `tx_64_octets` have the bytes with 64 bits. They do not count frames of 64 bytes: `rx_octets` is
  the same number without the upper 32 bits *(measured)*. At 10 Gbps, 32 bits are full after three seconds.
- Counters of frames were below 2^32 after 126 days on all ports, so they may have 32 bits.
- The numbers of BPDUs that ports sent are 0 for some ports that do send them *(measured: 4, 8 and 9)*. The received
  ones are right.
- `upTime` is in seconds *(measured)*.

### Requests

- `GET`s read. Changes are `PATCH`, with an object for settings of the whole switch, and with an array of objects for
  ports. Deleting is a `POST` to another path.
- Some objects have to be complete (name and contact, LLDP, SSH and Telnet, storm control of a port, spanning tree).
  Others can be partial (ports, spanning tree of ports).
- A change of a port is made field by field. A refused one leaves the first fields changed *(measured: a description
  stayed, although the speed in the same request was refused with code 814)*.
- That the switch leaves alone what a request for a port does not have is only known for the two cases in which the page
  leaves something out: isolation, and the settings for untagged frames *(page)*. Compare the rest of the area after each
  change.
- **The cable test crashed a switch** *(measured, v1.00.16)*: `GET /ports/cablediag_extended/1`, which is what the web
  page sends, for a port without a cable. The links of that switch went down 32 seconds later, and the log says `System
  Warm Start`. It was back 100 seconds after the request, with all its settings. It was tried once, on the second switch. Do not use it on the web page either.
- **Some `GET`s act:** the cable test, the backup, and probably `/diagnostic/connection_diag` and `/immortal`. Never try
  out all `GET`s of the list.
- **`POST /api/system/reboot` with `{"factoryReset": true}` ERASES THE SWITCH.** A restart is the same request with
  `false` *(page)*. The tool cannot send the first one.

### Factory Reset
- **Procedure**: Press and hold the reset button for more than 5 seconds (the manual also says 6 to 10). The port LEDs
  turn off when it begins. Pressing it for 1 to 3 seconds restarts the switch. To undo unsaved changes, pull the power
  plug instead, which cannot go wrong like this.
- **Default address**: `192.168.10.200`, also for the second switch. Choose the network adapter.
- **Default login**: `admin` and `password` *(measured)*. The manual says the same in its first chapters, and `admin` in
  its chapter about the command line.

### Password
- `PATCH /api/system/settings/account` with `[{"userName": "admin", "password": "...", "privilegeType": "Admin"}]`, for
  the first change as well as for later ones *(page)*.
- An earlier version of this document had other forms, with `isFirstChangePwd` and `oldPassword`. The page never sends
  either. They may have worked, as the second switch was set up with them.
- 4 to 32 letters, digits, or one of ``~`!#_={}:;<,>()^|.$*[]/-``. The default passwords are refused.
- The page does not save the first change to flash. A power cycle may bring the default password back.

### Clock
- A clock that nobody set began at 1 January 2000, some time ago *(measured)*. At each start, it goes back to the time
  when the settings were last saved to flash *(measured: after six restarts in seven hours, all after the same save,
  the time of the start by that clock was the same within 3 seconds)*. When a switch crashed, its clock came back
  about 45 hours behind, probably for the same reason. So the clock is wrong after each restart, and does not tell
  starts apart. The time servers (SNTP) need a router and name servers, which the switches do not have. `clock set` of
  the tool sets the clock.
- `GET /api/system/settings/time` has it in `manualTime`, as in `2026-11-30T12:00:00+00:00`, and it runs *(measured)*.
  The end is the zone, `sntpTimeZone`. The rest is settings: time servers, daylight saving time, and how the page shows
  the zone.
- `PATCH` on the same path sets it *(page)*, with `{"sntpEnable": false, "sntpTimeZone": "+00:00", "timezone_state": 1,
  "timezone_idx": 0, "manualTime": "2026-11-30T12:00:00+00:00"}`. The zone has a sign and two digits for the hours, and
  the end of the time is the same. `timezone_state` is 1 for a zone that is chosen by hours and minutes, and 2 for one
  from the list of countries, whose number is `timezone_idx`, as in `+00:00(34)`. It is 0 on a new switch *(measured)*,
  which the page shows like 1. Years go from 2000 to 2035.
- With `sntpEnable` true, the page sends servers, ports and daylight saving time instead of `manualTime` *(page)*. A
  port that reads as 0 is shown as 123.
- The log has seconds since 1970, and the page adds the zone to them *(page)*. So they are in UTC.
- A jump by 26 years did nothing to the session, nor to `upTime` *(measured, both switches)*. `timezone_state` went from 0
  to 1. Nothing else changed. So an uptime that is less than before is a restart.
- A restart takes 82 seconds until the switch answers, up for 25 to 29 seconds then: the kernel starts 57 seconds after the
  request. Traffic through the switch stopped for 75 seconds *(measured: the second switch, six times)*. Power cycles were
  not tried.
- Code 1823 to 1828 and 1842 are about the time, and 1818 to 1822 and 1839 about the zone *(page)*.

### Address
- `PATCH /api/system/settings/mgmtinterface` changes the address without saving it. The page uses
  `mgmtinterface_autosave`, which also saves. Address and mask have to be sent together *(page)*.
- The switch moves at once, and does not answer the request *(measured in June 2026)*. Look for it at the new address,
  and recognize it by its Ethernet address. That something answers there proves nothing.
- Turning HTTPS on turns HTTP off, according to the manual. The tool only talks HTTP.

## Firmware

`firmware` of the tool has what follows from this. What is measured here is from the second switch, from 30 November to 2
December 2026, first with version 1.00.16 in both partitions: an upload that was not written, a write of the same version to
partition 2, and starts from there and back. The tool's README has the
[steps and results](../crates/trendnet-teg3102ws-config/README.md#firmware-trials). Then 1.00.14 was written to partition 2,
started, and left again, and 1.00.16 was written over it, and not started. Not tried: a newer version, writing partition 1, a write that fails, a power cut.

### Versions and Partitions

- Both switches run v1.00.16, hardware v1.0R, and have it in both partitions *(measured)*. It is the newest that
  TRENDnet has (April 2026, looked up in November 2026). 1.00.09, 1.00.11 and 1.00.14 can be downloaded as well.
- `GET /api/system/firmware` has `fwConfs`: `activePartition` 1, and for both partitions `partition1Version`
  `"IMG-1.00.16"`, `Image1Size` 20754097 and `Image1CreatedTime` `"2026/4/8_11:36"` *(measured)*. These are the name,
  the size and the time in the header of the kernel in TRENDnet's file *(measured: the same)*. So the time is when it
  was made, and not when it was written, unlike what the manual says.
- They are read from the first 100 bytes of a partition at each start. After a write, they are from the file that was
  uploaded *(firmware; measured: the same text before the write, after it, and after a start)*. They say nothing about the
  rest of a partition.
- `activePartition` is a variable of the boot loader, `bootpartition`, in one sector of `mtd2` without a second copy
  *(firmware)*. A power cut while it is being changed can lose the choice. It changes at once when a partition is
  chosen, before any restart *(measured)*. So it is the choice for the next start, and not what runs, unlike what the manual
  says. What runs is only told by `firmwareVersion` in `/system/status`, whose form is another one: `v1.00.16`.
- `/system/boardinfo` has `flashType` `"NOR16_NAND128"` and `fwPartitionNo` 2 *(measured)*. There are several layouts
  of the flash. With this one, the partitions for firmware have 30 MiB each, are in NAND, and are `mtd8` and `mtd9`.
  `mtd5` has an image for rescue, in NOR. How to start that is not known. The boot loader is in `mtd0`, its
  variables in `mtd1`, and `bootpartition` in `mtd2` *(firmware)*.
- The settings are in one place, whichever partition runs *(firmware)*. The manual says that a backup is of "the
  currently used image" only. If both are right, that is only about the words.
- They are a text of commands that is run at each start *(firmware)*. What another version does not understand of it may
  get lost without a word, up to all of it *(guess)*.
- **1.00.14**, the version before: its file has the same scripts, models and version of the boot loader as that of 1.00.16,
  which `firmware check` shows. The settings of the factory and the web page are the same as well. The programs, the
  libraries and the certificate for HTTPS differ *(firmware)*. TRENDnet's notes for 1.00.16 say that SNMP is off by default.
  Nothing was found that refuses an older version *(firmware)*, and the switch took it *(measured)*. The main program,
  `/bin/Mercury.snos`, is the same one: the names of its functions are equal, and only build paths, dates, five memory
  helpers of the built-in SSH and some Realtek functions whose addresses could not be told apart differ *(firmware)*. So it
  reads the saved settings with the same code, and did so *(measured: nothing differed)*. That is no evidence about other
  versions.
- The settings are in `/mnt/data/iss_config/current_config`, `SNCSR.conf` above all, which is a text of commands *(firmware)*.
  **A save deletes it first, and writes it again only after the text was made** *(firmware)*. A restart, a crash or a power
  cut in between leaves none. If it is missing, the start takes the settings of the factory, and does not look at the spare
  copy that is made by each save. So nothing should be saved during a firmware test. A backup is good if its `SNCSR.conf`
  ends with `end`.
- **A start with the settings of the factory saves itself**, as it writes them over the saved ones and the spare copy
  *(firmware)*. Choosing the other partition does not bring the old ones back.
- The log entry "Configuration restored successfully" is there whatever the settings were worth, and does not show that they
  were taken *(firmware)*. "System Warm Start" without a "UBIFS Recovery" shows a normal restart *(firmware)*. Compare the
  settings instead.
- The clock and the uptime can stop or jump for some seconds, minutes after a start. On the second switch, they stood for 6
  seconds at an uptime of about 285 with 1.00.16, and the clock jumped 20 seconds at about the same time with 1.00.14
  *(measured, once each)*. Why is not known. The later clock readings were steady.

### Files

- TRENDnet's .zip has the file for the switch (`TEG-3102WS_fw_v1.00.16.imag`, 20777024 bytes), the release history,
  which names the models and the hardware, and a description, which says to overwrite the active partition. The support
  page has a SHA-1 of the .zip, and of nothing else. There is no signature *(firmware)*.
- The format of the file is explained in `src/firmware/image.rs` of the tool. It was worked out from the official file,
  whose four checksums and all other values fit it. The archive in it is as GNU tar writes it. The kernel has 20 MB,
  begins like LZMA with a dictionary of 32 MiB, and unpacks to 24 MB *(measured, in the file)*.
- It has seven files: the kernel with all programs in it, four shell scripts, the list of models, and the versions of
  the underlying software and of the boot loader. The same file is offered for the TPE-3102WS.
- **Programs for archives do not agree about unusual ones.** GNU tar 1.35 and BusyBox 1.37 take a size with zeros in
  front of its digits for 0, and find other files in such an archive than a program that skips the zeros *(tried on a
  computer)*. Which program the switch has is not known. So the tool only takes entries that are byte by byte as usual.
- **The switch does not refuse files for other models.** It looks for its own model in a list that is in the file. The
  file of the TL2-F7120, 1.01.02, lists this model as well, and has a higher number.
- **The scripts in the file run as root.** One of them writes a boot loader to `mtd0`, whatever partition is chosen, if
  the file has one for this series that is newer than what the boot loader's variables say. None of TRENDnet's files
  for this model has one. The scripts do not look whether erasing and writing worked, and always say that it did
  *(firmware)*.
- The page refuses files from 30 MiB on, and looks at nothing else *(page)*.

### Requests

Files go to another place than everything else: `/cgi-bin/data.cgi`, not below `/api`, with the same token *(page)*.
The answers are `{"cgi_res": {"errCode": 0, "message": "..."}}`. In the order of the page:

| Request | What it does |
| :--- | :--- |
| `GET /cgi-bin/data.cgi?upload_status` | `rec_percent` of an upload that goes on. `errCode` 1 while a checked file is held, and 2 while one is being uploaded, with a `message` *(firmware)* |
| `GET /api/system/firmware/upgrade_status` | `upgradeStatusConf` with `upgradeFinish` and `upgradeStatus` |
| `POST /cgi-bin/data.cgi?image_upload` | Puts a file into the memory. `multipart/form-data` with one part, `file`. Names no partition |
| `POST /cgi-bin/data.cgi?image_check`, without a body | Unpacks it, and has the version in the `message`. The switch holds it for 12 seconds then *(firmware)* |
| `PATCH /api/system/firmware/advanced` with `{"upgradePartition": 2, "upgradeImageChecked": true, "reboot": false}` | Erases a partition, and writes the file to it |
| `GET /api/system/firmware/upgrade_status`, every two seconds | The page waits until `upgradeFinish` is true |
| `POST /cgi-bin/data.cgi?cancel_proc` | Ends an upload that goes on. The page sends it before it ends the connection |
| `POST /cgi-bin/data.cgi?cancel_upgrade_prepare` | Forgets a file that was checked |
| `PATCH /api/system/firmware/advanced` with `{"activePartition": 1}` | Chooses the partition for the next start ("Dual Image") |
| `POST /api/system/reboot` with `{"factoryReset": false}` | Restarts |

- The numbers of partitions are numbers, and not texts *(page)*.
- `data.cgi` answers what it does not know with `errCode` 0, as if it were a success, and the message `Query not exist`
  *(firmware)*. So an answer without `rec_percent` says nothing about uploads.
- **An upload deletes `/tmp/upgrade`** once it arrived, which is where a write reads its file from. The program that takes
  it refuses that while another upload goes on, or for 12 seconds after a check (`/tmp/Firmware_uploading.txt` and
  `/tmp/Firmware_holding.txt`), but does not look whether something is being written *(firmware)*. A write waits for 20
  seconds between erasing and writing. So an upload at that time leaves an empty partition, and the one that the page
  suggests is the one that runs.
- The page extends the session before the `PATCH`, and while it waits. It has no time limit for the `PATCH` *(page)*.
- `upgradeStatus` is `None` while nothing goes on, and `upgradeFinish` is false *(measured)*. Other texts are `Downloading`,
  `Download Fail`, `Firmware Check`, `Firmware Check Fail`, `Image Erasing`, `Image Writing`, `Image Write Fail`, `Upgrade
  Success` and `Upgrade Finish` *(firmware)*.
- **How a write goes** *(measured, once)*: the `PATCH` is answered at once. From 2 seconds on, when it was first
  asked, the text is `Image Writing`. After 35 seconds, it is `Upgrade Success`, still with `upgradeFinish` false.
  After 37 seconds, it is `None`, with `upgradeFinish` true, and stays so. All requests are answered in the meantime,
  and no ping to the switch or through it gets lost. Nothing is in the log, which only has what is "critical" and
  above.
- `upgradeFinish` and `upgradeStatus` are two variables. `Upgrade Finish` is there for microseconds, together with
  true, and then the text is set to `None`, also if the program could not open the file. A start sets both back
  *(firmware)*. **Every `PATCH` of `/system/firmware/advanced`** first sets `upgradeFinish` to false *(firmware;
  measured for a choice)*. So what is finished ended since the last one.
- `reboot: false` is obeyed, and the write does not choose the partition *(measured)*. A second `PATCH` during a write is
  refused with code 607 *(firmware)*.
- Codes 4300 to 4314 are about the `PATCH`, and 600 to 615 about an older request *(page)*.

### Traps

- **"Success" means nothing.** The program that writes sets `Upgrade Success` also when it failed, reads nothing back,
  ends in the same way whatever came of it, and shows the version of the uploaded file *(firmware)*. Only a start tells.
- **`upgradePartition` 0 writes both partitions**, and then sets `bootpartition` to a number that nothing else uses
  *(firmware)*. The same is a command of the CLI, `upgrade_all_partition`.
- **`POST /api/system/firmware` is another request.** Its `activePartition` is the one that is erased and written, and
  it always restarts *(firmware)*. The page never sends it.
- **`factoryReset`** is understood by the `PATCH`, by `POST /api/system/firmware` and by the restart, and erases the
  settings before anything else is done *(firmware)*.
- **The page suggests the active partition**, and writes ten seconds after the check if nobody does anything *(page)*.
  TRENDnet's description says the same. That leaves no image that is known to work.
- **Nothing shows which partition runs.** `activePartition` changes when somebody chooses another one, long before any
  start. With the same version in both, as on both switches, `firmwareVersion` does not tell, either, and a switch that
  falls back to the other partition looks like one that does not *(follows from the above)*. The partition that is not
  active can be the one that runs. So the tool wants to have made the last start itself.
- **`upgradeFinish` stays true** until the next start or `PATCH`, see above. The page does not look whether it was
  true before, takes it for a success whatever `upgradeStatus` says, and waits forever for a failure that does not set
  it *(page)*. So the text counts more. After a write by somebody else, a choice on the web page takes away all that
  there is to see of it.
- **The switch may not hold a file for longer than 12 seconds** after `image_check`, while `upgradeImageChecked` says
  that it was checked *(firmware)*. What is written after that may be another upload's.
- **A lost answer to the `PATCH` is not a failure.** The page takes it for one, and stops looking *(page)*. A second
  one would erase what the first one writes. While it writes, the main program may not answer for a minute, and its
  watchdog is off *(firmware)*. It did answer all the time, the one time that it was asked *(measured)*.
- **Any restart can bring other settings.** If mounting their partition fails or prints anything, the switch erases it,
  and unpacks an older copy, or takes the settings of the factory *(firmware)*. In these, spanning tree is off.
- Restoring a configuration is another request (`cfg_upload`, then `/system/config/restore`), which the tool does not
  send.
- What the boot loader does with a bad image is not known. Other products of the same maker start the other one, and
  what `activePartition` shows then is not known. A start from partition 2 took as long as one from partition 1 *(measured)*,
  which shows nothing for certain. The CLI has texts about `boot system image1` *(firmware)*, which the manual does not have.
  Nobody tried that.

### What the Tool Insists On

The README of the tool has the rules in short. This is why they are so.

**A file** has to be TRENDnet's .zip, with the SHA-1 that TRENDnet publishes. Files for other models of the family
look the same inside, and list this model as well, and the switch does not refuse them. So the names, which have to be
in the forms that TRENDnet used, the release history in the .zip, and its hardware version count. A script that
changed is a problem until somebody read all of it and compared it with that of the version that runs, as no tool can
tell what it does. The same goes for a list with models that 1.00.16's does not have, and for another version of the
boot loader that goes with the file. Not to be accepted are: damage, also such that other programs would find
something else in the .zip, a file that is not for this model or hardware, boot loaders under any name, in the .zip or
in the file in it, lines of scripts that are about the boot loader and not under the conditions that 1.00.16 has for
them, and anything but text next to the kernel. If a good file has such things one day, the code has to be changed,
with care. Older versions need `--older-version`, and the version that runs needs `--same-version`, as neither is ever
needed but for tests and for going back. A file is older if it is older than the version that runs, than the one that it
is written over, or than the one that saved the settings. After a test of an older version, the one that runs is the
oldest, and what is written over is the way back. What else is in the .zip is told, as it may be a notice.

**The partition** that is written is neither active nor running. The switch only tells which one is for the next
start. Somebody may have chosen that one on the web page since the last start. And if the switch cannot start from it,
it may run the other one. So:

- **The tool made the last start,** and the same partition was active before and after it, and still is. A power cut,
  a restart from the web page, and a clock of this computer that jumped since then end that. So does a long time in
  which nobody used the tool, as clocks drift apart by more than a restart takes.
- **It really started from there.** If the version that runs is only in that partition, and `firmware verify` found
  all to be good, that is certain. If both have that version, it is not: a switch that fell back looks the same. Then
  it has to be the trusted one: the one that was active when the tool first restarted the switch, if it did nothing to
  its firmware before, or the one that was known to run when the tool last installed something, or from which a
  version that only this one had ran since. Any other one has to be given up first: `firmware activate` the trusted
  one, and `restart --yes`.
- **Nothing was written or chosen since,** whoever did it, as far as can be seen. The end of somebody else's write is
  all that there is to see of it: if the switch tells of one, or of one that goes on, no partition is trusted any
  more. What it says is taken for the end of the tool's own write only if that one may be from the same start, did not
  end in another way, and is not finished after a choice, which takes that back.

**Where the tool cannot know, a person can say so** with `firmware trust`: after somebody else wrote firmware, after a
first choice that came before any restart by the tool, after a start that nothing shows, and if its memory is damaged.
It is refused while the switch may not have restarted since the last write or choice, and if the other one is known to
start, which can be chosen then.

**A restart** shows in the uptime: it is less than before. Nobody can tell one if nobody looked until it was more than
before. But then, more time passed since what was done than the switch is up, unless this computer's clock was set by
more than that, so that `trust` is possible.

**The way back** is the other partition, if it is trusted, or was before the one that runs was, and shows the same
since. One that has an older version than the one that saved the settings is not called that, as it may not be able to
read them, and did not save any. Nor is one that is being written: it shows its old contents until the end. If settings
got lost, it has to be nearer to the version that saved them than the one that runs, so that nobody is sent to and fro.
A partition that was to start, and did not, as the version of the other one ran then, is neither chosen
nor started again before it was written again. The other one is trusted then, whatever came of its last write. Nor is
one started that somebody else did not write well, once the other one is known to have started. Until then, somebody
has to say which one it is not, by choosing that one after the write.

**What another version says** about writes and partitions may be in other words. What it says right after a start that
the tool made is about no write by somebody else, as an upload alone takes longer. That a write failed is certain if
1.00.16 says so, or a version that was seen to say that nothing goes on. Otherwise, no partition is called bad because of
it, and the one that ran before the tool wrote the other one, and shows the same since, is what can be chosen. It shows
the same if the version and the size are the same, as long as another version runs than then.

**A write** is noted before the request is sent, with both partitions, so that another run goes on if this one is
killed. It has ended if the switch says so three times in a row, in both ways, not within 20 seconds, and not while
the request is unanswered. After 45 minutes, the end is called not known. A request that was refused is no write if
the switch says that nothing goes on, and both partitions are as before. A restart ends it as well, and what the switch
says after that is about somebody else's.

**Saving to flash** is refused after a start that was, or may have been, with other firmware, if a setting is not what was
saved last, unless this tool changed it since. That another version has more settings is no reason. `firmware verify`
ends that, once it found all to be good, for the version that ran, and for that start: if the partitions differ, the
other one may have run in between. While an older version runs than the one that saved last, saving is refused
whatever the settings are, and `--unverified` insists: both partitions use the same settings, and nothing shows what the
older version does not know of them.

**After a start with another version,** the settings can be those of the factory, whose address and password are others.
This tool does not look for the switch there by itself: the other switch may have that address as well, and would count
a wrong password. It says so if it cannot reach a switch for which it chose a partition, until `firmware verify` found all
to be good, or for as long as that has an older version than the one that saved the settings. It also says so if the
switch answers, and does not know the questions about its state or its partitions. Only the web page is left then. With
other versions in the two partitions, the version that runs shows which one does. That is told also if the switch does
not say whether something is being written, or in words that are not known. It is certain if both partitions show what
they had right after a start that this tool made, or what they had after its last write, if a start came after that, and
nobody else seems to have written anything: that could have been there and back.

**What is not noticed:** a write by somebody else after which the switch restarted, or somebody chose a partition,
before the tool looked; or which ended after one of the tool, with no choice by the tool in between, if the partitions
show the same then; or which failed as one before it did that was seen; and a choice on the web page before the tool was
ever used, of a partition that does not start. The memory is in a file for each
Ethernet address, `firmware.ADDRESS.json`. It stays after `--new-switch`, and when switches are called something else
or change places. Other users and computers have another one.

## Feature Relevance Analysis

The following features were evaluated for their impact on Nest WiFi Pro wired backhaul. `health` of the tool checks
them.

1. **Spanning Tree Protocol (STP)**: **High Relevance**. Essential for loop prevention and wired backhaul detection. Must be enabled with a low priority value (`4096`), below every Nest unit's (about 30976-31488), so the switch is the Root Bridge. The lowest possible value is 0.
2. **DHCP Snooping**: **High Relevance**. Could block critical Nest DHCP traffic if misconfigured. Currently disabled globally.
3. **Storm Control**: **Medium Relevance**. Could throttle Nest's noisy discovery traffic. Currently disabled (0) on all ports.
4. **DoS Protection**: **Medium Relevance**. Could misinterpret Nest heartbeats as attacks. Currently disabled.
5. **IGMP Snooping / Multicast Filtering**: **Medium Relevance**. Nest uses multicast for discovery. Currently disabled, which is safe as it defaults to flooding behavior.
6. **Jumbo Frames**: **Low Relevance**. 10240 bytes on both switches, the most that the web page allows. The manual says up to 10240 in one place and 9216 in another.
7. **EEE (802.3az)**: **High Relevance**. Caused packet loss on two of the four ports connected to Nest units. Must stay disabled. Disabled on all ports of both switches, and saved to flash. See [Energy Efficient Ethernet](#energy-efficient-ethernet-eee).
8. **LLDP**: **Low Relevance**. Currently disabled.

## Command Line Interface (CLI)

The CLI provides a familiar Cisco-like experience. It was not used since May 2026.

- **SSH**: Port 22. Must be enabled first (`set cli sshEnable=on --yes`).
- **Interactive Login**: Requires username/password.
- **Non-interactive Execution**: Use `sshpass` for automated commands, but note that the CLI is highly interactive and may require PTY allocation (`ssh -tt`).
- `?`: Lists available commands.
- `show <module>`: Displays information.
- `configure`: Enters configuration mode.
- `interface <id>`: Scopes configuration to a specific port.
- `write`: Saves running configuration to flash.

## Debugging Backhaul Issues (Nest WiFi Pro)

The Nest WiFi Pro relies on the **Spanning Tree Protocol (STP)** to detect wired loops and confirm a valid backhaul path.

### Key Findings
- **STP State**: If STP is disabled on the switch, the switch may drop 802.1D BPDUs instead of flooding them.
- **BPDU Inspection**: Use `just nest-check <interface>`. It shows who sends BPDUs, and which root they name.
  - If the source MAC belongs to the switch (`78:2d:7e...`), the switch is participating in STP. It then takes in
    the BPDUs of others and sends its own, whoever the root is.
  - If the source MAC belongs to Google (`b8:7b:d4...`), the switch is transparently flooding BPDUs, or the
    cable goes directly to a Nest unit.
- **Bridge Priority**: To force all Nest WiFi Pro units to use wired backhaul and avoid split-brain topologies, the switch priority must be set to the low value of **4096**.
- **Recommendation**: To ensure Nest backhaul works seamlessly, **Enable STP** (preferably RSTP) on the switch, set the priority to `4096`, and configure all ports connected to Nest units as **Edge Ports** with Path Cost `1`.

### Two Switches, One Root
All Nest units are connected to the first switch, which has to be the root. The second switch is connected to it by
a 10 Gbps copper cable between SFP+ ports. It must not win the election: with the same priority, the bridge with the
lower Ethernet address wins, and both have 4096 now. Its root port has to be that SFP+ port. `stp` of the tool tells whether a switch is the root, and which port leads to it otherwise.

### STP Port Blocking Issue
In a mesh environment, Nest WiFi Pro units maintain a wireless backhaul while simultaneously attempting to establish a wired backhaul. This creates a physical loop that standard Spanning Tree algorithms will detect and block.
- **Symptom**: Ports connected to secondary Nest units show as `Alternate/Discarding` in the output of `stp`. This occurs because the secondary Nest units advertise a better Root Path Cost (via their wireless connection to the root bridge) than the default wired path cost from the switch (e.g., 20000 for 1G). As a result, the switch yields and blocks its ports.
- **Solution**: 
  1. **Critical Step**: Artificially lower the wired Path Cost by setting the **Path Cost** to `1` on **ALL switch ports connected to any Nest WiFi unit** (both primary and secondary units). Because any Nest unit might win the STP Root Bridge election (e.g., due to lower priority or MAC address), setting all of them to `1` ensures that no matter which unit is Root, the switch always advertises a near-zero Root Path Cost to the other units. This guarantees the switch becomes the Designated or Root bridge for all links, forcing secondary Nest units to prefer the wired backhaul and block their wireless links.
  2. Configure all ports on the switch connected to Nest units as **RSTP Edge Ports** (`edgePortConf=Yes`). This ensures the switch ports rapidly transition to `Forwarding` without waiting for standard STP timers. By the standard, that only holds until a BPDU arrives. All four ports with Nest units are set to be edge ports and are not in effect *(measured)*. They received 47 to 583 BPDUs in 126 days: probably, the units only send BPDUs while something changes, as the switch is the root *(guess)*.
- **Verification**: Run `stp`, or `health`. Ensure none of the Nest unit ports are in an `Alternate/Discarding` state. With the priority at `4096` the switch should be the Root Bridge, which has no `Root` port, so all Nest ports should be `Designated` (Forwarding). A `Root` port facing a Nest unit means the switch lost the election to that unit.

The web page's field for the path cost says that 0 is automatic, and turns a 0 that nobody touched into 20000. The
manual starts at 1. Do not use 0.

## Observed Packet Propagation

The following was observed while developing the switch client, on a test network that no longer
exists. Loopback Detection and IGMP Snooping were disabled.

- **STP BPDUs**: The switch originated its own BPDUs (from its `78:2d:7e` MAC) that named the
  Nest router as the Root Bridge. The switch's priority was `61440`, so it lost the election. Do not
  copy that value; see the priority guidance above.
- **DHCP Rouge Probes**: `gwifi_rouge_dhcp_detection` packets were flooded to the admin host.
- **mDNS/IPv6**: Multicast traffic from Nest units was delivered to the admin host without any IGMP
  join. This depends on IGMP Snooping being disabled.
- **SSDP and ARP**: Packets from a Nest unit acting as the router were delivered through the switch.
- **`eapPassthrough`**: Changing it made no difference to the `nest-check` results. The web page does not have it.

These results are from an earlier version of `nest-check`, which only showed BPDUs that came from a Nest unit or
named one as the root. The present one shows all of them, so it also confirms the good state.

**Capture Duration**: When running diagnostic tools such as `nest-check` or manual captures, capture
for at least 65 seconds, which is the default. SSDP announcements are emitted every 60 seconds.

## Reverse Engineering the Switch API

The code of the web page answers nearly all questions without touching the switch. It is copyrighted, so it is not
in the repository. Download `http://<switch>/`, and the `static/js/*.chunk.js` files that it names, to
`data/switch-ui/`, which is ignored by Git. Learn from it, and do not copy it.

1. **The list of operations** is an object that maps names to methods and URLs:
   ```javascript
   systemJumboframePatch:{method:"patch",url:"/system/settings/jumboframe_extended"}
   ```
2. **The helper that sends requests** has a list of the names after which it does not save to flash. It also shows
   how answers are judged.
3. **How a request is built:** search for the operation's name. It is in a function that takes the request's body from
   `applyData` or `formState`. Search for the event's name to find the form that fills it in, with the values' ranges.
4. **What an answer looks like:** the simulator has a sample under the same name, and the functions that turn answers
   into the page's own records have the names of all fields.
5. **Error codes** are in a JSON object from code to message.

Watching the page with the browser's developer tools also works. Mind that opening the page is harmless, but that every
change on it is made on the live switch, and saves everything to flash.

### Common Pitfalls
- **Token Expiry**: The token expires. If you receive `401 Unauthorized`, log in again, once.
- **Silent Failures**: The switch can answer `errCode: 0` even if the request is slightly wrong. Always verify the
  change with a subsequent `GET`.
- **Hardware vs Software Status**: Some fields in `GET` responses are read-only status (e.g., `linkSpeed`) while others are configuration (`linkSpeedConf`). Only send the latter.
- **Two adapters in one subnet**: the switch can send its answers to the wrong adapter (ARP flux). Bind the connection
  to the adapter and to its address, like the tool does.

## Resource and Power Management

To minimize the odds of overheating-induced failures and reduce CPU utilization, disable unnecessary per-packet processing. Do not use the switch's Energy Efficient Ethernet feature, which caused packet loss.

### Energy Efficient Ethernet (EEE)
The switch supports Energy Efficient Ethernet (IEEE 802.3az). When enabled on a per-port basis, the switch will dynamically scale down power consumption during periods of low network traffic.

**Keep EEE disabled on every port. It caused packet loss between the switch and the Nest WiFi Pro units.** An earlier version of this document recommended enabling it. It was on for ports 1-8 of both switches until November 2026.

The loss was measured with unicast ARP probes from a wired host, five per second to each Nest unit. No tool in this repository sends them yet. The EEE-on column is a two-minute sample and the EEE-off column a ten-minute one:

| Link | EEE on | EEE off |
|---|---|---|
| Router | 2.3% (14 of 600) | 0 of 3000 |
| First leaf | 3.0% (18 of 600) | 0 of 3000 |
| Second leaf | 0 of 600 | 0 of 3000 |
| Third leaf | 0 of 600 | 0 of 3000 |

- With EEE off on the router's port only, the router's loss stopped, and the first leaf kept losing 3.0% (18 of 600). Its loss stopped when EEE was turned off on its own port.
- The loss at the router's port affected every device on the leaves, because their Internet traffic crosses it. It was found while investigating poor Google Meet calls.
- The port counters showed no errors or discards on these ports. Do not use the counters to rule out EEE. The RMON counters also count CRC errors and fragments, but have to be set up first, and were not tried.
- Two ports with EEE on lost nothing, so EEE does not always cause loss. The reason for the difference is not known. Changing EEE also resets the link, and a reset was not tested on its own.

Changing EEE resets the port. Each change to a Nest unit's port caused up to 40 seconds of patchy loss between devices on the mesh. Change one port at a time, and check that the unit's address is on the same switch port again. The tool does both.

- **Support**: Available on all standard copper ports (1-8).
- **Configuration Tool**: Use `eee off PORTS --yes`, check it with `settings get eee`, and then run `flash save --yes`. Without saving, a power cycle restores the old value. The change is a [job](#jobs): the switch says success before it is made.
- **Recommendation**: Leave EEE disabled on all ports of both switches. The power saved is not worth the loss. After a factory reset, or when adding a switch, check it with `health`. The manual says that it is off by default. That it was on for both switches speaks against that, unless somebody had followed the earlier advice.

### Per-Packet Processing Features
The switch offers several features that require deep inspection or filtering of individual packets (snooping, QoS, Storm Control, DoS protection, etc.). If these features are not actively required for the network topology, they should be disabled to conserve CPU resources and lower the operating temperature. `system` shows the CPU load.

The following features have been verified as **Disabled** in this environment to prioritize switch stability and power conservation, and `health` tells if one is not. `settings get` shows each:
- **IGMP Snooping** (`igmp`)
- **Multicast Filtering** (`multicast-filter`)
- **DHCP Snooping** (`dhcp-snooping`)
- **Storm Control** (`storm`)
- **DoS Protection** (`dos`)
- **Quality of Service (QoS)** (`qos`)
- **Loopback Detection (LBD)** (`loops`)
- **Link Layer Discovery Protocol (LLDP)** (`lldp`)

### Physical Port Management
While explicitly disabling disconnected ports (`set ports.PORT enable=off --yes`) completely eliminates idle PHY power draw, it breaks plug-and-play functionality because the port will not detect when a cable is inserted.
- **Recommendation**: To maintain convenience without sacrificing too much efficiency, leave all unused physical ports **Enabled**. Their power draw with EEE disabled was not measured.
- **Note**: Logical trunk/aggregation ports (t1-t8) cannot be disabled via the port API and will return API errors if attempted.

### Thermal Mitigation
- **Passive Cooling**: The TEG-3102WS is a fanless model. Internal CPU load and power draw directly dictate the chassis temperature. It has no temperature sensor: `sensorType` of `/api/system/boardinfo` is `NONE` *(measured)*, so the 0 degrees of the API mean nothing.
- **Physical Clearance**: The switch requires at least 10cm (4 inches) of physical clearance at the front and rear for passive ventilation.
- The model has no Power over Ethernet, although the manual covers models that do.

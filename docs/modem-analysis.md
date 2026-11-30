# Modem Analysis: Netgear CM3000

**Retired.** See the note in [`modem-basics.md`](modem-basics.md). The diagnostic findings below do not
apply to the current network, and nothing here can be checked any more.

**Evidence.** What is marked *observed* agrees with a sample that was very likely captured from the modem in
May 2026. The samples are in `crates/netgear-cm3000-config/tests/support/mod.rs`. They are shortened, some are
partly filled with zeros, and MAC addresses are made up. Everything else was written down without keeping a
sample. That includes the names of pages, endpoints and form fields, except for the endpoint of `SetPassword`.

## HTML Pages Inventory

### Core Pages
- **Login.htm**: The initial landing page for authentication.
- **index.htm**: The main frame/container for the authenticated session (often redirects if accessed directly).
- **DashBoard.htm**: High-level status overview of the modem.
- **DocsisStatus.htm**: Detailed DOCSIS signal levels, channel lock status, and startup procedure.
- **eventLog.htm**: System events and diagnostic messages from the cable modem.
- **PortTrunking_setting.htm**: Configuration for Ethernet Port Aggregation (LACP).
- **downloadDebugLog.htm**: Initiates the export of diagnostic log files.
- **DocsisOffline.htm**: Shown when the modem is searching for a signal or offline.
- **RouterStatus.htm**: Advanced gateway status summary; contains controls for Reboot and Factory Reset.
- **SetPassword.htm**: Page for changing the admin password.
- **WebServiceManagement.htm**: Local management settings, including "Force to use HTTPS".
- **NETGEAR_CM3000-Console.log**: Binary/encrypted debug log file.

## Endpoints & Form Inventory

### Mandatory Parameters
For any automated interaction, the following must be provided:
- **`id` (Query Parameter)**: A dynamic session ID found in the `<form>`'s `action` attribute. It varies per page load.
- **`XSRF_TOKEN` (Cookie)**: A security token set as a cookie (e.g., `XSRF_TOKEN=12345678`). It must be sent back as a cookie with all later requests. A cookie jar does that. Pages can replace it, so the first value must not be kept.

### POST Endpoints (/goform/)

#### **Login**
- **Source Page**: `Login.htm` (or `/`)
- **URL**: `/goform/Login?id=<DynamicID>`
- **Variables**:
    - `loginName`: The admin username. Known value: `admin`.
    - `loginPassword`: The admin password, in clear text.
- **Purpose**: Establishes an authenticated session.
- **Not known**: The answer to a wrong password, whether the modem locks out repeated failures, how many sessions
  it has, and how long they last. No logout is known.

#### **RouterStatus**
- **Source Page**: `RouterStatus.htm` (or the ADVANCED tab)
- **URL**: `/goform/RouterStatus?id=<DynamicID>`
- **Variables**:
    - `buttonSelect`:
        - `2`: Reboot.
        - `3`: Factory Reset.
- **Purpose**: System administration tasks (Reboot/Reset).

#### **DocsisStatus**
- **Source Page**: `DocsisStatus.htm`, which the web UI's menu calls Cable Connection
- **URL**: `/goform/DocsisStatus?id=<DynamicID>`
- **Variables**:
    - `Startupfreq`: The starting frequency for downstream channel scanning (in Hz). The manual says to only enter what the provider asks for (p. 17).
    - `buttonHit`: `Apply`.
    - `buttonValue`: `Apply`.
- **Purpose**: Manually specifying the initial frequency for DOCSIS synchronization.

#### **SetPassword**
- **Source Page**: `SetPassword.htm`
- **URL**: `/goform/SetPassword?id=<DynamicID>`
- **Variables**:
    - `sysOldPasswd`: Current admin password.
    - `sysNewPasswd`: New admin password.
    - `sysConfirmPasswd`: Confirmation of the new password.
    - `strcheckPassRec`: `on` or `off` (Enable/Disable password recovery).
    - `checkPassRec`: `1` or `0` (Enable/Disable password recovery).
    - `question1`, `answer1`, `question2`, `answer2`: Recovery questions and answers.
    - `timestamp_value`: A timestamp string (e.g., JS `Date().toString()`). What the modem does with it is not
      known. The Rust tool sends a constant.
    - `buttonHit`: `cfAlert_Apply`.
    - `buttonValue`: `Apply`.
- **Purpose**: Updates the `admin` account password and configures recovery. Passwords have 6 to 32 characters
  (manual, p. 14). The default one is printed on the label.
- **Observed**: `<form id="target" method="POST" action="/goform/SetPassword?id=123456789">`, with another number.

#### **eventLog**
- **Source Page**: `eventLog.htm`
- **URL**: `/goform/eventLog?id=<DynamicID>`
- **Variables**:
    - `buttonHit`: The name of the button triggered. Known values:
        - `docsDevEvControl.0`: Clears the log.
        - `refresh`: Refreshes the log view.
    - `buttonValue`: The internal action code. Known values:
        - `1`: Triggered by "Clear Log".
        - `Refresh`: Triggered by "Refresh".
- **Purpose**: Manages the system event log state. The Rust tool uses neither. Nobody is known to have tried
  clearing the log.

#### **PortTrunkingSetting**
- **Source Page**: `PortTrunking_setting.htm`
- **URL**: `/goform/PortTrunkingSetting?id=<DynamicID>`
- **Variables**:
    - `ptk_radio`: The LACP mode. Known values:
        - `disable`: Port aggregation off.
        - `dynamic`: LACP (IEEE 802.3ad) on.
    - `pTrunking_nv`: The *previous* state (must be sent to toggle). Its values are not known. The Rust tool sends
      the opposite of the new state, in the words of `ptk_radio`.
    - `buttonHit`: `Apply`.
    - `buttonValue`: `Apply`.
- **Purpose**: Configures Ethernet Port Aggregation (LACP) of LAN ports 1 and 2. It is off by default, and LAN
  port 2 must not be used then. When it is on and the other side does not support it, LAN port 2 passes no
  traffic (manual, p. 19).

#### **WebServiceManagement**
- **Source Page**: `WebServiceManagement.htm`
- **URL**: `/goform/WebServiceManagement?id=<DynamicID>`
- **Variables**:
    - `local_https_enable`: `1` (Enable) or `0` (Disable).
    - `local_https_check`: `local_https_mg` (only if enabling).
    - `buttonHit`: `Apply`.
    - `buttonValue`: `Apply`.
- **Purpose**: Manages local web service settings, specifically forcing HTTPS. The Rust tool only speaks HTTP and
  would lock itself out, so it does not use this.

The modem was also seen to have hidden inputs, so some of the lists of variables above may be incomplete.

## Guidance for AI Automation

### 1. Handling Authentication & Session
The modem uses a stateful session identified by a cookie and a dynamic form ID.
- **Initial Step**: Perform a `GET /` to obtain the `XSRF_TOKEN` cookie and the dynamic `id` from the login form's `action` attribute.
- **Authentication**: `POST /goform/Login?id=<ID>` with `loginName=admin` and `loginPassword=<PASSWORD>`.
- **Persistence**: Use a cookie jar for all subsequent requests.
- **Referer Requirement**: Most pages require a `Referer` header pointing to the page containing the form or `index.htm`.

### 2. Data Extraction Pattern
The modem does not use REST/JSON. Instead, it employs **Dynamic JavaScript Injection** and **Server-Side HTML Generation**:

#### **JavaScript Injection (InitTagValue)**
Most status data is stored in a `tagValueList` variable inside a script block.
- **Pattern**: `(?s)function InitTagValue\(\).*?var tagValueList = '([^']*)';` (observed). Stop at the next
  `function`, which has a list of its own. Values can be HTML, such as `&nbsp;`. All captured lists end with a
  `|`, which no value follows. The captured list of `DocsisStatus.htm` has 17 values.
- **Dashboard (`DashBoard.htm`) Indices** (written down, no sample):
    - `1`: Connection Status (e.g., "Good", "Poor").
    - `30`: Cable Modem IP Address.
- **DOCSIS (`DocsisStatus.htm`) Indices** (observed):
    - `10`: Current System Time.
    - `14`: System Up Time.
    - `0` to `9` look like the rows of the Startup Procedure (manual, p. 15). That is a guess.

#### **JavaScript Injection (Bonded Channels)**
Detailed channel tables are populated via specialized functions:
- `InitDsTableTagValue()`: Downstream Bonded Channels.
- `InitUsTableTagValue()`: Upstream Bonded Channels.
- `InitDsOfdmTableTagValue()`: Downstream OFDM Channels.
- `InitUsOfdmaTableTagValue()`: Upstream OFDMA Channels.

These functions contain a `tagValueList` where the first element is the number of rows, followed by N rows of fixed-length data.
- **DS Row Length** (observed): 9 fields (Channel, Lock Status, Modulation, ID, Freq, Power, SNR, Correctables, Uncorrectables). Power and SNR have no unit in the list. They are likely dBmV and dB.
- **US Row Length** (observed): 7 fields (Channel, Lock Status, Type, ID, Symbol Rate, Freq, Power). Power has its unit.
- **OFDM and OFDMA**: The length and the columns of their rows are not known.
- The modem has up to 32 SC-QAM and 2 OFDM channels downstream, and 8 SC-QAM and 2 OFDMA channels upstream (manual, p. 27). No full table was kept.

#### **Event Logs (xmlFormat)**
Logs are embedded as an XML-like string in the `xmlFormat` variable in `eventLog.htm`.
- **Format** (observed): `<tr><docsDevEvTime>...<\/docsDevEvTime><docsDevEvLevel>...<\/docsDevEvLevel><docsDevEvText>...<\/docsDevEvText><\/tr>`
- **Parsing**: Use regex to extract the time, priority, and text from each `<tr>` block. A block that does not
  have exactly these is not known, and should not be shown as if it were.

#### **HTML Scraping fallback**
Some fields (like MAC Address on `RouterStatus.htm`) are best retrieved by scraping the HTML elements directly using IDs like `#InternetMAC`, `#InternetIP`, etc.

## Management Avenues

### Rust Management Tool (`netgear-cm3000-config`)
[`crates/netgear-cm3000-config`](../crates/netgear-cm3000-config/README.md) is a library and a command-line tool. It
reads the dashboard, the DOCSIS status and the event log, shows any page as it is, and can send a reboot, a factory
reset, and changes of the password, the starting frequency and LACP.

Its changes were never confirmed on the modem, as far as is known, and it cannot confirm them either. The version that
existed while the modem was in use could not even send some of them. Its commands for LACP and forced HTTPS crashed in
debug builds, which is what `cargo run` makes, and release builds could only switch both off. So `ptk_radio=dynamic`
and `local_https_enable=1` were never sent by the tool. The README says what was observed, what is only written down,
and how to test the tool if the modem is ever used again.

### Reset Button and Factory Reset
A factory reset takes about a minute. The manual (p. 21) warns not to interrupt it, not even by loading another page,
as that can corrupt the firmware. If the modem answers the form with a redirect, do not follow it. The tool does not.
Holding the button on the back of the modem does the same. The password is then the one on the label.

## Diagnostic Findings (Project Specific)

The modem was analyzed in May 2026, while it was in use:
1.  **Poor Signal Levels**:
    - Downstream Power: ~-15 dBmV (Optimal: 0 +/- 7).
    - Upstream Power: ~58.5 dBmV (Optimal: < 50).
2.  **Frequent T3 Timeouts**: The logs were saturated with "No Ranging Response received - T3 time-out", which were likely caused by the high upstream transmit power required to reach the CMTS through line noise or attenuation.
3.  **Partial Service**: The modem often entered "Partial Service" mode on the upstream due to its inability to maintain locks on all channels at these power levels.

## Reverse Engineering Guide for AI Agents

To uncover additional features or deeper diagnostic data from this modem, future AI agents should follow these specialized strategies.

### 1. Static Analysis of HTML and JavaScript
The modem's logic is heavily reliant on server-side injection into static HTML templates.

- **Identify POST Endpoints**: Grep the source code for `goform`. Every administrative action is a POST to `/goform/<Action>`.
- **Session ID Pattern**: Note the `?id=` query parameter in form actions. This is dynamic and must be scraped from the current page before every POST.
- **Data Mapping**: Look for functions like `InitTagValue()` or `InitUpdateView()`. These functions map pipe-separated indices in a `tagValueList` string to specific UI elements (e.g., `tagValues[10]` -> `CurrentSystemTime`).
- **Table Construction**: Technical tables (like bonded channels) are often built in JS using a leading "count" field followed by N rows of fixed-length data. Search for `InitDsTableTagValue` for the primary example.
- **Hidden Inputs**: Always check the `<form>` blocks for `<input type="hidden">`. The modem frequently uses these to track internal state or "previous" values (e.g., `pTrunking_nv` in port aggregation).

### 2. Dynamic Exploration with Chrome DevTools
Using a live browser context is the most effective way to see the modem's "true" state.

- **Form Discovery**: Use `evaluate_script` to execute `document.forms` and dump all inputs, actions, and methods. This bypasses any obfuscation or complex JS-based form construction.
- **Global Variable Inspection**: Check the state of the `window` object. Variables like `tagValueList` or `xmlFormat` are often populated once per page load and represent the raw backend data before JS formatting.
- **Interception and Observation**:
    - Use `click` on an "Apply" button, then immediately use `list_network_requests` to see the outgoing POST body and headers.
    - Check for `302 Found` redirects, which often indicate a successful administrative action even if the page content doesn't immediately change.
- **State Change Verification**: After a configuration POST, navigate back to the summary page and use `evaluate_script` to check if the relevant field in `tagValueList` has updated.
- **UI Scraping fallback**: If the JS mapping is too complex, use `take_snapshot` to get the accessibility tree. Identifying an element by its text label and then finding its UID is a reliable way to map backend values to human-readable names.

## Resource and Power Management

A review of the Netgear CM3000 manual (chapters 2 to 4) and its administrative interface revealed no software-configurable power-saving features. Unlike advanced switches that support Energy Efficient Ethernet (EEE), the cable modem operates at a constant baseline power to maintain its DOCSIS carrier locks.

- **Overheating Mitigation**: The manufacturer explicitly notes that if the Power LED lights solid red, the modem is overheating. The only supported resolution is to physically disconnect the power adapter, allow the unit to cool for some minutes in a well-ventilated area, stand it upright, and reconnect it (p. 23).

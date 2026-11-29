# ClickFix: The Fake CAPTCHA Trap

**Platform:** SOC Simulator  
**Scenario type:** Endpoint investigation / social engineering  
**Status:** Investigation findings documented — containment decision identified

## 1. Executive summary

HR reported that employee Anita Garcia's workstation **corp-wks-102** was behaving unusually after she visited a website displaying a fake CAPTCHA verification. The page reportedly instructed her to use the Windows Run dialog to paste and execute a command.

Initial SIEM/XDR telemetry shows a suspicious website visit, a script placing text into the clipboard without a preceding user copy action, and a subsequent PowerShell process launched by `explorer.exe`. This is consistent with a ClickFix-style social-engineering execution chain. The payload, impact, and full scope remain under investigation.

## 2. Incident context

| Field | Value |
|---|---|
| User | Anita Garcia (`anita.garcia`) |
| Hostname | `corp-wks-102` |
| IP address | `10.0.1.135` |
| Lure domain | `eemmbryequo[.]shop` |
| Payload delivery domain (briefing) | `promptcraft[.]online` |
| Technique | ClickFix / fake CAPTCHA social engineering |
| Initial reported timeframe | Yesterday afternoon (relative to scenario ticket) |
| Investigation status | In progress |

## 3. ClickFix technique (scenario briefing)

The simulator explains ClickFix as a social-engineering technique in which a fake verification page directs a visitor to perform keystrokes that paste and execute a prepared command. In this scenario, the page's JavaScript reportedly prepared a PowerShell command, and the user was instructed to invoke the Windows Run dialog and paste it.

The key detection opportunity is endpoint behavior: suspicious shell/process execution initiated through the desktop/Run workflow, together with browser and clipboard telemetry—not simply a downloaded attachment.

## 4. Initial evidence — SIEM/XDR telemetry

The scenario's SIEM viewer shows four events:

| Timestamp | Severity | Source | Recorded activity | Analyst interpretation |
|---|---|---|---|---|
| 2025-05-03 11:04:05 | Info | `xdr-browser-monitor` | `msedge.exe` navigated to `https://bing.com/search` | Routine browsing, baseline context |
| 2025-05-03 11:05:40 | Low | `xdr-browser-monitor` | `msedge.exe` navigated to `eemmbryequo[.]shop`; page presented a “Verify You Are Human” check | Suspicious lure site visit |
| 2025-05-03 11:05:44 | High | `xdr-browser-monitor` | Script called `navigator.clipboard.writeText` and placed 174 bytes into clipboard; no user copy action preceded it | Suspicious clipboard manipulation; likely command staging |
| 2025-05-03 11:06:12 | High | `xdr-process-monitor` | `powershell.exe` created with parent `explorer.exe`; described as launched from Run dialog by logged-on user | User-mediated shell execution shortly after clipboard staging |

**Evidence limitations:** The displayed records establish the activity listed above, but the actual clipboard content, full PowerShell command line, child processes, payload details, and network destination IP have not yet been examined.

## 5. Initial timeline

| Time (2025-05-03) | Event | Evidence source |
|---|---|---|
| 11:04:05 | User browser searches on Bing | Browser monitor |
| 11:05:40 | Browser visits fake CAPTCHA site | Browser monitor |
| 11:05:44 | Page script writes 174 bytes to clipboard without preceding user copy action | Browser monitor |
| 11:06:12 | PowerShell process created; parent is `explorer.exe` | Process monitor |

## 6. Indicators identified so far

Indicators are defanged for safe publication.

| Indicator | Type | Context | Evidence |
|---|---|---|---|
| `eemmbryequo[.]shop` | Domain | Fake CAPTCHA lure site | Browser navigation event |
| `promptcraft[.]online` | Domain | Reported payload retrieval source | Scenario briefing; not yet validated in detailed telemetry |
| `corp-wks-102` | Host | Affected workstation | Scenario ticket and telemetry |
| `10.0.1.135` | IPv4 | Workstation IP | Scenario briefing |

## 7. Preliminary assessment

- **Incident classification:** Suspected ClickFix/social-engineering-driven command execution.
- **Disposition:** Suspicious; continue investigation. Do not close as benign.
- **Severity:** Preliminary high priority based on high-severity clipboard and process telemetry. Final severity depends on payload behavior, impact, and scope.
- **Escalation:** Recommend escalation/continued investigation to incident response or Tier 2 due to evidence of command execution and reported payload retrieval.
- **Containment:** Consider isolating the endpoint according to organizational incident-response policy while validating the scope and impact. This is a recommendation, not a recorded simulator action.

## 8. Investigation tasks remaining

1. Inspect the clipboard contents / executed PowerShell command.
2. Identify the malicious library or payload and determine its behavior.
3. Trace the payload download and identify the source IP using evidence.
4. Identify command-and-control destination(s).
5. Investigate credential theft and other host impact indicators.
6. Confirm affected scope, determine containment steps, and document lessons learned.
7. Map confirmed behaviors to MITRE ATT&CK and propose detection improvements.

## 9. Detection opportunities (initial hypotheses)

These are investigation leads, not validated detection rules:

- Browser process writes clipboard content unexpectedly in a suspicious verification flow.
- User-launched PowerShell shortly after visiting a suspicious site.
- PowerShell launched through `explorer.exe`/Run workflow with unusual command-line or network behavior.
- Correlate browser activity, clipboard telemetry, process creation, and outbound network events by host and time window.

## 10. Lessons learned

To be completed after the full scenario is investigated.

## 11. Additional findings — payload delivery, C2, and persistence

### Payload hosting server

Sysmon Event ID 3 recorded the following outbound connection:

- **Timestamp:** 2025-05-03 11:06:15
- **Process:** `powershell.exe`
- **Destination:** `185.91.69.119:443`
- **Domain:** `promptcraft.online`
- **Purpose:** Payload download

**Confirmed payload hosting IP:** `185.91.69.119`  
**Defanged:** `185.91.69[.]119`

### Command-and-control / credential exfiltration

The firewall recorded an allowed outbound TLS session:

- **Timestamp:** 2025-05-05 10:30:00
- **Source:** `10.0.1.135:50788`
- **Destination:** `185.147.124.40:443`
- **Application:** `ssl`
- **TLS SNI:** `graph.microsoft.com`

The scenario associates this connection with `cleanuploader.exe` and credential exfiltration.

**Confirmed C2 / exfiltration destination IP:** `185.147.124.40`  
**Defanged:** `185.147.124[.]40`

**Analyst note:** TLS SNI is client-supplied metadata. The value `graph.microsoft.com` does not prove that the destination is genuine Microsoft infrastructure. Assess the destination IP alongside process context, timing, and other connection evidence.

### Process execution chain

The XDR process tree records this sequence:

1. `explorer.exe` (PID 1000) — interactive user context (`CORP\\anita.garcia`).
2. `powershell.exe` (PID 1001) — hidden PowerShell with `-ExecutionPolicy Bypass`, downloading and executing `l6E.ps1` from `promptcraft.online`.
3. `mshta.exe` (PID 1002) — launched with `eemmbryequo[.]shop/index.hta`.
4. `regasm.exe` (PID 1003) — invoked with `/U` and the path to `l6E.exe`; associated with loading the malicious library.
5. `cleanuploader.exe` (PID 1004) — launched with `--target chrome --exfil c2-channel`.

### Persistence evidence

XDR registry monitoring recorded a value set at **2025-05-03 11:12:20**:

- **Registry value:** `HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\ChromeUpdater`
- **Data:** `C:\\Users\\anita.garcia\\AppData\\Local\\Temp\\cleanuploader.exe`
- **Description:** Autostart persistence; parent `regasm.exe`

This Run-key value is configured to launch `cleanuploader.exe` at the user's next logon. Terminating the process alone would not remove this persistence mechanism.

### Containment decision

**First action selected:** Isolate `corp-wks-102` from the network using XDR host isolation.

Rationale:
- The endpoint has a suspicious outbound C2/exfiltration channel.
- Chrome's credential store was accessed by `cleanuploader.exe`.
- A Run-key persistence mechanism is present.
- Isolation interrupts further network communication while the incident is investigated.

After isolation, recommended follow-up includes preserving evidence, validating isolation, assessing and resetting/revoking potentially exposed credentials, removing malware and persistence through approved procedures, checking for lateral movement and other affected hosts, and planning controlled recovery. These are recommendations, not claims that those actions have already been performed.

### Updated investigation status

- [x] Identify malicious DLL: `Microsoft.Runtime.dll`
- [x] Identify payload hosting IP: `185.91.69.119`
- [x] Identify C2 / exfiltration IP: `185.147.124.40`
- [x] Identify Run-key persistence
- [x] Determine first containment action: XDR network isolation of `corp-wks-102`

### Lessons learned

- ClickFix shifts detection from downloaded attachments to user-mediated command execution and endpoint behavior.
- LOLBins such as `mshta.exe` and `regasm.exe` require behavioral monitoring; legitimate Microsoft binaries can be abused.
- A familiar-looking filename is not proof of legitimacy. Validate path, signature, provenance, process context, and behavior.
- Correlating browser, process, file, registry, and network telemetry creates a stronger incident narrative.
- Treat TLS SNI as client-asserted metadata, not authoritative proof of service identity.
- Inspect persistence locations; terminating a process alone does not eradicate malware.
- Network isolation is the appropriate first containment action in this scenario because suspicious communication and persistence are present.

## 12. Sources and assistance

- SOC Simulator scenario briefing and SIEM/XDR records shown in the challenge.
- Walkthroughs/hints or external assistance: disclose here if used.

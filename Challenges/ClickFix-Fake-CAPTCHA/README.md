# ClickFix: The Fake CAPTCHA Trap

**Platform:** SOC Simulator  
**Scenario type:** Endpoint investigation / social engineering  
**Status:** In progress — initial triage documented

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

## 11. Sources and assistance

- SOC Simulator scenario briefing and SIEM/XDR records shown in the challenge.
- Walkthroughs/hints or external assistance: disclose here if used.

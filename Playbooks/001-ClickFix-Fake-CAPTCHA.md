# Playbook 001 — ClickFix: Fake CAPTCHA / Malicious Copy-and-Paste

> **Case:** TryHackMe SOC Simulator — Task 1  
> **Incident date in evidence:** 2025-05-03 to 2025-05-04  
> **Classification:** ClickFix-style social engineering followed by suspicious PowerShell and payload execution  
> **Initial priority:** High — validate and escalate based on endpoint evidence  
> **Scope:** Training-lab scenario. Indicators below are specific to this case and must not be treated as universal blocklists.

## 1. Incident summary

Anita Garcia (`anita.garcia`) on workstation `corp-wks-102` (host IP `10.0.1.135`) visited a fake CAPTCHA page at `eemmbryequo.shop`. Browser telemetry recorded the page writing 174 bytes to the clipboard. Shortly afterward, PowerShell was launched with `explorer.exe` as its parent, consistent with the user being instructed to paste and execute a command through the Windows Run dialog.

Subsequent evidence showed a payload chain involving `l6E.ps1`, `l6E.exe`, `mshta.exe`, and `regasm.exe`. An unsigned DLL, `Microsoft.Runtime.dll`, was loaded from the user's Temp directory. Later, `cleanuploader.exe` accessed Chrome's `Login Data` database.

The evidence supports malicious execution and browser-credential targeting. **Successful credential theft or exfiltration is not established by the evidence summarized here.**

## 2. Case facts and indicators

| Type | Value | Evidence / qualification |
|---|---|---|
| User | Anita Garcia (`anita.garcia`) | Scenario telemetry |
| Host | `corp-wks-102` | Scenario telemetry |
| Host IP | `10.0.1.135` | Scenario telemetry |
| Initial lure domain | `eemmbryequo.shop` | Fake CAPTCHA visit / Sysmon evidence |
| Payload domain | `promptcraft.online` | DNS/network evidence associated with payload retrieval |
| Payload IP | `185.91.69.119` | Connection to payload infrastructure |
| Script | `l6E.ps1` | Download/execution chain |
| Executable | `C:\\Users\\anita.garcia\\Downloads\\l6E.exe` | File/process evidence |
| DLL | `C:\\Users\\anita.garcia\\AppData\\Local\\Temp\\Microsoft.Runtime.dll` | Unsigned DLL loaded through `regasm.exe` |
| Later executable | `cleanuploader.exe` | Process evidence; accessed Chrome Login Data |

Do not add an IP for command-and-control or claim confirmed exfiltration unless separate network or endpoint evidence establishes it.

## 3. Attack timeline

All times are from the scenario telemetry. Confirm the timezone before correlating with external systems.

| Timestamp | Observed event | Analyst interpretation |
|---|---|---|
| 2025-05-03 11:04:05 | Bing navigation | Baseline browsing immediately before the lure |
| 2025-05-03 11:05:40 | Visit to `eemmbryequo.shop` | Fake CAPTCHA lure |
| 2025-05-03 11:05:44 | Page script called `navigator.clipboard.writeText`; 174 bytes written | Suspicious clipboard staging |
| 2025-05-03 11:06:12 | `powershell.exe` created with parent `explorer.exe` | Consistent with command pasted into Windows Run |
| 2025-05-03 11:06:15 | PowerShell connected to payload infrastructure | Network activity associated with payload retrieval |
| Later in chain | `l6E.ps1` followed by `l6E.exe` | Script and executable stages |
| Later in chain | `mshta.exe` and `regasm.exe` execution | Investigate proxy execution / signed binary abuse |
| 2025-05-03 11:11:58 | `regasm.exe` loaded unsigned `Microsoft.Runtime.dll` from user Temp | Strong malicious execution indicator |
| 2025-05-03 11:12:10 | `cleanuploader.exe` executed | Investigate credential collection behavior |
| 2025-05-04 01:59:59 | Chrome `Login Data` accessed | Browser credential-store targeting; determine what data was read and whether it left the host |

The available notes do not provide exact timestamps for every intermediate process event. Preserve that uncertainty rather than interpolating times.

## 4. Triage and validation

### Trigger conditions

Prioritize investigation when one or more of these signals occur together:

- A browser visits a CAPTCHA/verification page with a suspicious reputation.
- Browser or script telemetry records an unexpected clipboard write.
- `explorer.exe` launches PowerShell shortly after the browser event.
- PowerShell retrieves a script or executable from an unusual external domain.
- `mshta.exe` or `regasm.exe` loads content from a user-writable directory.
- An unfamiliar process accesses browser credential databases.

A single signal is not sufficient to confirm ClickFix. Correlate user, host, time, process ancestry, file activity and network telemetry.

### Evidence to collect

1. Browser history, URL/DNS records and clipboard-related telemetry.
2. Process creation records, including image, command line, parent process, user and hashes.
3. PowerShell operational/script-block logs where enabled.
4. File creation and download metadata for `l6E.ps1`, `l6E.exe`, the DLL and `cleanuploader.exe`.
5. DLL load events and signer information.
6. DNS, proxy, firewall and EDR network records for `promptcraft.online` and `185.91.69.119`.
7. Access details for Chrome `Login Data`, plus evidence of outbound transfer.
8. Relevant authentication events after the suspected credential access.

Preserve original timestamps, event IDs, command lines and hashes in the case notes. Do not execute recovered payloads on a production endpoint.

## 5. Investigation workflow

### Step A — Confirm the initial lure

- Confirm the affected user and endpoint.
- Establish the browser visit to `eemmbryequo.shop`.
- Validate the 174-byte clipboard write at 11:05:44.
- Determine whether the clipboard content can be recovered safely from available telemetry.

### Step B — Reconstruct execution

- Pivot from the 11:06:12 PowerShell process.
- Review its complete command line, parent process and user context.
- Trace the `l6E.ps1` to `l6E.exe` sequence.
- Follow child processes and loaded modules, especially `mshta.exe` and `regasm.exe`.
- Verify the unsigned DLL path, hash and signer status.

### Step C — Assess credential exposure

- Confirm which process accessed Chrome `Login Data`.
- Establish whether the process read, copied, staged or transmitted credential material.
- Review outbound network events and authentication logs for affected accounts.
- Treat credential compromise as suspected until corroborated; reset credentials and revoke sessions when incident policy and evidence warrant it.

### Step D — Determine scope

- Hunt for the same domains, IP, filenames, hashes and process behaviors across other endpoints.
- Identify additional users who visited the lure.
- Check whether any other browser profiles or credential stores were accessed.
- Record confirmed affected assets separately from potential exposure.

## 6. MITRE ATT&CK mapping

| Technique | Mapping | Why it is relevant |
|---|---|---|
| User Execution: Malicious Copy and Paste | T1204.004 | User is induced to paste and execute attacker-provided clipboard content |
| PowerShell | T1059.001 | PowerShell is used in the execution chain |
| System Binary Proxy Execution: Regsvcs/Regasm | T1218.009 | `regasm.exe` is observed loading an unsigned DLL; validate exact behavior before final mapping |
| Ingress Tool Transfer | T1105 | Payload retrieval is observed; retain only if download evidence is part of the case record |
| Credentials from Password Stores | T1555 | Chrome Login Data access indicates browser credential-store targeting; successful extraction is not yet proven |

ATT&CK mappings describe observed or suspected behaviors, not proof that every technique completed successfully.

## 7. Containment and recovery

Follow the organization's incident-response authority and evidence-preservation requirements.

1. Isolate `corp-wks-102` from the network while preserving EDR/forensic access.
2. Preserve volatile and disk evidence where feasible before destructive remediation.
3. Block confirmed malicious domains, IPs, URLs and file hashes using approved controls.
4. Stop malicious processes and quarantine artifacts after evidence capture.
5. Review browser credential access and outbound traffic to assess exposure.
6. From a known-clean device, reset credentials that may have been exposed and revoke active sessions/tokens as appropriate.
7. Hunt across the environment for matching indicators and behavior.
8. Reimage or restore the endpoint if integrity cannot be established.
9. Verify endpoint health, security-agent status and absence of recurring indicators before returning it to service.

## 8. Escalation criteria

Escalate to Tier 2 / Incident Response when:

- PowerShell execution is linked to the fake CAPTCHA and clipboard event.
- A downloaded payload or suspicious executable is confirmed.
- A signed Windows utility loads an unsigned DLL from a user-writable path.
- Browser credential stores are accessed by an untrusted process.
- Suspicious outbound transfer or account misuse is detected.
- Additional endpoints or users may be affected.

## 9. Detection ideas

Correlate these events within a short time window rather than alerting on each behavior independently:

- Browser visit to a newly observed or suspicious domain.
- Unexpected clipboard write by the browser.
- `explorer.exe` spawning PowerShell.
- PowerShell network retrieval followed by a downloaded executable.
- `mshta.exe` / `regasm.exe` loading code from user-writable paths.
- Non-browser processes accessing browser credential databases.

Tune detections against known administrative scripts and legitimate software. Collect process command lines, parent process, signer, file hash, destination domain/IP and user/host identity.

## 10. Metrics

Record timestamps from the actual alert and case-management system:

- **MTTD:** earliest malicious activity to detection/alert creation.
- **MTTA:** alert creation to analyst acknowledgement.
- **MTTR:** use the team's defined endpoint consistently (for example, acknowledgement to containment, or incident open to resolution). State which definition is used.
- **Containment time:** incident declaration to isolation/blocking completion.

Do not calculate these metrics from the attack timeline alone; the alert, acknowledgement, containment and resolution timestamps are required.

## 11. Closure assessment

**Disposition:** Escalate as a high-priority suspected malware infection with browser credential-store targeting.

**Confirmed from the summarized evidence:** fake CAPTCHA visit, clipboard write, suspicious PowerShell launch, payload chain, unsigned DLL load, execution of `cleanuploader.exe`, and Chrome Login Data access.

**Not established by the summarized evidence:** successful credential exfiltration, successful account takeover, persistence, or a confirmed command-and-control session. These require additional corroborating telemetry.

## 12. Analyst learning points

- ClickFix abuses user trust and legitimate Windows interaction paths.
- Clipboard activity plus subsequent PowerShell execution is more meaningful than either event alone.
- Parent-child process relationships and DLL load paths are essential to reconstructing execution.
- Access to a credential database is an exposure indicator, not automatic proof of theft.
- Strong incident reports separate observed facts, analyst assessment and unresolved questions.

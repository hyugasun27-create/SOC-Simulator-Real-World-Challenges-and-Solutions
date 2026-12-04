# MFA Fatigue — The Notification Flood

> **Training portfolio:** Simulated SOC investigation, not a production incident. Times and indicators are from the scenario telemetry. This report separates observations from interpretation and recommendations.

## Executive summary

A Dropbox-themed phishing lure led to an AiTM-style credential/session capture flow targeting `nora.beckett`. Five MFA prompts were denied before a sixth was approved. A token-based sign-in was followed by suspicious execution on `corp-wks-042`, C2 communication, host reconnaissance and remote activity against `WS-MKT-02` using NTLM hash material. The simulator's XDR/network event reported approximately **4.2 GB of outbound transfer** to the C2 infrastructure over six hours.

The reported transfer creates a potential confidentiality impact. The exact files and data classification were not established in the evidence summary, so this report does not claim a confirmed regulated-data breach. Containment steps below are recommendations unless separately verified in platform records.

## Incident at a glance

| Field | Finding |
|---|---|
| Scenario | MFA Fatigue — The Notification Flood |
| Affected user | `nora.beckett` |
| Initial workstation | `corp-wks-042` (`10.0.2.219`) |
| Remote target with successful activity | `WS-MKT-02` (`10.0.1.112`) |
| Main behaviors | Phishing/AiTM, MFA fatigue, suspicious endpoint execution, C2, hash-based remote authentication, WMI activity, staging and reported transfer |
| Assessment | High-priority simulated incident; data scope requires validation |

## Attack timeline

| Time | Observed event | Meaning |
|---|---|---|
| 14:22 | Dropbox-themed email from `dropbox-notify@drbx-share[.]com`; subject referenced a shared Q2 Revenue Forecast | Phishing lure |
| 14:25 | Redirect from `drbx-share[.]com` to `flowerstorm-auth[.]net` | Suspicious AiTM-style flow |
| 14:26:02–14:27:08 | Five MFA prompts denied | Repeated authentication pressure |
| 14:27:31 | Sixth prompt approved | User approval after repeated prompts |
| 14:28:05 | Token-based logon from `198[.]88[.]230[.]252` | Successful session use |
| 14:30:18 | Unsigned `adversary-ai-agent.exe` executed from the user's Temp directory | Suspicious endpoint execution |
| After execution | Agent connected to `103[.]112[.]22[.]236:8443`, associated with `c2[.]flowerstorm-auth[.]net` | C2 communication |
| 14:52:18 | Agent spawned `cmd.exe` for identity, network and domain-group discovery | Reconnaissance |
| 14:56:40 | `certutil.exe` retrieved an embedded Python archive from the C2 domain | Tool download |
| 14:58:02 | Python launched `wmiexec.py` against `10.0.1.112` with NTLM hash material | Hash-based remote authentication attempt |
| 14:58:14 | SMB authentication to `10.0.1.112:445` accepted | Successful remote access |
| 15:00:42 | Remote file enumeration on `WS-MKT-02` | Remote discovery |
| 15:05:18 | Marketing data staged under `C:\Windows\Temp\staging\` | Data collection/staging |
| Later | XDR/network record reported 4.2 GB transferred to C2 over six hours | Potential exfiltration; content not established |

## Key findings

**Observed in supplied simulator telemetry**
- Five MFA denials followed by an approval and token-based logon.
- Unsigned executable launched from a user-writable Temp directory.
- Suspicious process communicated with scenario C2 infrastructure.
- Reconnaissance commands ran on the initial workstation.
- Python/Impacket-style `wmiexec.py` activity included NTLM hash material and targeted `10.0.1.112`.
- Timeline records accepted authentication, remote execution, enumeration and staging on `WS-MKT-02`.
- Network/XDR event reported approximately 4.2 GB transferred to the C2 destination.

**Not established**
- Exact files or business records in the reported transfer.
- Whether the transferred material was sensitive or regulated.
- Whether additional endpoints were successfully compromised.
- Whether persistence remained after observed activity.
- Whether recommended isolation, blocking, password reset or token revocation was actually performed.
- Malware hash and full forensic findings.

A DNS lookup alone does not prove compromise. The supplied DNS lookups for other workstations do not establish successful authentication or execution. Denied SMB attempts against HR and Sales systems are failed attempts, not proof of successful access.

## Manual investigation guide — reproduce the reasoning

Use the evidence in this order. The objective is to learn how to reach a conclusion, not memorize an answer.

1. **Identity/MFA:** Filter by user and time. Count denied prompts, locate approval and compare source IP, device and session fields.
2. **Email/web:** Inspect sender, subject, URL and redirect chain. Compare the destination with the claimed service.
3. **Endpoint:** Review process creation around the sign-in. Record image path, signer, command line, parent process, user and timestamp.
4. **Network:** Pivot from the suspicious process to destination IP/domain, port, direction, action and transfer volume.
5. **Reconnaissance:** Inspect child processes and command lines; explain what each command attempts to discover.
6. **Credential use:** Expand the full Python command line. Identify the tool, target and authentication method. Do not publish secret material.
7. **Lateral movement:** Correlate authentication, SMB, WMI/process and file events on the target. Separate accepted access from denied attempts and DNS-only observations.
8. **Collection/exfiltration:** Find staging paths and outbound-transfer records. Record volume, duration and what remains unknown about content.
9. **Scope:** Build a host matrix: DNS observed, authentication attempted, authentication accepted, execution observed, staging observed.
10. **Conclusion:** Label statements Observed, Inferred or Recommended and cite the supporting event/screenshot.

### Questions for a manual review

- What evidence demonstrates the MFA denial-to-approval sequence?
- Which process is the first suspicious endpoint execution after sign-in?
- Which process initiated the C2 connection?
- What command-line evidence supports hash-based authentication?
- Which remote host has accepted authentication plus subsequent execution evidence?
- Which hosts show only DNS lookup or failed access?
- What does the 4.2 GB metric prove, and what does it not prove?

## MITRE ATT&CK mapping

| Technique | Name | Evidence rationale |
|---|---|---|
| [T1621](https://attack.mitre.org/techniques/T1621/) | Multi-Factor Authentication Request Generation | Repeated prompts followed by approval |
| [T1550.002](https://attack.mitre.org/techniques/T1550/002/) | Pass the Hash | NTLM hash material used in remote authentication |
| [T1047](https://attack.mitre.org/techniques/T1047/) | Windows Management Instrumentation | `wmiexec.py` and remote command execution evidence |
| [T1041](https://attack.mitre.org/techniques/T1041/) | Exfiltration Over C2 Channel | XDR/network record reported transfer to C2; validate context |

**Mapping caution:** Do not assign T1021.002 (SMB/Windows Admin Shares) solely because TCP/445 appears. Require evidence identifying the administrative share or technique.

## Business impact

The simulator reports 4.2 GB of outbound transfer to C2. This warrants prompt data-owner and privacy assessment. The actual contents, sensitivity, ownership and regulatory status of the transferred material were not established in the available summary. The compromised identity and remote workstation activity also create risks of unauthorized access, further credential abuse and business disruption.

## Recommended response

1. Isolate `corp-wks-042` and `WS-MKT-02` through EDR after validating asset identity and operational impact.
2. Revoke active sessions and refresh tokens; reset the affected password and re-enrol MFA.
3. Validate and block the C2 domain/IP through DNS security and perimeter controls; monitor for alternate infrastructure.
4. Preserve identity, email, endpoint, DNS, firewall and cloud audit evidence.
5. Rotate affected credentials and investigate hash reuse. Do not assume a password reset alone terminates all active sessions.
6. Hunt for the executable hash once acquired, related process ancestry, Python tooling and remote WMI activity.
7. Ask data owners to assess staged files and reconcile the reported transfer; involve privacy/legal teams if sensitive data may be involved.
8. Improve MFA protections with phishing-resistant methods and alerting on repeated denials followed by approval.

These are recommendations, not claims that actions were executed.

## AI-assisted SOC integration — design notes

AI should assist evidence correlation and drafting, not replace analyst verification.

- Normalize identity, email, endpoint, DNS, firewall and cloud events into a common schema.
- Preserve raw events and immutable event IDs.
- Generate a draft timeline where every claim cites an event/evidence ID.
- Separate Observed facts, Inferences, Unknowns and Recommended actions.
- Require human approval before account changes, host isolation or network blocks.
- Measure citation accuracy, unsupported-claim rate, precision/recall, false-positive rate and analyst review time.
- Never send raw credentials, tokens or reusable hashes to an LLM.

## Evidence register

Populate this table with sanitized simulator screenshots/exports. Do not fabricate evidence.

| ID | Source | Capture | Status |
|---|---|---|---|
| E-01 | Email/web | Phishing sender, subject and redirect chain | Attach sanitized screenshot |
| E-02 | Identity/MFA | Denials, approval and token logon | Attach sanitized screenshot |
| E-03 | Endpoint | Suspicious executable and command line | Attach sanitized screenshot |
| E-04 | Network/DNS | C2 destinations and transfer record | Attach sanitized screenshot |
| E-05 | Process/command line | Reconnaissance and Python/wmiexec invocation | Redact hash material |
| E-06 | Remote endpoint | Accepted access, execution and staging | Attach sanitized screenshot |

## Analyst learning outcomes

- Correlating identity, endpoint and network telemetry into a timeline.
- Recognizing MFA fatigue, AiTM indicators and hash-based remote authentication.
- Separating DNS resolution, failed attempts and successful compromise evidence.
- Assessing potential data impact without overstating transfer-volume telemetry.
- Producing a defensible escalation and response plan.

## Lab-use disclaimer

All names, infrastructure and events belong to a simulated training scenario. Use these techniques only in authorized environments. Public documentation must not expose credentials, hashes, tokens or sensitive personal information.

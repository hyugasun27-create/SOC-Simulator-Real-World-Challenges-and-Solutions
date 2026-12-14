# Tier 2 / DFIR Handover — JustAskJacky.exe

## 1. Handover summary

A suspicious executable, `JustAskJacky.exe`, was identified in an XDR process burst on `corp-wks-442`. XDR file-system artifacts list it under Amanda Garcia's user Temp directory. The file's recorded SHA256 is available for further enrichment and endpoint-wide hunting.

The current evidence supports escalation for binary and execution-context analysis. It does not establish confirmed malware, successful persistence, credential theft or data exfiltration.

## 2. Asset and identity

| Field | Value |
|---|---|
| Host | `corp-wks-442` |
| User context | `amanda.garcia` |
| File | `JustAskJacky.exe` |
| Path | `C:\Users\amanda.garcia\AppData\Local\Temp\JustAskJacky.exe` |
| SHA256 | `9b1746e5d0a83c27f4b016e9d5c8207a3f61b4e082dc9375a1e6f0b24c78d539` |
| File size | 2,231 KB |

## 3. Confirmed observations

- XDR lists the file as created in the user's Temp directory.
- XDR records the SHA256 shown above.
- The process timeline includes `JustAskJacky.exe` in a burst with Windows utilities and business applications.
- The challenge asks for the single executable in that burst that does not match a legitimate Windows or business binary; this file is the best-supported answer from the evidence reviewed.

## 4. Analyst assessment

**Working hypothesis:** The executable may be an unwanted or malicious payload staged or run from a user-writable Temp directory.

**Alternative explanations to test:** An internally developed utility, an approved support tool, a bundled application component, or a simulator-specific artifact.

**Confidence:** Moderate that it is the intended suspicious outlier; insufficient evidence to classify the binary as malware.

## 5. Outstanding DFIR tasks

### Binary analysis
- Acquire the file using approved forensic procedures.
- Recalculate SHA256 and compare with the XDR record.
- Inspect PE headers, architecture, compile metadata, version information, imports and embedded strings.
- Validate Authenticode signature and certificate chain.
- Analyze in an isolated sandbox; do not execute on a production workstation.

### Execution reconstruction
- Retrieve the complete process-creation event.
- Establish exact timestamp, command line, parent process, process GUID/PID and security principal.
- Reconstruct child processes and correlate with the process burst.
- Review relevant PowerShell, script, scheduled-task, service and registry telemetry.

### Scope and impact
- Search the hash and filename across the endpoint fleet.
- Review DNS, proxy, firewall and EDR network telemetry.
- Identify file access, archive creation, staging, transfer and deletion activity.
- Determine whether credentials or sensitive data were accessed.
- Verify whether containment or quarantine occurred.

## 6. Containment guidance

Do not claim containment has occurred. If additional evidence raises confidence, follow the organization's incident-response authority and evidence-preservation procedures. Preserve volatile and disk evidence as appropriate before remediation, subject to business risk and policy.

## 7. ATT&CK mapping

No ATT&CK technique is confirmed by the current evidence. Consider T1036 (Masquerading) only if analysis demonstrates deliberate disguise or impersonation. Do not infer a technique from an unfamiliar filename alone.

## 8. Handover status

**Status:** Escalated for further investigation; final malware verdict pending.

**Tier 2 priority:** Obtain the binary and full process telemetry, validate the file identity, reconstruct its execution chain, and determine whether related activity occurred elsewhere.
# Suspicious Executable in a Process Burst — JustAskJacky.exe

> **Status:** Completed training investigation  
> **Environment:** SOC Simulator  
> **Primary host:** `corp-wks-442`  
> **User context:** `amanda.garcia`  
> **Finding:** `JustAskJacky.exe` is the single executable identified as the suspicious outlier in the XDR process burst.

## Executive summary

During review of the XDR timeline for `corp-wks-442`, a burst of process executions was observed. The sequence included familiar Windows utilities and applications, alongside `JustAskJacky.exe`. The XDR file-system artifacts showed that `JustAskJacky.exe` had been created in Amanda Garcia's user Temp directory.

The executable is the strongest suspicious outlier because its name does not correspond to a standard Windows binary or a known business application in the evidence supplied. Its Temp-folder location and presence in the process burst warrant further investigation.

**Assessment:** Suspicious executable; maliciousness is not confirmed by the available evidence. No claim is made here that the file was successfully executed with malicious intent, communicated externally, persisted, or caused data loss.

## Alert and scope

| Field | Value |
|---|---|
| Host | `corp-wks-442` |
| User context | `amanda.garcia` |
| Relevant location | `C:\Users\amanda.garcia\AppData\Local\Temp\JustAskJacky.exe` |
| File | `JustAskJacky.exe` |
| SHA256 | `9b1746e5d0a83c27f4b016e9d5c8207a3f61b4e082dc9375a1e6f0b24c78d539` |
| File size | 2,231 KB (XDR artifact listing) |
| Detection context | XDR process-execution burst |

## Evidence-led findings

### 1. Process burst

The XDR timeline showed a concentrated sequence of process executions on `corp-wks-442` during approximately 15:15–15:35 on the date represented in the simulator evidence. The displayed sequence included:

- `WinRAR.exe`
- `JustAskJacky.exe`
- `net.exe`
- `taskmgr.exe`
- `taskhostw.exe`
- `services.exe`
- `svchost.exe`
- `taskmgr.exe`
- `outlook.exe`
- `msedge.exe`
- `winword.exe`

The burst alone does not prove that all processes belonged to one execution chain. Parent-child relationships and full command lines were not captured in the evidence supplied for this write-up.

### 2. File-system artifact

XDR listed `JustAskJacky.exe` as a created file in:

`C:\Users\amanda.garcia\AppData\Local\Temp\`

The listed SHA256 was:

`9b1746e5d0a83c27f4b016e9d5c8207a3f61b4e082dc9375a1e6f0b24c78d539`

This links the suspicious filename to a concrete file-system artifact and provides a hash for further reputation and forensic analysis.

### 3. Why it stands out

Other processes in the burst, such as `net.exe`, `taskmgr.exe`, `services.exe` and `svchost.exe`, are standard Windows components. `JustAskJacky.exe` was not identified as a standard Windows executable or a known business binary in the supplied evidence.

An unfamiliar name and Temp-folder location are suspicious indicators, not proof of malware. The file's signature, publisher, PE metadata, creation source, command line, parent process, child processes and reputation should be checked.

## Timeline

| Sequence | Observation | Source |
|---|---|---|
| Before / during burst | `JustAskJacky.exe` listed as created in Amanda's Temp directory | XDR file-system artifacts |
| Approx. 15:15–15:35 | Cluster of process executions including `WinRAR.exe`, `JustAskJacky.exe`, Windows utilities and Office/browser processes | XDR process timeline |

Exact per-process timestamps were not preserved in the notes available for this case. Do not treat the approximate time window as a precise execution timestamp.

## Scope and impact

**Confirmed from supplied simulator evidence**
- Host under investigation: `corp-wks-442`.
- User context: `amanda.garcia`.
- XDR listed `JustAskJacky.exe` as created in the user's Temp directory.
- XDR process timeline included `JustAskJacky.exe` in a burst of process executions.
- SHA256 recorded by XDR: `9b1746e5d0a83c27f4b016e9d5c8207a3f61b4e082dc9375a1e6f0b24c78d539`.

**Not established**
- Whether the file is confirmed malware.
- Initial delivery mechanism or originating URL/process.
- Full command line, parent process and process-tree descendants.
- Whether the file established persistence or made network connections.
- Whether credentials, sensitive files or business data were accessed or exfiltrated.
- Whether the file was quarantined or removed.

## MITRE ATT&CK

No technique is asserted as confirmed from the evidence currently recorded. Consider reviewing masquerading (T1036) only if PE metadata, file properties or execution evidence demonstrates that the file was deliberately disguised as something legitimate. Do not map a technique solely because the filename is unfamiliar.

## Recommended response

1. Preserve the original file or forensic copy and record its SHA256.
2. Retrieve process telemetry for the exact execution event: image path, command line, parent image, process GUID/PID, user and timestamp.
3. Examine PE headers, digital signature, publisher, compile metadata, imports and strings in an isolated analysis environment.
4. Check the hash against approved internal allowlists and multiple reputation sources; treat reputation as supporting evidence, not a verdict.
5. Review network connections, DNS, file writes, registry changes, scheduled tasks, services and child processes associated with the process.
6. Search other endpoints for the same hash, filename and path.
7. Contain the endpoint or quarantine the file only under the organization's approved incident-response process and after preserving required evidence.
8. Reassess severity and impact when additional telemetry is available.

## Analyst conclusion

`JustAskJacky.exe` is the best-supported answer to the simulator question asking for the single executable in the burst that does not match a legitimate Windows or business binary. The evidence supports classifying it as suspicious and prioritizing it for analysis. It does not independently prove malware execution or compromise.

## Related deliverables

- [Evidence register](Evidence-Register.md)
- [Investigation guide](Investigation-Guide.md)
- [MSSP customer notification](Customer-Notification.md)
- [L2 / DFIR handover](L2-DFIR-Handover.md)
- [Triage playbook](Playbook.md)

## Training and safety note

This is a simulated training case. Hostnames, usernames, paths and hashes are included as simulator evidence. No production environment was accessed, and no containment action is claimed.
# SOC Playbook — Unusual Executable in a Process Burst

## Trigger

An unknown or unusual executable appears in a concentrated process burst, particularly when a related file artifact is located in a user-writable directory such as Temp or Downloads.

## Triage

1. Confirm host, user, time window and alert source.
2. Capture the process name, full path, command line, PID/process GUID, parent and child processes.
3. Pivot to file-system telemetry and record creation time, file size and SHA256.
4. Validate whether the path and filename match the process image.
5. Check digital signature, publisher and file metadata.
6. Search the hash across endpoints and relevant security telemetry.
7. Correlate network, DNS, persistence and file-access events.

## Decision points

| Condition | Action |
|---|---|
| Approved software with validated publisher and expected deployment | Document validation; continue monitoring if other indicators remain |
| Unknown binary, incomplete telemetry | Preserve evidence and escalate for analysis |
| Strong malicious indicators or active harmful behavior | Follow approved containment and incident-response procedures |
| Same hash on multiple hosts | Expand scope and assess coordinated deployment or spread |

## Escalation package

Include:
- Executive summary
- Host and user context
- File path and SHA256
- Process tree and command line
- Timeline with source references
- Network and persistence findings
- Confirmed facts, hypotheses and unknowns
- Actions taken (only if verified)
- Recommended next steps

## Closure criteria

Do not close solely because the filename is unfamiliar or a reputation source reports no detections. Close only after the binary's legitimacy or maliciousness is sufficiently assessed, scope is understood, and required response actions are completed or formally accepted as outstanding.

## Case-specific pivot

For this training case, pivot on:

`9b1746e5d0a83c27f4b016e9d5c8207a3f61b4e082dc9375a1e6f0b24c78d539`

and validate:

`C:\Users\amanda.garcia\AppData\Local\Temp\JustAskJacky.exe`

The case evidence identifies this as the suspicious outlier, but does not establish a final malware verdict.
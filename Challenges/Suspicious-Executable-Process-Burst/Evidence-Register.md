# Evidence Register — JustAskJacky.exe

## Evidence inventory

| ID | Source | Observation | Value | Assessment |
|---|---|---|---|---|
| E-01 | XDR file-system artifacts | File created in user Temp directory | `C:\Users\amanda.garcia\AppData\Local\Temp\JustAskJacky.exe` | Suspicious location; not proof of maliciousness |
| E-02 | XDR file-system artifacts | SHA256 recorded for file | `9b1746e5d0a83c27f4b016e9d5c8207a3f61b4e082dc9375a1e6f0b24c78d539` | Stable pivot for enrichment and fleet-wide search |
| E-03 | XDR file-system artifacts | File size | 2,231 KB | Descriptive metadata only |
| E-04 | XDR process timeline | Executable appears in a burst with Windows utilities and business applications | `WinRAR.exe`, `JustAskJacky.exe`, `net.exe`, `taskmgr.exe`, `taskhostw.exe`, `services.exe`, `svchost.exe`, `outlook.exe`, `msedge.exe`, `winword.exe` | Requires process-tree and timestamp correlation |

## Evidence handling

- Preserve the original telemetry export and record its collection time.
- Retain the exact SHA256 from the XDR artifact record.
- If the binary is collected, hash the forensic copy and compare it with the XDR hash.
- Do not execute the sample on a production endpoint.
- Record tool names, versions, analyst, time zone and analysis timestamps for any additional examination.

## Missing evidence

| Required evidence | Why it matters |
|---|---|
| Full Sysmon Event ID 1 / EDR process record | Confirms image, process ID/GUID, user, command line and timestamp |
| Parent and child process tree | Establishes whether the burst represents one chain or unrelated activity |
| PE metadata and digital signature | Helps identify publisher, file type and possible masquerading |
| File origin / download telemetry | Identifies delivery path and user interaction |
| DNS and network connections | Determines whether the process contacted external infrastructure |
| Persistence and file/registry changes | Determines whether execution altered endpoint state |
| Multi-host hash search | Determines whether the artifact is isolated or widespread |

## Confidence

- **High confidence:** The simulator's XDR artifact list associates the filename and SHA256 with Amanda's Temp directory.
- **High confidence:** The process timeline included `JustAskJacky.exe` in the burst.
- **Moderate confidence:** It is the intended suspicious outlier based on the supplied challenge evidence.
- **Not assessed:** Whether the binary is malicious, its capability, execution outcome, or business impact.
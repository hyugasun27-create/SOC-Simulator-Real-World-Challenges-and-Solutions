# MSSP Customer Notification — Suspicious Executable

**Subject:** Security Investigation — Unusual Executable Observed on corp-wks-442

Hello Security Team,

Our monitoring review identified an unusual executable, `JustAskJacky.exe`, in a process-execution burst associated with workstation `corp-wks-442` and the user context `amanda.garcia`.

The XDR file-system telemetry lists the file in the user's Temp directory:

`C:\Users\amanda.garcia\AppData\Local\Temp\JustAskJacky.exe`

The recorded SHA256 is:

`9b1746e5d0a83c27f4b016e9d5c8207a3f61b4e082dc9375a1e6f0b24c78d539`

The executable stands out from the other processes displayed in the burst because it is not identified as a standard Windows component or known business binary in the evidence reviewed.

**Current assessment:** The file is suspicious and requires validation. At this stage, the available telemetry does not establish that it is confirmed malware, that data was accessed or exfiltrated, or that persistence was created.

**Recommended actions**
1. Confirm whether the file and its execution were expected and business-authorized.
2. Preserve the file and relevant endpoint telemetry for forensic review.
3. Review the process command line, parent/child process relationships, signature and network activity.
4. Search other managed endpoints for the SHA256.
5. Follow the organization's approved containment process if further evidence supports malicious activity.

Please confirm whether `JustAskJacky.exe` is associated with an approved application, software deployment or support activity.

We will update the assessment when additional evidence is available.

Regards,  
Security Operations Center  
Incident Monitoring Team

---

**Analyst note:** This is a training-scenario customer communication. It does not claim that a real customer was contacted or that response actions were performed.
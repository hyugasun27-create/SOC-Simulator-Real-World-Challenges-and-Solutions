# Evidence folder — MFA Fatigue

This folder is reserved for **sanitized evidence captured from the training simulator**.

## Evidence checklist

| Evidence ID | Source | What to capture | Handling |
|---|---|---|---|
| E-01 | Email/web telemetry | Phishing sender, subject and redirect chain | Remove personal data not needed for analysis |
| E-02 | Identity/MFA logs | MFA denials, approval and token-based sign-in | Redact session IDs and tokens |
| E-03 | Endpoint telemetry | Suspicious executable, process tree and command line | Redact credentials and reusable hashes |
| E-04 | DNS/network | C2 lookups, destination connections and transfer record | Defang domains and IPs in public copies |
| E-05 | Process/command-line logs | Reconnaissance and Python/remote execution activity | Never publish hash material |
| E-06 | Remote endpoint | Accepted authentication, remote execution and file staging | Sanitize usernames and sensitive file names |

## Evidence handling

For each artifact, record:
- Evidence ID and description.
- Source system and event identifier.
- Timestamp and time zone.
- Collection date and collector.
- Original filename and cryptographic hash, where appropriate.
- Sanitization performed and storage location.

Preserve originals separately and analyze working copies. Do not create placeholder screenshots or claim evidence is attached when it is not. Add only screenshots or exports actually captured during the investigation.

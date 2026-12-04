# Evidence Folder

This folder is reserved for sanitized screenshots, simulator exports and analyst notes for the Finance Mailbox Takeover — AiTM case.

## Current status

No original screenshots or raw log exports were supplied with the repository update. The case's evidence summary is documented in [Evidence-Register.md](../Evidence-Register.md).

## Recommended evidence captures

1. Email delivery / attachment details for `invoice.svg`.
2. Edge ProcessCreate event showing the local Downloads path.
3. DNS/proxy/network evidence for `ywnjb.com` and the associated relay IP.
4. XDR T1557 and T1539 detection details.
5. Process tree showing `msedge.exe` as the immediate parent of `phantomjs.exe`.
6. Identity sign-in correlation showing session reuse (redact the session identifier).
7. MFA method registration audit event.
8. EWS mailbox-read event showing 48 items (redact user/session data as needed).
9. External forwarding-rule detection and its rule actions (redact the destination if sensitive).

## Publication rules

- Redact tokens, session identifiers, credentials, message contents and unnecessary personal data.
- Defang malicious domains and IPs in text.
- Preserve timestamps and source names where safe and necessary for analysis.
- Do not fabricate screenshots or label reconstructed notes as raw evidence.

# Tier 2 / DFIR Handover

## Case overview

**Case:** Finance Mailbox Takeover — AiTM Phishing & Session Cookie Theft  
**Environment:** SOC Simulator training scenario  
**Affected identity:** `amanda.garcia@megacorp.com`  
**Endpoint:** `corp-wks-082`  
**Mailbox server:** `srv-az-mail-01`  
**Scenario dates:** 20–21 April 2025  
**Assessment:** Simulated account takeover with session theft/reuse, mailbox collection and external forwarding-rule persistence.

## Executive handover

The supplied evidence supports a phishing attachment leading to browser-based AiTM activity on the finance workstation. Edge opened `invoice.svg`, navigated to `ywnjb.com` / `207.35.10.251`, and launched `phantomjs.exe`. A cookie-store artefact was written under the user's Temp directory. Identity telemetry recorded a successful sign-in and the same session identifier from a second IP. A new MFA method was registered. A non-interactive EWS session then read 48 mailbox items. The following day, an inbox rule was created to forward incoming messages outside the tenant and delete the original message.

**Primary Tier 2 concern:** Establish whether attacker access remains valid, whether the external rule or other persistence survives, and what information was exposed. No containment or recovery outcome is confirmed in the supplied evidence.

## Confirmed evidence

| ID | Time | Source | Observation |
|---|---|---|---|
| E-01 | 20 Apr, 09:05 | Endpoint FileCreated | Outlook saved an attachment to Downloads on `corp-wks-082` |
| E-02 | 20 Apr, 10:15:22 | ProcessCreate | Edge opened `invoice.svg` from Amanda's Downloads folder |
| E-03 | 20 Apr, 10:15:23 | Proxy / DNS | Redirect to `ywnjb.com`; resolved to `207.35.10.251` |
| E-04 | 20 Apr, 10:16:05 | XDR / network | T1557 AiTM behavior detection |
| E-05 | 20 Apr, 10:18:45 | Entra/AAD sign-in | Successful Amanda sign-in through relay; session identifier recorded |
| E-06 | 20 Apr, 10:19:39 | Sysmon | `phantomjs.exe` PID 1004, parent `msedge.exe` PID 1000 |
| E-07 | 20 Apr, 10:19:40 | FileCreated / XDR | Cookie-store artefact written under user Temp directory |
| E-08 | 20 Apr, 10:21:30 | Entra/AAD sign-in | Same session identifier observed from `142.49.148.88` |
| E-09 | 20 Apr, 10:24:58 | Entra/AAD audit | New MFA method registered |
| E-10 | 20 Apr, 10:34:18 | CloudAppEvent | Non-interactive EWS session from `45.227.255.101` read 48 mailbox items |
| E-11 | 21 Apr, 14:00 | XDR behavior | External forwarding rule created; `DeleteMessage` enabled |

## Key indicators for scoping

| Indicator | Context |
|---|---|
| `corp-wks-082` | Affected endpoint |
| `invoice.svg` | Delivered attachment opened by Edge |
| `ywnjb.com` | Browser redirect / external host |
| `207.35.10.251` | AiTM relay destination and initial suspicious sign-in source |
| `142.49.148.88` | Second source using same session identifier |
| `45.227.255.101` | Non-interactive EWS mailbox-read source |
| `phantomjs.exe` | Headless automation binary in user Temp directory |
| `session_cookies.dat` | Cookie-store artefact name from file-system evidence |

Defang or redact indicators before public publication. Validate ownership and reputation before operational blocking.

## ATT&CK assessment

- **T1566.001 — Spearphishing Attachment:** supported by delivered SVG attachment and simulator detection.
- **T1557 — Adversary-in-the-Middle:** simulator detection at 10:16:05.
- **T1539 — Steal Web Session Cookie:** simulator detection and cookie-store artefact.
- **T1550.004 — Web Session Cookie:** same session identifier observed from two IPs; replay interpretation is supported by the simulator behavior label.
- **T1114.002 — Remote Email Collection:** simulator detection recorded 48 items read via non-interactive EWS.
- **T1114.003 — Email Forwarding Rule:** analyst mapping for the external inbox rule; platform displayed the behavior title as “Email Forwarding Rule”.

## Priority Tier 2 / DFIR tasks

### P1 — Identity and session containment
- Revoke sessions and refresh tokens; confirm revocation in subsequent sign-in telemetry.
- Validate the registered MFA methods with the user and identity administrator; remove unauthorized methods.
- Reset credentials and inspect recovery information, OAuth grants, app consents and risky sign-ins.
- Review whether other accounts used the same relay infrastructure or session pattern.

### P1 — Mailbox persistence and exposure
- Export full audit records for the 48-item EWS read event.
- Identify exact messages accessed, their sensitivity and any attachments.
- Retrieve the full forwarding-rule object, external destination, creation actor, conditions and actions.
- Remove unauthorized rules and inspect delegates, mailbox permissions, transport rules and auto-forward settings.
- Search all mailboxes for matching rules and forwarding destinations.

### P1 — Endpoint forensics
- Preserve disk/EDR telemetry and relevant browser artifacts from `corp-wks-082`.
- Acquire hashes, signatures, metadata and copies of `invoice.svg`, `phantomjs.exe` and the cookie-store artefact under approved evidence procedures.
- Determine whether additional child processes, scripts, persistence or outbound connections occurred.
- Confirm whether the endpoint remains compromised before returning it to service.

### P2 — Tenant-wide hunting
- Search sign-in logs for the relay IPs, session reuse, anomalous client/device combinations and MFA method changes.
- Search mailbox audit logs for EWS/Graph reads and inbox-rule changes.
- Search endpoint telemetry for the same attachment, process path, binary hash and command-line patterns.
- Search proxy/DNS/firewall telemetry for the destination domain and IPs.

### P2 — Business impact
- Engage Finance and the mailbox owner to identify sensitive communications, payment workflows and supplier correspondence in the accessed set.
- Determine whether payment instructions, invoice details or confidential data were altered, forwarded or acted upon.
- Preserve evidence for legal, privacy and regulatory review as applicable.

## Open questions

1. What was the full sender, subject, message ID and attachment hash for the original email?
2. What exact MFA method was added, by which actor, and was it later removed?
3. What was the external forwarding destination and were any messages successfully forwarded?
4. Which 48 mailbox items were read and what was their sensitivity?
5. Were there additional cloud API, SharePoint, Teams or file-access events?
6. Did the attacker create OAuth grants, application credentials, delegates or other persistence?
7. Were sessions revoked and was the endpoint contained? No confirmation is present in the evidence excerpts.
8. Did any finance workflow or payment instruction change?

## Handover status

**Escalation recommended:** Yes — identity compromise, mailbox access and persistence are supported by multiple telemetry sources.

**Containment status:** Unknown / not evidenced in this handover.  
**Recovery status:** Unknown / not evidenced in this handover.  
**Attribution:** Unattributed. Do not assign a named actor or PhaaS brand without additional evidence.

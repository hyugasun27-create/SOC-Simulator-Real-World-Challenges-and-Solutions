# QR Code Phishing: Scan to Compromise

> **Environment:** SOC Simulator (guided training simulation)  
> **Incident type:** QR-code phishing / quishing, adversary-in-the-middle (AiTM), cloud account compromise  
> **Investigation date in scenario:** 13 April 2026  
> **Status:** Investigation completed; containment decision selected in the simulator

## Executive summary

A simulated phishing campaign targeted approximately 47 employees with an email impersonating internal IT and requesting MFA enrollment through a QR code. The message used attacker-controlled email infrastructure and spoofed the visible sender `it-security@corp-notifications.com`. The available gateway evidence recorded SPF, DKIM and DMARC failures, while the DMARC policy was set to `none`.

The QR code led through a redirect server to a Microsoft 365 lookalike page hosted by an adversary-in-the-middle (AiTM) proxy identified as an Evilginx2 variant. The proxy relayed the victim's authentication to Microsoft and captured the resulting session artefact. Logs then showed suspicious cloud access to Sarah Jenkins's account, automated mailbox enumeration, creation of an external forwarding rule, and downloads of two SharePoint documents.

One account compromise is confirmed by the supplied evidence. The excerpts show six campaign deliveries (three inbox deliveries and three quarantined messages), while the scenario states approximately 47 employees received the lure and at least three users scanned the QR code. The excerpts do not establish that all recipients or scanners were compromised.

## Scope and confidence

| Finding | Assessment |
|---|---|
| Phishing campaign using QR-code lure | Confirmed |
| Spoofed internal visible sender | Confirmed by header analysis |
| AiTM credential/session interception | Confirmed by IDS and Azure sign-in evidence |
| Sarah Jenkins account compromise | Confirmed |
| 47-email mailbox enumeration | Confirmed |
| Malicious external inbox forwarding rule | Confirmed |
| Two SharePoint document downloads (4.2 MB total) | Confirmed |
| Data use beyond the observed downloads | Unknown |
| Other employee account compromise | Not established by supplied excerpts |
| Attacker's access fully revoked | Not established by the evidence provided |

## Attack chain

1. **Delivery:** A QR-code MFA-enrollment lure was sent using `m365-mfa-enroll.com`; the visible From address claimed `it-security@corp-notifications.com`.
2. **Redirect:** The QR payload pointed to `176.111.219[.]85`, which returned an HTTP 302 redirect to `online[.]amphen0l-fci[.]com`.
3. **Credential and session interception:** The destination resolved to `185.234.72[.]19` in the later IDS evidence. The page fingerprint matched an Evilginx2 variant. At 09:01:44, the victim's login was submitted to the proxy.
4. **Cloud account abuse:** Azure sign-in logs recorded successful authentication with MFA and subsequent session-cookie reuse. A later suspicious Graph API session originated from `185.234.72[.]40`.
5. **Mailbox access and persistence:** Graph API telemetry recorded 47 emails read in 30 seconds and creation of a `Forward All` inbox rule forwarding mail to an external Proton Mail address.
6. **SharePoint access:** Two Engineering documents were downloaded, totalling 4.2 MB.

## Key indicators

| Type | Indicator | Context |
|---|---|---|
| Sending domain | `m365-mfa-enroll.com` | Phishing email / QR platform |
| Sending host | `mail.m365-mfa-enroll.com` | SMTP header; IP `162.19.196.13` |
| Spoofed visible sender domain | `corp-notifications.com` | Header-From domain; not the authenticated sending domain |
| Redirect IP | `176.111.219[.]85` | First QR redirect hop |
| Redirect / landing domain | `online[.]amphen0l-fci[.]com` | Lookalike sign-in destination |
| AiTM proxy IP | `185.234.72[.]19` | Login page and credential submission |
| Suspicious cloud access IP | `185.234.72[.]40` | Graph API activity and impossible-travel alert |
| External forwarding destination | `sjenkins-backup@protonmail.com` | Malicious inbox rule |

**Handling note:** Indicators are defanged for safe publication. Validate current reputation and ownership independently before operational blocking or attribution. The supplied logs associate the IPs with the campaign, but do not establish common ownership or a specific threat actor.

## Selected evidence timeline (UTC)

| Time | Source | Observation |
|---|---|---|
| 08:42:14 | Email gateway | Message header shows sending host `mail.m365-mfa-enroll.com`, envelope sender at that domain, and spoofed visible Header-From |
| 08:42:16 | Email gateway | QR payload contains redirect IP `176.111.219[.]85` and encoded destination |
| 08:42:17 | Email gateway | SPF FAIL, DKIM NONE and DMARC FAIL; policy recorded as `none` |
| 08:52:10 | IDS | Redirect server returns 302 to `online.amphen0l-fci.com` |
| 08:58:22 | IDS | Microsoft 365 lookalike login page detected; fingerprint matches an Evilginx2 variant |
| 09:01:44 | IDS | Login POST to `185.234.72.19`; proxy relays authentication to Microsoft |
| 09:01:47 | Azure sign-in | Sarah's sign-in succeeds with MFA from the proxy IP |
| 09:02:05 | Azure sign-in | Session persists through a stolen session cookie |
| 09:10:33 | Azure sign-in | Suspicious Graph API sign-in from `185.234.72.40`; impossible-travel alert |
| 09:11:05 | Graph API | 47 emails read in 30 seconds |
| 09:12:15 | Graph API | `Forward All` inbox rule created to external address |
| 09:14:22 | Graph API | Two SharePoint documents downloaded; 4.2 MB total |
| 09:25:15 | Email gateway | Three additional campaign messages found in quarantine, addressed to Finance, HR and CTO |

## MITRE ATT&CK mapping

| Technique | ID | Evidence / rationale |
|---|---|---|
| Phishing: Spearphishing Link | T1566.002 | QR-delivered URL directed users to attacker infrastructure |
| Steal Web Session Cookie | T1539 | Session-cookie reuse recorded after AiTM authentication |
| Valid Accounts | T1078 | Compromised cloud account used for access |
| Email Collection | T1114 | Automated mailbox reading |
| Email Forwarding Rule | T1114.003 | External forwarding rule created |
| Data from Cloud Storage | T1530 | SharePoint documents downloaded |

Technique mappings describe observed behaviour and should be revisited if additional telemetry changes the interpretation.

## Containment decision

**Selected first action:** Revoke Sarah's active sessions/tokens and remove the malicious inbox forwarding rule.

Rationale:
- The evidence states the stolen session remained valid independently of the account password.
- The forwarding rule persisted across credential changes and could continue sending new mail externally.
- A password reset alone would not address both persistence mechanisms.

## Recommended response and follow-up

1. Revoke active sessions and refresh tokens; verify that the stolen session can no longer be used.
2. Disable and remove the malicious forwarding rule; inspect all mailbox rules, forwarding settings, delegates and permissions.
3. Reset the account password and review MFA methods, authentication registrations, OAuth grants and application permissions.
4. Search tenant-wide sign-in and audit logs for the campaign indicators, unusual Graph API activity, new inbox rules and other affected identities.
5. Review SharePoint audit records to determine exactly which files were accessed, whether further downloads occurred, and whether sharing permissions changed.
6. Coordinate with data owners to assess the sensitivity of the two downloaded Engineering documents and any required notifications.
7. Block or monitor confirmed indicators across email, DNS, web proxy and identity controls, using change-control procedures.
8. Preserve original email headers, gateway logs, IDS events, Azure sign-in logs, Graph audit records and relevant timestamps for follow-on investigation.

## Detection and control improvements

- Review DMARC policy and move from monitoring-only `p=none` toward an appropriately tested enforcement policy.
- Enforce SPF and DKIM alignment and investigate why authentication failures did not prevent delivery.
- Add QR-code extraction and URL reputation analysis to email security workflows.
- Detect newly created external inbox forwarding rules and unusual Graph API permission use.
- Alert on rapid mailbox enumeration, atypical cloud sign-ins and impossible-travel patterns.
- Consider phishing-resistant authentication methods and controls that reduce AiTM session replay risk.
- Review guest Wi-Fi segmentation and monitoring because the victim's personal mobile device was outside normal corporate endpoint visibility.

## Limitations

- The scenario introduction states approximately 47 recipients, but the excerpts supplied here show six deliveries only. The complete recipient list was not available for independent validation.
- At least three QR scans are stated in the scenario, but the supplied evidence does not identify all scanners or establish compromise of each.
- Two SharePoint file downloads are confirmed; the extent of subsequent use, onward sharing or further exfiltration is not established.
- The evidence supplied does not confirm successful session revocation, complete eradication, or recovery.
- No attribution to a named actor is made.

## Learning notes

- A genuine MFA approval can still result in session theft when authentication is relayed through an AiTM proxy.
- Distinguish the visible Header-From domain from the envelope sender and the actual sending infrastructure.
- Cloud-native abuse may leave limited endpoint process evidence; correlate identity, email, Graph API and SharePoint audit telemetry.
- Containment must address both stolen sessions and persistence artefacts such as inbox rules.
- Report only what the available evidence supports; distinguish confirmed findings from assumptions and unresolved questions.

## Disclaimer

This is a guided SOC Simulator training exercise. All findings are based on the simulated logs and scenario evidence supplied during the exercise. This report does not describe a real customer incident or production environment.

# Finance Mailbox Takeover: AiTM Phishing & Session Cookie Theft

> **Environment:** SOC Simulator — guided training scenario  
> **Incident type:** Spearphishing attachment, adversary-in-the-middle (AiTM), session-cookie theft, cloud mailbox compromise  
> **Investigation window:** 20–21 April 2025 (scenario timestamps)  
> **Affected identity:** Amanda Garcia — `amanda.garcia@megacorp.com`  
> **Affected endpoint:** `corp-wks-082`  
> **Status:** Challenge completed; response actions below are recommendations, not claims of executed containment.

## Executive summary

A finance user's workstation received an SVG email attachment, `invoice.svg`. The file was later opened by Microsoft Edge, which navigated to an external host. Network telemetry recorded an unusual request-body character pattern associated with an adversary-in-the-middle (AiTM) relay. Identity telemetry then showed a successful sign-in for the victim account from the relay infrastructure.

Endpoint evidence showed a headless automation process, `phantomjs.exe`, launched by Edge and a cookie-store file written under the user's Temp directory. Subsequent identity events showed the same session identifier used from a second IP address, consistent with session-cookie replay. A new MFA method was registered for the account. Cloud-mail telemetry recorded 48 mailbox items read through a non-interactive EWS session. On the following day, an inbox rule was created to forward incoming messages outside the tenant and delete the original messages.

**Assessment:** The evidence supports a simulated AiTM phishing-led account takeover with session-cookie theft/reuse, mailbox collection and mailbox-rule persistence. The incident presents potential exposure of finance communications and risk of business email compromise (BEC). The supplied evidence does not establish financial loss, the content or sensitivity of every accessed message, or successful containment.

## Analyst findings

| Finding | Assessment | Evidence |
|---|---|---|
| SVG attachment delivered to Amanda | Confirmed | Phishing: Spearphishing Attachment detection; Outlook saved attachment to Downloads |
| Attachment opened from Downloads | Confirmed | Edge command line references `invoice.svg` at 10:15:22 |
| Browser navigated to external relay | Confirmed | Redirect to `ywnjb.com`; DNS and network events resolve/connect to `207.35.10.251` |
| AiTM-like traffic | Confirmed by simulator detection | T1557 at 10:16:05; unusual U+FFA0 filler-character ratio in request bodies |
| Session-cookie artefact created | Confirmed | T1539 detection; cookie-store file written by headless automation |
| Headless automation launched by Edge | Confirmed | Process tree: `msedge.exe` (PID 1000) → `phantomjs.exe` (PID 1004) |
| Session reused from another IP | Confirmed | Same SessionId observed from `207.35.10.251` and `142.49.148.88` |
| New MFA method registered | Confirmed | AAD audit event at 10:24:58 from relay IP |
| Mailbox collection | Confirmed | 48 items read by non-interactive EWS session from `45.227.255.101` |
| External forwarding persistence | Confirmed | Inbox rule created 21 April; external ForwardTo target and DeleteMessage enabled |
| Financial fraud or data exfiltration | Not established | No supplied evidence proves payment changes, fraud, or the content/use of collected messages |
| Containment and recovery | Not established | No verified post-response telemetry supplied |

## Attack chain

1. **Delivery:** An SVG attachment named `invoice.svg` was delivered to Amanda's mailbox and saved by Outlook to the workstation's Downloads folder.
2. **Execution / browser handoff:** Edge opened the local SVG from Downloads at 10:15:22.
3. **AiTM relay:** The browser navigated to `ywnjb.com`, associated in the scenario telemetry with `207.35.10.251`. A high U+FFA0 filler-character ratio was detected in request bodies.
4. **Authentication and session theft:** Amanda's account successfully signed in through the relay. A headless automation binary was launched by Edge and a cookie-store artefact was written.
5. **Session reuse:** The same session identifier was observed from a second IP address. The simulator also recorded registration of a new MFA method.
6. **Mailbox access:** A non-interactive EWS session from `45.227.255.101` read 48 mailbox items.
7. **Mailbox persistence:** An inbox rule was created on 21 April to forward messages outside the tenant and delete the original message.

## Selected event timeline

Times below are scenario timestamps; no timezone was supplied in the excerpts.

| Date/time | Source / event | Observation |
|---|---|---|
| 20 Apr 2025, 09:05 | Endpoint / FileCreated | Outlook saved a mail attachment to Downloads on `corp-wks-082` |
| 20 Apr 2025, 10:15:22 | ProcessCreate | Edge opened `C:\Users\amanda.garcia\Downloads\invoice.svg` |
| 20 Apr 2025, 10:15:23 | Proxy / DNS | Browser redirected to `ywnjb.com`; DNS resolved it to `207.35.10.251` |
| 20 Apr 2025, 10:16:05 | Network / T1557 | Browser session to `207.35.10.251` carried request bodies with unusual U+FFA0 filler-character ratio |
| 20 Apr 2025, 10:18:45 | AAD sign-in | Amanda successfully signed in from `207.35.10.251`; session identifier recorded |
| 20 Apr 2025, 10:19:39 | Sysmon ProcessCreate | `phantomjs.exe` (PID 1004) launched from user's Temp directory; parent Edge PID 1000 |
| 20 Apr 2025, 10:19:40 | FileCreated / T1539 | Browser cookie-store artefact written under user's Temp directory |
| 20 Apr 2025, 10:21:30 | AAD sign-in | Same session identifier observed from `142.49.148.88` |
| 20 Apr 2025, 10:24:58 | AAD audit | New MFA method registered for Amanda from relay IP |
| 20 Apr 2025, 10:34:18 | CloudAppEvent | Non-interactive EWS session from `45.227.255.101` read 48 mailbox items |
| 21 Apr 2025, 14:00 | XDR behavior | External inbox-forwarding rule created; `DeleteMessage` enabled |

## MITRE ATT&CK mapping

| Technique | ID | Evidence / confidence |
|---|---|---|
| Phishing: Spearphishing Attachment | T1566.001 | SVG attachment delivered; simulator detection explicitly identifies attachment phishing |
| Adversary-in-the-Middle | T1557 | Simulator detection explicitly mapped the unusual relay traffic |
| Steal Web Session Cookie | T1539 | Simulator detection and cookie-store artefact |
| Use Alternate Authentication Material: Web Session Cookie | T1550.004 | Same session identifier observed from two IP addresses; behavior label supplied by simulator |
| Email Collection: Remote Email Collection | T1114.002 | Simulator behavior label; non-interactive EWS session read 48 items |
| Email Forwarding Rule | T1114.003 | External forwarding rule with deletion behavior; ATT&CK mapping is an analyst mapping of the observed rule |
| Account Manipulation: Additional Cloud Credentials | T1098.001 | Not included as an incident finding: a separate service-principal alert on 25 April was unrelated/noise in this scenario |

**Mapping note:** Use simulator-assigned technique labels where supplied. Do not promote unrelated detections into this incident. The external forwarding rule is a separate persistence/collection behavior from the 20 April EWS mailbox-read event.

## Business impact assessment

- **Confidentiality:** Mailbox contents may have been exposed; the 48-item read count is confirmed, but message content and sensitivity are unknown.
- **Integrity:** A new MFA method and external forwarding rule could allow continued unauthorized access or manipulation of communications.
- **Financial operations:** A compromised finance mailbox can support invoice redirection, payment-instruction fraud, supplier impersonation and internal phishing. These are risks, not confirmed outcomes in this case.
- **Availability:** No service outage is established by the supplied evidence.

## Priority response recommendations

1. Revoke active sessions and refresh tokens for the affected identity; verify that prior sessions can no longer authenticate.
2. Remove unauthorized MFA methods after validating the legitimate user's recovery path.
3. Disable and remove the external forwarding rule; inspect all inbox rules, forwarding settings, delegates and mailbox permissions.
4. Reset credentials and review authentication methods, OAuth grants, app consents and risky sign-ins.
5. Preserve mailbox audit, Entra ID sign-in/audit, endpoint, DNS, proxy and XDR evidence.
6. Search tenant-wide for the same lure, relay infrastructure, session patterns, automation artefacts, forwarding destinations and related account changes.
7. Review the 48 accessed items with the data owner to assess sensitivity and notification obligations.
8. Monitor for renewed access and validate eradication before declaring recovery.

## Evidence limitations

- The scenario is a guided simulation; no production customer incident is represented.
- The available excerpts do not provide the actual message contents, complete headers, full EWS query details, forwarding destination value, or complete MFA-method details.
- The same session identifier from two IPs supports replay suspicion; it does not by itself prove the precise method of token transfer.
- The advisory discusses common PhaaS ecosystems, but there is no evidence attributing this incident to Tycoon 2FA, Scattered Spider or another named actor.
- No financial loss, payment change, data sale, or successful containment is established.
- No raw screenshots or original exported logs were supplied for this repository update. The evidence register records the observed items and should be supplemented with sanitized screenshots if retained locally.

## Learning outcomes

- Correlate email, endpoint, DNS/proxy, identity and cloud-mail telemetry into one incident timeline.
- Distinguish the process that launched a suspicious binary from the binary itself.
- Identify session-cookie theft and replay indicators rather than relying on password alerts alone.
- Separate mailbox collection from mailbox forwarding persistence.
- Avoid actor attribution and business-impact claims that exceed the evidence.

## Training disclaimer

This is a SOC Simulator training case study based on scenario telemetry and analyst notes. It is not a production incident report. Response actions are recommendations unless explicitly identified as completed in the simulator.

# Playbook 002 — Credential Harvesting / AiTM Phishing

> **Scenario:** TryHackMe SOC Simulator — Credential Harvesting: The Lookalike Login  
> **Evidence date:** 12 April 2026  
> **Incident type:** Phishing, credential harvesting and adversary-in-the-middle (AiTM) session-token replay  
> **Affected user:** Alicia Rodriguez (`alicia.rodriguez`)  
> **Affected endpoint:** `corp-wks-7712`  
> **Priority:** High / confirmed account compromise  
> **Environment:** Training simulation; findings are limited to the evidence reproduced below.

## 1. Executive summary

Alicia Rodriguez received a suspicious account-verification email containing a link to `absoluteprintgroup.com`. Browser telemetry showed a multi-hop redirect through Microsoft-lookalike domains, followed by a credential submission to `auth.microsoftonline.in.net`. At 08:58:40, Azure sign-in telemetry recorded a successful Office 365 Exchange Online sign-in from IP `163.5.221.110` in Amsterdam using a replayed existing session token, with no MFA challenge recorded. At 08:59:12, the same source accessed Microsoft Graph to list mailbox messages.

The evidence confirms one compromised account and mailbox enumeration. It does **not** establish that messages were downloaded or exfiltrated, that mailbox rules were created, or that other accounts were compromised. No endpoint malware was identified in the telemetry reviewed.

## 2. Incident scope and confirmed facts

| Item | Value | Status |
|---|---|---|
| User | `alicia.rodriguez` | Confirmed affected account |
| Endpoint | `corp-wks-7712` | Browser activity observed |
| Phishing sender | `support@login.microsoftonline.in.net` | Observed in email record |
| Initial external hop | `absoluteprintgroup.com` | Confirmed |
| Redirect domain 2 | `login.microsoftonline.in.net` | Confirmed |
| Credential collection domain | `auth.microsoftonline.in.net` | Confirmed |
| Credential collection IP | `163.5.221.110` | Confirmed |
| Initial hop IP | `45.142.212.61` | Confirmed |
| Second hop IP | `162.19.196.13` | Confirmed |
| Azure sign-in source | `163.5.221.110` | Confirmed |
| Sign-in location/device | Amsterdam, NL / Linux | Recorded by Azure sign-in telemetry |
| MFA | `none` | Recorded; session token replay noted |
| Graph activity | List messages | Confirmed mailbox enumeration |
| Second targeted user | Bob Wilson | Suspicious email delivered; no evidence he clicked the link in supplied records |

All indicators are defanged in this report where appropriate. Do not navigate to or interact with the live domains.

## 3. Evidence and attack timeline

| Timestamp (2026-04-12) | Source | Observed evidence | Assessment |
|---|---|---|---|
| 08:31:07 | Email gateway | Email from `support@login.microsoftonline.in.net` to Alicia; subject “Action Required: Verify Your Account”; link to `https://absoluteprintgroup.com/documents/view`; verdict suspicious | Phishing delivery |
| 08:32:06 | Sysmon | DNS query for `absoluteprintgroup.com` resolved to `45.142.212.61` | Initial redirect infrastructure |
| 08:32:07 | Sysmon | Browser connected to `45.142.212.61:443`; HTTP 302 to `login.microsoftonline.in.net` | First redirect |
| 08:32:08 | Sysmon | Browser connected to `162.19.196.13:443`; HTTP 302 to `auth.microsoftonline.in.net` | Second redirect |
| 08:32:11 | Sysmon | Credential form rendered at `auth.microsoftonline.in.net` / `163.5.221.110` | Credential-harvesting page |
| 08:32:44 | Sysmon | POST `/auth/token`; credentials submitted to `163.5.221.110` | Credential submission confirmed |
| 08:32:50 | Sysmon | Browser connected to legitimate `login.microsoftonline.com` | Redirect to real sign-in after harvesting |
| 08:34:10 | Sysmon | Outlook connected to `outlook.office365.com` | Ordinary Outlook connection; not evidence of compromise by itself |
| 08:35:12 | Email gateway | Suspicious email delivered to Bob Wilson with link to `integralsm.cl` | Second employee targeted; click not established |
| 08:36:45 | PowerShell logging | Alicia's PowerShell queried recent files in Documents | Observed activity; no malicious intent established from this command alone |
| 08:58:40 | Azure sign-in | Successful Exchange Online sign-in for Alicia from `163.5.221.110`, Amsterdam, Linux; no MFA; existing session token replayed | Account compromise confirmed |
| 08:59:12 | Microsoft Graph | Source `163.5.221.110` performed “List messages” | Mailbox enumeration confirmed |

### Redirect chain

```text
Email link
  └── absoluteprintgroup.com
        └── login.microsoftonline.in.net
              └── auth.microsoftonline.in.net
                    └── POST /auth/token (credentials submitted)
                          └── login.microsoftonline.com (legitimate service)
```

The first external hop was `absoluteprintgroup.com`. It is the initial destination in the observed browser redirect chain, before the Microsoft-lookalike domains.

## 4. Incident assessment

### Confirmed

- Suspicious phishing email delivered to Alicia.
- Browser followed a multi-hop redirect chain.
- Credential form rendered on a Microsoft-lookalike domain.
- Credentials were submitted to the lookalike authentication host.
- Azure recorded a successful sign-in using a replayed existing session token.
- Microsoft Graph “List messages” activity occurred from the same attacker source.
- A separate suspicious email was delivered to Bob Wilson.

### Suspected / requires further validation

- The attacker may have accessed mailbox contents beyond listing messages.
- The attacker may have attempted persistence through inbox rules, forwarding, OAuth consent or additional authentication changes.
- Other recipients may have received related lures.

### Unknown / not established by supplied evidence

- Whether individual messages or attachments were read, downloaded or exfiltrated.
- Whether mailbox rules, forwarding rules, delegates or OAuth applications were added.
- Whether Alicia's password was reused elsewhere.
- Whether Bob clicked his suspicious link.
- Whether any other account was compromised.
- Whether endpoint malware was present outside the telemetry reviewed.

## 5. Triage and investigation procedure

### Step 1 — Validate the phishing email

- Review sender, recipient, subject, message headers and gateway verdict.
- Extract the original URL without opening it.
- Record the initial domain and all redirect destinations from proxy/browser telemetry.
- Search email gateway logs for the same sender, subject, URL and infrastructure across recipients.

### Step 2 — Reconstruct browser redirects

- Correlate DNS queries, network connections and HTTP redirect records by host and timestamp.
- Identify the initial external hop and each subsequent redirect.
- Distinguish attacker-controlled lookalike domains from legitimate Microsoft domains.
- Preserve the exact timestamps and destination IPs.

### Step 3 — Confirm credential submission

- Correlate the credential form render with the POST request to `/auth/token`.
- Record the destination domain, IP, timestamp and affected user.
- Do not store or reproduce actual passwords or session tokens in the case record.

### Step 4 — Analyse identity-provider activity

- Review Azure sign-in logs for successful and failed authentication events.
- Compare source IP, geography, device, user agent, authentication method and session details with Alicia's baseline.
- Review token/session indicators and any conditional-access or MFA evaluation details.
- Search for subsequent sign-ins and activity from the same source or session.

### Step 5 — Investigate mailbox access and persistence

Review Microsoft 365 unified audit and relevant Exchange Online / Entra logs for:
- Message read, search, sync, download and export activity.
- Inbox rules, forwarding settings and mailbox delegates.
- Sent messages, deleted items and unusual outbound mail.
- OAuth application consent, service-principal grants and suspicious app access.
- Changes to authentication methods, MFA registration and account recovery settings.
- New sessions, devices or unusual Graph API activity.

Do not infer message exfiltration from “List messages” alone.

### Step 6 — Scope other users

- Search the email gateway for the same campaign and related lookalike domains.
- Check whether Bob Wilson or other recipients clicked their links or submitted credentials.
- Review identity-provider logs for sign-ins from the phishing infrastructure.
- Expand the investigation only where evidence supports it.

## 6. Containment and recovery playbook

**First action — invalidate the attacker's active access.**

1. Revoke Alicia's active sessions and refresh tokens using the organisation's approved identity-administration procedure.
2. Reset Alicia's password from a trusted administrative workflow; ensure the new password is unique.
3. Verify and secure MFA methods, authentication factors and recovery options. Re-register them if compromise is suspected.
4. Review and remove unauthorised inbox rules, forwarding, delegates, OAuth grants or other persistence mechanisms if found.
5. Block confirmed malicious domains and IPs at approved email, DNS, proxy and network controls, considering business impact and shared-hosting risks.
6. Search for and purge related phishing emails from other mailboxes where authorised.
7. Monitor for renewed sign-ins, token use, suspicious Graph activity and outbound mail.
8. Keep the case open until identity, mailbox and campaign scoping are complete.

**Why session revocation comes first:** A password reset alone may not invalidate an attacker's already-issued session token. Revoking active sessions/tokens directly targets the access evidenced in this case. Perform both actions, not just one.

Endpoint isolation is not the first containment action on the evidence supplied: the confirmed access path is identity/session compromise, and no endpoint malware was identified in the telemetry reviewed.

## 7. MITRE ATT&CK mapping

| Observed behaviour | ATT&CK technique | Rationale |
|---|---|---|
| Phishing email containing a link | T1566.002 — Spearphishing Link | User was lured to a credential-harvesting destination |
| Credential submission to fake sign-in page | T1056.003 — Input Capture: Web Portal Capture | Credentials were submitted to a lookalike web portal |
| Use of a valid cloud account/session | T1078.004 — Valid Accounts: Cloud Accounts | Successful cloud sign-in was recorded for the compromised account |
| Session token replay | T1539 — Steal Web Session Cookie | Existing session token replay was explicitly identified in the sign-in evidence; use this mapping with the scenario's token terminology in mind |
| Mailbox message listing | T1114.002 — Email Collection: Remote Email Collection | Microsoft Graph was used to enumerate mailbox messages; listing alone does not prove message contents were collected |

ATT&CK mappings are analytical classifications. Retain only mappings supported by the available telemetry and current ATT&CK definitions.

## 8. Detection opportunities

Build correlated detections rather than relying on one indicator:

- Email with a suspicious lookalike identity-provider domain followed by browser redirects to additional lookalike domains.
- Browser POST to an authentication/token endpoint on a non-Microsoft domain after a Microsoft-themed lure.
- Successful cloud sign-in from a new geography/device shortly after credential submission to a phishing domain.
- Sign-in marked as session/token replay, especially when MFA is absent or bypassed through an existing session.
- Microsoft Graph mailbox enumeration from an anomalous IP/device.
- New inbox rules, external forwarding, OAuth consent or unusual message access after a suspicious sign-in.

Useful correlation fields: user principal name, source IP, device, user agent, session identifier (where available), event time, destination domain, application and operation.

## 9. Three incident communication deliverables

### A. Executive summary (C-level)

Alicia Rodriguez's Microsoft 365 account was compromised following a phishing email that directed her through a series of lookalike sign-in pages. The investigation confirmed credential submission, followed by a successful cloud sign-in using a replayed session token and mailbox message enumeration. The immediate priority is to revoke active sessions, reset credentials and verify account security settings. The investigation has not established that mailbox messages were downloaded or exfiltrated, nor that other accounts were compromised. A second employee received a separate suspicious email; the supplied evidence does not show that the employee clicked it. The organisation should complete mailbox-persistence checks, scope the phishing campaign and monitor for renewed unauthorised access.

### B. MSSP customer notification email

**Subject: High-Priority Security Incident — Suspected Microsoft 365 Account Compromise**

Dear Customer Security Team,

Our investigation identified a confirmed compromise of the Microsoft 365 account belonging to Alicia Rodriguez following a phishing email received on 12 April 2026.

The evidence shows that the user was directed through multiple Microsoft-lookalike domains and submitted credentials to a fraudulent authentication page. At 08:58:40, a successful Exchange Online sign-in was recorded from an unfamiliar source in Amsterdam using a replayed existing session token. At 08:59:12, Microsoft Graph activity from the same source listed mailbox messages.

We recommend immediately revoking the user's active sessions and tokens, resetting the password through a trusted administrative process, and validating MFA methods. Please also review mailbox rules, forwarding, delegates, OAuth permissions and message-access activity for unauthorised changes or access.

A separate suspicious email was delivered to another employee. We have not established a click or compromise for that recipient from the evidence reviewed.

At this stage, mailbox enumeration is confirmed; message exfiltration has not been established. We recommend keeping the incident open while identity and mailbox scoping is completed.

Please confirm when the recommended identity-containment actions have been completed.

Regards,  
Security Operations Team

### C. DFIR handover notes

**Incident:** Credential Harvesting / AiTM phishing  
**Affected identity:** `alicia.rodriguez`  
**Endpoint:** `corp-wks-7712`  
**Evidence window:** 2026-04-12 08:31:07–08:59:12 (scenario timestamps; timezone not supplied)

**Confirmed indicators**
- Initial domain: `absoluteprintgroup[.]com`
- Redirect domains: `login.microsoftonline.in.net`, `auth.microsoftonline.in.net`
- Relevant IPs: `45.142.212.61`, `162.19.196.13`, `163.5.221.110`
- Attacker source observed in Azure/Graph: `163.5.221.110`
- Credential endpoint: `POST /auth/token`
- Identity activity: successful Exchange Online sign-in; session token replay noted; Graph List messages.

**Evidence sources**
- Email gateway delivery record.
- Sysmon DNS and network connection records.
- Azure AD / Entra sign-in record.
- Microsoft Graph activity record.

**Immediate actions**
- Revoke active sessions/tokens and reset credentials.
- Validate MFA and authentication methods.
- Preserve identity and unified audit logs.
- Review mailbox rules, forwarding, delegates, OAuth grants, message access and outbound mail.
- Hunt for the same infrastructure and lure across recipients.

**Evidence gaps / collection requests**
- Full sign-in record including correlation/session identifiers, user agent and conditional-access details.
- Unified audit events for message read/download/sync, inbox rules, forwarding, delegates and OAuth consent.
- Full email headers and campaign recipient list.
- Proxy/DNS records and URL detonation results from approved sandboxing.
- Confirmation of whether Bob Wilson clicked or submitted credentials.
- Confirmation of session revocation and password reset timestamps.

**Caution:** Do not state that email data was exfiltrated unless message-access or outbound-transfer evidence confirms it. No endpoint malware was identified in the telemetry reviewed; this does not prove malware was absent from every endpoint or data source.

## 10. Lessons learned

- A benign-looking first-hop website can redirect users to credential-harvesting infrastructure.
- Review the full redirect chain, not just the URL in the email.
- AiTM phishing can capture a valid session token, so password reset alone is insufficient.
- Correlating email, endpoint and cloud identity telemetry establishes the attack chain.
- Mailbox enumeration is a serious indicator, but it is not equivalent to confirmed message exfiltration.
- Response priority should be based on what access the attacker currently holds.

## 11. Analyst learning record

**Skills practised:** phishing triage, redirect-chain analysis, Sysmon network telemetry, credential-harvesting identification, Azure sign-in analysis, Microsoft Graph audit interpretation, session-token containment, MITRE ATT&CK mapping and incident communications.

**Training transparency:** This is a simulated investigation based on the evidence made available in the TryHackMe SOC Simulator. It is not a production customer incident. Any walkthrough or hint assistance used during the exercise should be acknowledged in the portfolio notes.

## 12. Closure criteria

Close only when:
- Active sessions/tokens have been revoked and credentials secured.
- MFA and account recovery settings have been reviewed.
- Mailbox persistence and suspicious message access have been checked.
- Related recipients and accounts have been scoped.
- No further suspicious identity or Graph activity is observed during the agreed monitoring period.
- Remaining evidence gaps and customer decisions are documented.

# SOC Playbook — MFA Fatigue, AiTM Session Theft and Follow-on Activity

**Playbook ID:** PB-003  
**Audience:** SOC Tier 1, Tier 2, Incident Response and Identity Operations  
**Purpose:** Detect, triage, investigate and respond to repeated MFA prompts followed by approval and suspicious follow-on activity.

> Training playbook for authorized environments. Tune procedures to local policy. Do not treat recommended actions as completed actions.

## 1. Trigger conditions

Open or enrich an incident when one or more conditions occur:

- Multiple MFA denials for one user followed by an approval in a short time window.
- Successful sign-in or token use shortly after a suspicious MFA sequence.
- Sign-in followed by unusual endpoint process execution or outbound network activity.
- Unsigned executable in a user-writable path communicating with rare or threat-intelligence-positive infrastructure.
- Suspicious remote administration activity or unusual data staging after the identity event.

**Starting analytic candidate:** three or more MFA denials followed by an approval for the same user within five minutes. Tune this threshold to the environment. Alerting is preferable to automatic account lockout without safeguards and SOC review.

## 2. Required telemetry

| Source | Useful fields |
|---|---|
| Identity provider / MFA | user, result, factor, timestamp, source IP, device, session ID, application, conditional-access result |
| Email security | sender, recipient, subject, URLs, attachment metadata, click events |
| Endpoint EDR / Sysmon | host, user, image, command line, parent process, signer, hash, process ID, network connections |
| DNS | client, queried domain, response, resolver, timestamp |
| Firewall / proxy | source/destination IP, port, protocol, action, bytes, URL/SNI |
| Windows security / WMI | logon type, authentication package, account, source host, process creation, WMI activity |
| File telemetry | path, operation, owner, size, timestamp, staging/archive activity |
| Cloud audit | session use, mailbox rules, file access/downloads, sharing and token activity |

## 3. Tier 1 triage

### Step A — Validate the MFA pattern
1. Search MFA events for the affected user.
2. Count denied prompts and identify any approval.
3. Calculate the time between the first denial and approval.
4. Compare source IP, device, application and session identifiers.
5. Contact the user through a trusted channel to verify whether the sign-in was expected. User confirmation alone is not conclusive.

Record the user, event IDs, timestamps, result sequence, source IP and device.

### Step B — Correlate authentication
1. Search successful sign-ins immediately after the approval.
2. Review token/session use, authentication method, conditional access and device state.
3. Look for new sessions, unusual applications or activity inconsistent with the user's baseline.
4. Do not claim impossible travel or precise geolocation without reliable supporting data.

### Step C — Inspect email and web activity
1. Review suspicious messages, sender domain, subject and URLs.
2. Follow redirect records and compare the destination with the claimed service.
3. Check for clicks, credential submission or AiTM indicators.
4. Preserve the original message and headers where available.

### Step D — Inspect endpoint activity
1. Pivot to the user's workstation around the suspicious sign-in.
2. Review process creation, signer, path, command line and parent-child relationships.
3. Identify new executables, script interpreters, LOLBin use or remote administration tools.
4. Pivot from suspicious processes to network connections.

### Step E — Inspect network activity
1. Identify destination domain/IP, port, protocol, direction and action.
2. Separate DNS resolution, connection attempt and successful connection.
3. Review byte counts and transfer duration.
4. Treat transfer volume as an indicator, not proof of exact data content.

## 4. Severity guidance

| Severity | Example criteria | Handling |
|---|---|---|
| Medium | Repeated MFA prompts, no approval or successful sign-in | Verify with user; monitor identity activity |
| High | Approval followed by suspicious sign-in/session use or phishing evidence | Escalate to Tier 2; review sessions and endpoint |
| Critical | Confirmed endpoint execution, lateral movement, data staging or exfiltration | Activate incident response; containment and business-impact assessment |

Adjust severity for privileged accounts, critical systems, business impact and evidence confidence.

## 5. Tier 2 investigation

### Identity and session analysis
- Reconstruct the complete sign-in and MFA sequence.
- Identify active sessions, refresh tokens, applications and devices.
- Review session/token use after the suspicious approval.
- Determine whether AiTM indicators or token replay are present.
- Identify additional accounts targeted by the same infrastructure.

### Endpoint analysis
- Collect process tree, executable metadata, signer and cryptographic hash.
- Preserve relevant endpoint artifacts before remediation where feasible.
- Search for the executable and related indicators across endpoints.
- Review persistence locations, scheduled tasks, services, scripts and credential-access indicators.
- Determine whether the suspicious process spawned command shells or remote administration tools.

### Remote access and lateral movement
- Correlate authentication events with WMI, SMB, process creation and file access on target systems.
- Separate successful authentication from denied attempts.
- Confirm remote execution using target-side telemetry.
- Do not map SMB/Windows Admin Shares solely because TCP port 445 was used; require evidence of the relevant share or technique.

### Collection and exfiltration
- Identify file enumeration, staging paths, archive creation and transfer records.
- Record source host, destination, time window and volume.
- Ask data owners to assess file names, classification and business sensitivity.
- Preserve cloud audit and network records.
- Escalate potential exposure to privacy/legal teams under organisational policy.

## 6. Containment and eradication

Perform actions under incident commander or approved response authority. Record who approved each action and when.

### Identity
- Revoke active sessions and refresh tokens for affected identities.
- Reset passwords and re-enrol MFA where compromise is suspected.
- Review and revoke suspicious application grants or persistent access where applicable.
- Check privileged access, delegated permissions and mailbox rules.
- Investigate credential reuse and possible hash exposure across other accounts.

### Endpoint
- Isolate confirmed affected endpoints through EDR, considering business impact.
- Preserve volatile and forensic evidence where required.
- Quarantine malicious files and remove persistence only after evidence capture and approval.
- Rebuild from a trusted image if integrity cannot be established.

### Network controls
- Validate malicious domains and IPs using internal telemetry and threat intelligence.
- Block confirmed indicators using DNS security, secure web gateway, proxy and perimeter firewall controls.
- Monitor for alternate C2 infrastructure, direct-IP connections and DNS-over-HTTPS bypass where relevant.
- Document scope, expiry/review date and owner for each block rule.

**Control distinction:** DNS filtering blocks or redirects name resolution for a domain. A perimeter firewall enforces network traffic policy, such as blocking an outbound destination IP/port. Use both where appropriate. Neither removes malware or reverses data already transferred.

## 7. Recovery and closure

- Confirm affected accounts are secured and sessions revoked.
- Confirm endpoints are rebuilt or verified clean and EDR reporting is healthy.
- Confirm network blocks are active and tested.
- Validate business applications and user access.
- Confirm data-owner and privacy assessment is complete or formally tracked.
- Monitor for recurrence and related indicators for a defined period.
- Close only when evidence, actions, residual risk, approvals and ownership are documented.

## 8. Detection engineering

### Candidate analytic — MFA denial burst followed by approval

Pseudo-logic:

```text
GROUP BY user over a rolling 5-minute window
WHERE MFA result = denied
AND count(denials) >= 3
THEN correlate an MFA approval for the same user
AND raise an identity-risk alert
```

Enhancements:
- Include source IP, device, application, session and conditional-access result.
- Suppress known test accounts and approved authentication testing.
- Tune against baseline; alert rather than automatically lock accounts.
- Correlate with new device, risky sign-in, endpoint execution and unusual outbound traffic.

### Endpoint and network analytics
- Unsigned executable launched from user-writable Temp/AppData paths followed by a rare external connection.
- certutil.exe downloading archive/executable content from an external domain outside expected administration.
- Python/Impacket-style remote execution with hash arguments.
- Unusual WMI remote process creation correlated with SMB authentication.
- File staging followed by unusually large outbound transfer to a rare destination.

## 9. AI-assisted analyst workflow

AI may summarize and correlate evidence but must not invent missing telemetry or autonomously approve response actions.

**Input:** normalized events with immutable event IDs, timestamps, source, user, host, process, network fields and raw-event references.

**Expected output:**
- Draft timeline with a source-event reference for every claim.
- Separate Observed, Inferred, Unknown and Recommended fields.
- Affected-user and affected-host matrix.
- Candidate ATT&CK mappings with evidence rationale and uncertainty.
- Missing-evidence checklist and suggested next query.

**Guardrails:**
- Never provide passwords, tokens or reusable hashes to the model.
- Require analyst approval for account disablement, session revocation, host isolation and firewall/DNS changes.
- Preserve raw logs and record model/version, prompt template and analyst edits.
- Evaluate citation accuracy, unsupported-claim rate, false positives, precision/recall and analyst review time.

## 10. Escalation and handover checklist

- [ ] Incident ID, severity, owner and detection time
- [ ] Affected users, endpoints, identities and business services
- [ ] MFA denial/approval sequence and sign-in evidence
- [ ] Email and redirect-chain evidence
- [ ] Suspicious process tree, executable metadata and hash
- [ ] C2 domain/IP/port and network transfer records
- [ ] Remote authentication and target-side execution evidence
- [ ] Data staging and potential exfiltration details
- [ ] Actions completed versus actions recommended
- [ ] Evidence locations, chain-of-custody notes and unresolved questions
- [ ] Privacy/legal and business-owner notification status

## 11. ATT&CK references

- [T1621 — Multi-Factor Authentication Request Generation](https://attack.mitre.org/techniques/T1621/)
- [T1550.002 — Pass the Hash](https://attack.mitre.org/techniques/T1550/002/)
- [T1047 — Windows Management Instrumentation](https://attack.mitre.org/techniques/T1047/)
- [T1041 — Exfiltration Over C2 Channel](https://attack.mitre.org/techniques/T1041/)

**Training use only:** Follow organisational policy, legal requirements and approved change/incident-response processes.

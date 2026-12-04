# SOC Playbook: AiTM Phishing, Session Theft & Mailbox Takeover

## 1. Purpose

A repeatable Tier 1 / Tier 2 workflow for investigating suspected adversary-in-the-middle phishing, browser session-cookie theft/replay and subsequent cloud mailbox abuse.

**Trigger conditions**
- User reports a suspicious attachment or sign-in page.
- Endpoint opens an unusual local HTML/SVG file and connects to an unfamiliar external host.
- Identity telemetry shows suspicious sign-ins, session reuse or new authentication-method registration.
- Mailbox audit shows unusual non-interactive EWS/Graph access or a new external forwarding rule.

## 2. Initial triage

Capture:
- Alert ID, detection name, severity, timestamp and sensor.
- User principal name, device/hostname, source IP, destination IP/domain.
- File name, path, hash (if available), process name, PID, parent PID and command line.
- Authentication result, client application, device, user-agent, session/token correlation fields.
- Mailbox audit operation, client protocol, item count and forwarding-rule details.

**Do not** conclude compromise from a suspicious domain or a single failed sign-in alone. Establish whether the user authenticated, whether a session was issued/reused, and whether post-authentication activity occurred.

## 3. Investigation workflow

### A. Email delivery and attachment
1. Search email gateway/message trace for the recipient and investigation window.
2. Confirm sender, subject, delivery/quarantine status, attachment name/type/hash and message ID.
3. Check whether the attachment was saved or opened on an endpoint.
4. Search other recipients for the same message, attachment hash and related URLs.
5. Preserve the original message and headers in approved evidence storage.

### B. Endpoint execution and browser activity
1. Scope the affected endpoint and user from EDR/XDR telemetry.
2. Review file creation and process creation around the reported time.
3. Inspect the browser command line for a local file path and parent process.
4. Build the parent-child chain; distinguish the suspicious child binary from its immediate parent.
5. Correlate DNS, proxy, firewall and network events for the browser's external destinations.
6. Check for script execution, unusual temporary files, browser profile/cookie artefacts and unsigned binaries.
7. Record hashes and file metadata where available; do not execute suspicious files outside an approved analysis environment.

### C. AiTM and session compromise
1. Correlate proxy/WAF/IDS evidence with browser and identity timestamps.
2. Review unusual request-body or page characteristics, redirect chains and destination infrastructure.
3. Review successful and failed sign-ins, MFA result, client application, device, IP, session/token identifiers and risk events.
4. Identify the same session/token observed across different IPs, devices or geographies.
5. Review authentication-method registration, password reset, OAuth consent and account changes.
6. Treat session replay as a strong hypothesis when multiple independent identity events support it; document alternate explanations.

### D. Mailbox access and persistence
1. Search mailbox audit logs for EWS, Graph or other non-interactive access.
2. Record operation, client, source IP, time window, item count and affected mailbox.
3. Inspect inbox rules, forwarding settings, delegates, mailbox permissions and transport rules.
4. Identify external forwarding targets and destructive rule actions such as deleting or moving originals.
5. Distinguish read/collection activity from rule creation and other persistence mechanisms.
6. Search tenant-wide for similar rules and access patterns.

## 4. Severity guidance

| Severity | Example criteria | Analyst action |
|---|---|---|
| Critical | Confirmed session theft/replay plus sensitive mailbox access, persistence or privileged identity changes | Immediate escalation to incident lead; initiate approved containment |
| High | Successful suspicious sign-in or unauthorized MFA/rule change with credible compromise indicators | Escalate promptly; preserve evidence and scope affected identities |
| Medium | Suspicious attachment or relay traffic without confirmed account access | Investigate endpoint and identity telemetry; monitor and validate |
| Low / Informational | Isolated indicator with benign explanation and no corroborating activity | Document rationale; close only under local policy |

Severity must reflect observed impact, account privilege, business criticality and confidence—not alert labels alone.

## 5. Containment recommendations

Perform only under incident-response authority and change-control policy.

1. Revoke active sessions/refresh tokens and block further sign-in if justified.
2. Disable or restrict the affected account where required; coordinate with the identity owner.
3. Remove unauthorized MFA methods after validating the legitimate recovery route.
4. Reset credentials and verify recovery channels.
5. Disable malicious inbox rules and external forwarding; inspect delegates and mailbox permissions.
6. Isolate the affected endpoint if active malicious execution or persistence is suspected.
7. Block confirmed malicious infrastructure and attachment indicators across email, DNS, proxy and endpoint controls.
8. Search for other impacted users and related cloud identities.

**Important:** A password reset alone may not invalidate every existing session or remove mailbox persistence. Validate session revocation and rule removal independently.

## 6. Recovery and validation

- Confirm sessions are revoked and fresh authentication is legitimate.
- Confirm unauthorized MFA methods, app consents, rules and delegates are removed.
- Verify endpoint remediation with EDR and a clean follow-up scan.
- Monitor for new sign-ins, authentication-method changes, forwarding rules and non-interactive mailbox access.
- Review accessed messages with business/data owners.
- Close only when the incident lead accepts evidence of eradication and recovery.

## 7. Escalation package

Include:
- Executive summary and business impact.
- Affected users, endpoints, mailboxes and cloud identities.
- Normalized timeline with timezone.
- Key raw event references and screenshots.
- Process tree and network destinations.
- Identity/session correlation and mailbox audit findings.
- Confirmed ATT&CK mapping and confidence.
- Containment already performed (with operator/time) versus recommended actions.
- Unanswered questions and requested Tier 2 / DFIR tasks.

## 8. Detection engineering opportunities

- Alert on local SVG/HTML attachment execution followed by rare external destinations.
- Correlate browser process launches of headless automation tools from user-writable directories.
- Detect browser cookie-store artefacts created by unusual child processes.
- Correlate one session identifier used from multiple IPs/devices in a short interval.
- Alert on new MFA-method registration followed by mailbox access or rule creation.
- Detect new external inbox forwarding rules, especially with delete/move actions.
- Detect abnormal non-interactive EWS/Graph mailbox reads by volume, source, client and baseline.

## 9. Analyst quality checklist

- [ ] Evidence sources and timestamps recorded.
- [ ] Host, user and mailbox correctly scoped.
- [ ] Process parent/child relationship validated.
- [ ] DNS and network destination correlated.
- [ ] Successful authentication distinguished from failed attempts.
- [ ] Session replay hypothesis supported by more than one signal.
- [ ] Mailbox reads separated from forwarding-rule persistence.
- [ ] ATT&CK mappings tied to evidence.
- [ ] Business impact stated without speculation.
- [ ] Actions performed separated from recommendations.
- [ ] Evidence preserved and sanitized.

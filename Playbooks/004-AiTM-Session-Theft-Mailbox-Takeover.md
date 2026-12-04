# Reusable SOC Playbook: AiTM Session Theft & Mailbox Takeover

**Use case:** Phishing-led AiTM, browser session-cookie theft/replay and cloud mailbox abuse.

## Detection signals

- Email attachment delivery followed by local-file browser execution.
- Browser redirect to rare/untrusted infrastructure.
- Proxy/IDS relay indicators.
- Successful identity sign-in followed by same session use from a different network/device.
- Browser cookie-store artefacts written by unusual processes.
- New MFA method, OAuth grant or account change.
- Unusual non-interactive EWS/Graph mailbox reads.
- New external inbox forwarding rules or destructive rule actions.

## Triage and investigation

1. Scope the affected user, endpoint, mailbox, time window and alert source.
2. Retrieve the original email, headers, message trace and attachment metadata.
3. Correlate file creation with browser process command line and process ancestry.
4. Correlate DNS, proxy, TLS and network events to identify the relay path.
5. Review identity sign-ins, MFA outcomes, session correlation, device and client metadata.
6. Review endpoint browser artefacts, child processes and temporary files.
7. Review mailbox audit events, item counts, inbox rules, delegates and forwarding configuration.
8. Search tenant-wide for matching infrastructure, file hashes, session patterns and persistence.
9. Build a normalized timeline and document confidence, gaps and alternative explanations.

## Response

Under approved incident authority:
- Revoke sessions/refresh tokens and validate revocation.
- Remove unauthorized MFA methods and app consents after identity verification.
- Reset credentials and inspect recovery information.
- Remove malicious forwarding rules and review delegates/permissions.
- Isolate affected endpoints when active malicious execution is suspected.
- Block confirmed infrastructure and search for additional affected identities.
- Assess mailbox contents with business/data owners.

A password reset alone may not remove active sessions or mailbox persistence.

## Escalation

Escalate when successful suspicious authentication, session replay, mailbox access or persistence is supported by evidence. Include affected identities, timeline, event references, ATT&CK mapping, business risk, actions taken versus recommended, and unresolved questions.

## Closure criteria

- Sessions revoked and re-authentication validated.
- Unauthorized MFA methods, grants, rules and delegates removed.
- Endpoint assessed and remediated.
- Tenant-wide hunt completed.
- Mailbox exposure reviewed with business owners.
- Monitoring shows no renewed suspicious access.
- Incident lead approves recovery.

## Analyst guardrails

- Do not infer actor attribution from tradecraft similarity.
- Do not equate mailbox read events with forwarding-rule persistence.
- Do not claim data exfiltration or financial loss without evidence.
- Keep raw evidence, analyst inference and recommendations distinct.
- Require human approval for containment and recovery actions.

# AI-Assisted Threat Correlation Design

## Objective

Design a human-supervised assistant that correlates email, endpoint, network, identity and cloud-mail telemetry for AiTM-driven account takeover. This is a design proposal, not a claim that an AI system was deployed or used in the challenge.

## Proposed workflow

1. **Ingest:** collect normalized events from email gateway, EDR/XDR, DNS/proxy, identity provider and cloud-mail audit sources.
2. **Normalize:** map events to common fields while preserving original event IDs and raw evidence references.
3. **Correlate:** link events by user, host, file path, process ancestry, IP/domain, session identifier and time window.
4. **Build a timeline:** order correlated evidence and expose gaps or timestamp conflicts.
5. **Generate an analyst brief:** summarize observed facts, hypotheses, confidence, business risk and next evidence to collect.
6. **Human review:** analyst validates each claim and approves any containment recommendation.
7. **Measure:** evaluate correlation quality and unsupported-claim rate against a manually curated ground truth.

## Suggested normalized event schema

| Field | Description |
|---|---|
| `event_id` | Stable source event identifier |
| `timestamp` | Original event timestamp with timezone |
| `source_type` | Email, endpoint, DNS, proxy, identity, cloud-mail |
| `user` | Normalized user principal name |
| `host` | Endpoint or server name |
| `process_name` / `parent_process` | Process and immediate parent |
| `file_path` / `file_hash` | File metadata where available |
| `src_ip` / `dst_ip` / `domain` | Network indicators |
| `session_ref` | Pseudonymized session correlation key |
| `activity` | Normalized behavior such as sign-in, cookie write, mailbox read, rule create |
| `raw_evidence_ref` | Link to immutable source event or evidence object |

Do not place raw access tokens, passwords, full session identifiers or message contents into an LLM prompt. Use pseudonymous references and access-controlled evidence storage.

## Example correlation logic

**Potential AiTM chain:**

- Email attachment delivered to user.
- Same file opened from Downloads by a browser.
- Browser navigates to a rare external domain.
- Proxy/IDS flags relay-like request characteristics.
- Identity provider records a successful sign-in from the relay.
- Endpoint records unusual browser child process and cookie-store activity.
- Same session reference appears from another network.
- Mailbox audit records unusual non-interactive access.
- New external forwarding rule is created.

The system should label this as a **correlated hypothesis** and show every contributing event. It must not invent missing steps or assume that temporal proximity alone proves causation.

## Evidence-grounded output format

For each finding, require:
- **Observed:** exact event facts with event references.
- **Inferred:** interpretation and alternative explanations.
- **Confidence:** explain which independent sources support the conclusion.
- **Unknown:** missing data or unresolved contradictions.
- **Recommended:** next query or response action for analyst approval.

## Human approval gates

AI may:
- Suggest event correlations and relevant time windows.
- Draft a timeline and executive summary.
- Recommend queries and evidence collection.
- Identify missing fields and conflicting timestamps.

AI must not independently:
- Disable user accounts or revoke sessions.
- Delete mailbox rules or messages.
- Isolate endpoints or block IPs/domains.
- Change MFA methods, access policies or cloud permissions.

All response actions require an authorized analyst and the organization's approved workflow.

## Evaluation plan

Build a labelled test set containing confirmed AiTM chains, benign browser redirects, legitimate session changes, approved automation and unrelated mailbox jobs.

| Metric | What it measures |
|---|---|
| Event-link precision | Fraction of proposed event links that are correct |
| Event-link recall | Fraction of ground-truth links recovered |
| Evidence citation accuracy | Whether each claim points to the correct source event |
| Unsupported-claim rate | Generated factual claims without supporting evidence |
| False-positive rate | Benign activity incorrectly escalated |
| Time-to-triage | Analyst time to reach a validated assessment |
| Human override rate | Frequency analysts reject or modify AI findings |

Set acceptance thresholds before evaluation. Report performance on held-out scenarios, not only the examples used to tune the system.

## Portfolio implementation roadmap

1. Create a small sanitized JSON dataset representing the evidence register.
2. Write deterministic Python correlation rules first (user, host, timestamp, process parent, domain and session reference).
3. Generate a timeline and evidence-linked case summary.
4. Add an LLM only for structured summarization and query suggestions.
5. Validate output against manually labelled expected findings.
6. Publish architecture, test cases, metrics and limitations.

**Core principle:** security logic first, AI second. Every material claim must be traceable to evidence.

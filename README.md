# SOC Simulator — Real-World Challenges & Solutions

Hands-on SOC investigations built around SOC Simulator scenarios. This portfolio focuses on evidence-driven alert triage, incident reconstruction, MITRE ATT&CK mapping, escalation decisions, playbooks, and detection engineering.

> **Training portfolio:** These are simulated investigations, not production client incidents. Each write-up distinguishes observed evidence, analyst interpretation, unknowns, and recommended actions.

## Start here

Each challenge is organised so a recruiter can understand the incident quickly and a learner can reproduce the investigation method without relying on an answer dump.

| Challenge | Focus | Portfolio status |
|---|---|---|
| [QR Code Phishing](Challenges/QR-Code-Phishing/) | QR phishing, AiTM credential/session theft, mailbox and cloud activity | Investigation report published |
| [MFA Fatigue — The Notification Flood](Challenges/MFA-Fatigue-Notification-Flood/) | MFA fatigue, AiTM, endpoint C2, NTLM hash-based remote access, data staging | Report, playbook and L2 handover published; simulator completion status not independently verified |
| ClickFix — The Fake CAPTCHA Trap | Social engineering, clipboard abuse, user-launched PowerShell, endpoint investigation | In progress; not presented as complete |

## Standard investigation workflow

1. **Understand the alert:** identify the alert, user, host, time window, and business context.
2. **Collect evidence:** inspect relevant identity, email, endpoint, DNS, network, and authentication telemetry.
3. **Form a hypothesis:** state what may have happened and what evidence would confirm or reject it.
4. **Investigate manually:** use the evidence guide to locate relevant fields and correlate events. Avoid jumping to conclusions from one log line.
5. **Build a timeline:** record timestamps, source, action, target, and supporting evidence.
6. **Assess scope and impact:** separate confirmed compromise from failed attempts, benign events, and unresolved questions.
7. **Classify:** map MITRE ATT&CK techniques only where the evidence supports the mapping.
8. **Decide and escalate:** document severity, disposition, recommended containment, and escalation rationale.
9. **Improve detection:** propose analytics, tuning, and follow-up hunts.
10. **Handover:** provide concise, actionable information for Tier 2 / DFIR.

## Standard project contents

Where relevant, each completed investigation should contain:

- `README.md` — executive summary, incident story, timeline, evidence, impact, ATT&CK mapping, findings, and manual investigation guide.
- `Playbook.md` — detection, Tier 1 triage, Tier 2 investigation, severity, escalation, containment, and closure.
- `L2-Handover.md` — scope, confirmed observations, unknowns, priority actions, and questions for DFIR.
- `Evidence/` — sanitized screenshots, event exports, query notes, and evidence register. Never fabricate missing evidence.

## Manual answer-finding standard

The goal is to show *how* an analyst reaches a conclusion, not merely publish the final answer.

For every important finding:
- Identify the data source and relevant field.
- Record the time and affected user/host.
- Explain why the event supports the conclusion.
- Correlate with another source when possible.
- Label the conclusion **Observed**, **Inferred**, or **Recommended**.
- Record what is still unknown.

A single DNS lookup does not prove compromise. A denied authentication does not prove successful access. A port number alone does not prove a particular lateral-movement technique. A large outbound transfer does not, by itself, identify the data that left the environment.

## AI-ready investigation design

Future AI-assisted workflows should use the same evidence-first structure:

- Normalize events into consistent fields (timestamp, source, host, user, event type, process, source/destination, raw evidence reference).
- Keep raw telemetry separate from analyst assessments and AI-generated summaries.
- Require every generated claim to cite the source event or evidence ID.
- Label facts, inferences, recommendations, and confidence separately.
- Surface missing or conflicting evidence instead of filling gaps.
- Keep response actions human-approved; an LLM must not independently isolate hosts, disable accounts, or block infrastructure.
- Evaluate evidence citation accuracy, precision/recall, false-positive rate, and analyst review time.

## Reporting and safety standards

- Use business-focused, plain-language executive summaries.
- Keep technical detail available for analysts without overwhelming non-technical readers.
- Defang malicious domains and IPs in public-facing documentation.
- Never publish passwords, hashes, tokens, session IDs, personal data, or confidential simulator content.
- Do not claim containment, recovery, or notification actions were executed unless the platform confirms them.
- Credit walkthroughs, hints, and external references used during a challenge.

## Disclaimer

For education and authorized simulation only. This repository does not represent production SOC employment or real-world incident response.

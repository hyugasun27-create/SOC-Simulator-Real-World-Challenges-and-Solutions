# SOC Simulator — Real-World Challenges & Solutions

Hands-on SOC investigations built around simulated SOC scenarios. This portfolio demonstrates evidence-led alert triage, incident reconstruction, MITRE ATT&CK mapping, escalation decisions, operational playbooks, detection engineering and AI-assisted investigation design.

> **Training portfolio:** These are simulated investigations, not production client incidents. Each write-up separates observed evidence, analyst interpretation, unknowns and recommended actions.

## Start here

| Challenge | Focus | Status |
|---|---|---|
| [QR Code Phishing](Challenges/QR-Code-Phishing/) | QR phishing, AiTM credential/session theft, mailbox and cloud activity | Investigation report published |
| [MFA Fatigue — The Notification Flood](Challenges/MFA-Fatigue-Notification-Flood/) | MFA fatigue, AiTM, endpoint C2, hash-based remote authentication, staging and reported transfer | Report, playbook and L2 handover published; simulator completion status should be verified against the platform |
| ClickFix — The Fake CAPTCHA Trap | Social engineering, clipboard abuse, user-launched PowerShell and endpoint investigation | In progress; not presented as complete |

## Repository structure

```text
Challenges/
  <Challenge-Name>/
    README.md          # Executive summary and evidence-led investigation
    Playbook.md        # Detection, triage, investigation and response
    L2-Handover.md     # Tier 2 / DFIR handover
    Evidence/          # Sanitized screenshots, exports and evidence notes
Playbooks/
  001-ClickFix-Fake-CAPTCHA.md
  002-Credential-Harvesting-AiTM-Phishing.md
  003-MFA-Fatigue-Notification-Flood.md
```

## How to use a challenge

1. Read the scenario and identify the alert, user, host and time window.
2. Follow the **manual investigation guide** to locate relevant evidence.
3. Form a hypothesis before checking the next telemetry source.
4. Correlate identity, email, endpoint, DNS, network and cloud events.
5. Build a timeline and distinguish successful activity from failed attempts.
6. Map ATT&CK techniques only when the evidence supports the behavior.
7. Read the playbook for repeatable detection, triage and response.
8. Use the L2 handover to understand what Tier 2 / DFIR needs next.

The goal is to show **how an analyst reaches a conclusion**, not merely publish an answer key.

## Evidence and reporting standard

For each important finding:
- Identify the source, relevant field and timestamp.
- Explain why the event supports the conclusion.
- Correlate with another source where possible.
- Label the statement **Observed**, **Inferred** or **Recommended**.
- Record unresolved questions and evidence gaps.

A DNS lookup alone does not prove compromise. A denied authentication does not prove successful access. A port number alone does not prove a particular lateral-movement technique. Transfer volume alone does not identify the content of data transferred.

## AI-ready investigation design

Future AI-assisted workflows should:
- Normalize events into consistent fields (timestamp, source, host, user, event type, process, source/destination and raw evidence reference).
- Keep raw telemetry separate from analyst assessments and AI-generated summaries.
- Require every generated claim to cite an event or evidence ID.
- Separate facts, inferences, recommendations and confidence.
- Surface missing or conflicting evidence instead of filling gaps.
- Keep response actions human-approved; an LLM must not independently isolate hosts, disable accounts or block infrastructure.
- Measure evidence-citation accuracy, unsupported-claim rate, precision/recall, false-positive rate and analyst review time.

## Public portfolio safety

- Defang malicious domains and IPs.
- Never publish passwords, hashes, tokens, session IDs or confidential simulator content.
- Do not claim containment, recovery or notification actions were executed unless confirmed.
- Credit walkthroughs, hints and external references used during a challenge.
- Keep screenshots and exports sanitized.

## Disclaimer

For education and authorized simulation only. This repository does not represent production SOC employment or real-world incident response.

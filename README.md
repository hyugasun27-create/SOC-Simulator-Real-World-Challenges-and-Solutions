# SOC Simulator — Real-World Challenges & Solutions

Hands-on SOC investigations built around simulated SOC scenarios. This portfolio demonstrates evidence-led alert triage, incident reconstruction, MITRE ATT&CK mapping, escalation decisions, operational playbooks, detection engineering and AI-assisted investigation design.

> **Training portfolio:** These are simulated investigations, not production client incidents. Each write-up separates observed evidence, analyst interpretation, unknowns and recommended actions.

## Featured investigations

| Challenge | Focus | Deliverables |
|---|---|---|
| [Cloud Identity Under Siege](Challenges/Cloud-Identity-Under-Siege/) | Hybrid cloud identity, AzureHound / Graph enumeration, Kubernetes API access, endpoint staging, DNS and firewall correlation | Executive report, timeline, investigation guide, evidence register, SOC playbook, L2 handover, threat advisory, AI correlation design |
| [Finance Mailbox Takeover — AiTM](Challenges/Finance-Mailbox-Takeover-AiTM/) | SVG spearphishing, AiTM relay, session-cookie theft/replay, mailbox collection and external forwarding persistence | Executive case study, timeline, investigation guide, SOC playbook, L2/DFIR handover, evidence register, threat-intelligence analysis, AI correlation design |
| [QR Code Phishing](Challenges/QR-Code-Phishing/) | QR phishing, AiTM credential/session theft, mailbox and cloud activity | Investigation report |
| [MFA Fatigue — The Notification Flood](Challenges/MFA-Fatigue-Notification-Flood/) | MFA fatigue, AiTM, endpoint C2, hash-based remote authentication, staging and reported transfer | Report, playbook and L2 handover |
| ClickFix — The Fake CAPTCHA Trap | Social engineering, clipboard abuse, user-launched PowerShell and endpoint investigation | In progress; not presented as complete |

## Start with Cloud Identity Under Siege

1. [Executive incident report and timeline](Challenges/Cloud-Identity-Under-Siege/README.md)
2. [Manual investigation guide](Challenges/Cloud-Identity-Under-Siege/Investigation-Guide.md)
3. [Evidence register](Challenges/Cloud-Identity-Under-Siege/Evidence-Register.md)
4. [SOC response playbook](Challenges/Cloud-Identity-Under-Siege/Playbook.md)
5. [Tier 2 / DFIR handover](Challenges/Cloud-Identity-Under-Siege/L2-Handover.md)
6. [Threat advisory analysis](Challenges/Cloud-Identity-Under-Siege/Threat-Intelligence/Threat-Advisory-Analysis.md)
7. [AI-assisted correlation design](Challenges/Cloud-Identity-Under-Siege/AI-Correlation-Design.md)

## Start with the Finance Mailbox Takeover case

1. [Executive incident report and timeline](Challenges/Finance-Mailbox-Takeover-AiTM/README.md)
2. [Manual investigation guide](Challenges/Finance-Mailbox-Takeover-AiTM/Investigation-Guide.md)
3. [SOC response playbook](Challenges/Finance-Mailbox-Takeover-AiTM/Playbook.md)
4. [Tier 2 / DFIR handover](Challenges/Finance-Mailbox-Takeover-AiTM/L2-Handover.md)
5. [Evidence register](Challenges/Finance-Mailbox-Takeover-AiTM/Evidence-Register.md)
6. [Threat-intelligence analysis](Challenges/Finance-Mailbox-Takeover-AiTM/Threat-Intelligence/Threat-Advisory-Analysis.md)
7. [AI-assisted correlation design](Challenges/Finance-Mailbox-Takeover-AiTM/AI-Correlation-Design.md)
8. [Evidence folder and capture checklist](Challenges/Finance-Mailbox-Takeover-AiTM/Evidence/)

## Repository structure

```text
Challenges/
  <Challenge-Name>/
    README.md
    Investigation-Guide.md
    Evidence-Register.md
    Playbook.md
    L2-Handover.md
    Evidence/
    Threat-Intelligence/
    AI-Correlation-Design.md
Playbooks/
  001-ClickFix-Fake-CAPTCHA.md
  002-Credential-Harvesting-AiTM-Phishing.md
  003-MFA-Fatigue-Notification-Flood.md
  004-AiTM-Session-Theft-Mailbox-Takeover.md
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

AI-assisted workflows should:
- Normalize events into consistent fields and preserve raw evidence references.
- Keep raw telemetry separate from analyst assessments and AI-generated summaries.
- Require every generated claim to cite an event or evidence ID.
- Separate facts, inferences, recommendations and confidence.
- Surface missing or conflicting evidence instead of filling gaps.
- Keep response actions human-approved; an LLM must not independently isolate hosts, disable accounts or block infrastructure.
- Measure evidence-citation accuracy, unsupported-claim rate, precision/recall, false-positive rate and analyst review time.

## Public portfolio safety

- Defang malicious domains and IPs where appropriate.
- Never publish passwords, hashes, tokens, session IDs or confidential simulator content.
- Do not claim containment, recovery or notification actions were executed unless confirmed.
- Credit walkthroughs, hints and external references used during a challenge.
- Keep screenshots and exports sanitized.
- Do not attribute activity to a named actor without corroborating evidence.

## Disclaimer

For education and authorized simulation only. This repository does not represent production SOC employment or real-world incident response.

# SOC Simulator — Real-World Challenges & Solutions

Hands-on SOC investigations built around simulated SOC scenarios. This portfolio demonstrates evidence-led alert triage, incident reconstruction, MITRE ATT&CK mapping, escalation decisions, operational playbooks, detection engineering and AI-assisted investigation design.

> **Training portfolio:** These are simulated investigations, not production client incidents. Each write-up separates observed evidence, analyst interpretation, unknowns and recommended actions.

## KC7 investigations

| Investigation | Focus | Deliverables |
|---|---|---|
| [Afomiya — Identity and Sensitive-Information Investigation](Challenges/KC7-Afomiya-Investigation/) | KQL pivots across network, authentication and email telemetry; reconnaissance-style activity; evidence limitations | Case summary, investigation guide, evidence register, partial timeline, KQL patterns and lessons learned |

This is an educational KC7 investigation write-up based on retained analyst notes. It does not reproduce KC7 datasets, challenge assets or answer keys. Findings distinguish observations from hypotheses and explicitly document missing evidence.

## Featured investigations

| Challenge | Focus | Deliverables |
|---|---|---|
| [Edge-Device Exploitation & PowerShell Execution](Challenges/Edge-Device-Exploitation/) | SSL-VPN / edge-appliance threat intelligence, Sysmon PowerShell process evidence, endpoint correlation and L2 escalation | Incident report, timeline, investigation guide, evidence register, SOC playbook, L2/DFIR handover, threat advisory, AI correlation design |
| [Cloud Identity Under Siege](Challenges/Cloud-Identity-Under-Siege/) | Hybrid cloud identity, AzureHound / Graph enumeration, Kubernetes API access, endpoint staging, DNS and firewall correlation | Executive report, timeline, investigation guide, evidence register, SOC playbook, L2 handover, threat advisory, AI correlation design |
| [Finance Mailbox Takeover — AiTM](Challenges/Finance-Mailbox-Takeover-AiTM/) | SVG spearphishing, AiTM relay, session-cookie theft/replay, mailbox collection and external forwarding persistence | Executive case study, timeline, investigation guide, SOC playbook, L2/DFIR handover, evidence register, threat-intelligence analysis, AI correlation design |
| [QR Code Phishing](Challenges/QR-Code-Phishing/) | QR phishing, AiTM credential/session theft, mailbox and cloud activity | Investigation report |
| [MFA Fatigue — The Notification Flood](Challenges/MFA-Fatigue-Notification-Flood/) | MFA fatigue, AiTM, endpoint C2, hash-based remote authentication, staging and reported transfer | Report, playbook and L2 handover |
| ClickFix — The Fake CAPTCHA Trap | Social engineering, clipboard abuse, user-launched PowerShell and endpoint investigation | In progress; not presented as complete |


| [Suspicious Executable Process Burst — JustAskJacky.exe](Challenges/Suspicious-Executable-Process-Burst/) | XDR process-burst triage, Temp-folder artifact correlation, SHA256 pivoting and L2/DFIR escalation | Executive case study, evidence register, investigation guide, MSSP notification, L2 handover, SOC playbook |

## Start with Suspicious Executable Process Burst
1. [Case study and analyst conclusion](Challenges/Suspicious-Executable-Process-Burst/README.md)
2. [Evidence register](Challenges/Suspicious-Executable-Process-Burst/Evidence-Register.md)
3. [Manual investigation guide](Challenges/Suspicious-Executable-Process-Burst/Investigation-Guide.md)
4. [MSSP customer notification](Challenges/Suspicious-Executable-Process-Burst/Customer-Notification.md)
5. [Tier 2 / DFIR handover](Challenges/Suspicious-Executable-Process-Burst/L2-DFIR-Handover.md)
6. [SOC triage playbook](Challenges/Suspicious-Executable-Process-Burst/Playbook.md)

## Start with Edge-Device Exploitation
1. [Incident report](Challenges/Edge-Device-Exploitation/Incident-Report.md)
2. [Investigation guide](Challenges/Edge-Device-Exploitation/Investigation-Guide.md)
3. [Evidence register](Challenges/Edge-Device-Exploitation/Evidence-Register.md)
4. [SOC playbook](Challenges/Edge-Device-Exploitation/Playbook.md)
5. [L2 / DFIR handover](Challenges/Edge-Device-Exploitation/L2-DFIR-Handover.md)
6. [Threat-intelligence analysis](Challenges/Edge-Device-Exploitation/Threat-Intelligence/Threat-Advisory-Analysis.md)
7. [AI correlation design](Challenges/Edge-Device-Exploitation/AI-Correlation-Design.md)
8. [Timeline](Challenges/Edge-Device-Exploitation/Timeline.md)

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
2. Follow the manual investigation guide to locate relevant evidence.
3. Form a hypothesis before checking the next telemetry source.
4. Correlate identity, email, endpoint, DNS, network and cloud events.
5. Build a timeline and distinguish successful activity from failed attempts.
6. Map ATT&CK techniques only when evidence supports the behavior.
7. Use the playbook for repeatable triage and response.
8. Use the L2 handover to understand what Tier 2 / DFIR needs next.

The goal is to show **how an analyst reaches a conclusion**, not merely publish an answer key.

## Evidence and reporting standard
For each important finding, identify the source, field and timestamp; explain why it supports the conclusion; correlate with another source where possible; label statements **Observed**, **Inferred** or **Recommended**; and record unresolved questions.

A DNS lookup alone does not prove compromise. A denied authentication does not prove successful access. A port number alone does not prove a lateral-movement technique. Transfer volume alone does not identify transferred content.

## AI-ready investigation design
AI-assisted workflows should normalize events, preserve raw evidence references, cite every generated claim, separate facts from inferences and recommendations, surface missing/conflicting evidence, require human approval for response actions, and measure citation accuracy, unsupported-claim rate, precision/recall, false positives and analyst review time.

## Public portfolio safety
- Defang malicious domains and IPs where appropriate.
- Never publish passwords, tokens, session IDs or confidential simulator content.
- Do not claim response actions were executed unless confirmed.
- Credit walkthroughs and external references used.
- Sanitize screenshots and exports.
- Do not attribute activity to a named actor without corroborating evidence.

## Disclaimer
For education and authorized simulation only. This repository does not represent production SOC employment or real-world incident response.

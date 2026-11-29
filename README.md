# SOC Simulator — Real-World Challenges & Solutions

Hands-on SOC investigations using SOC Simulator scenarios. This repository documents alert triage, evidence-driven analysis, incident timelines, MITRE ATT&CK mapping, escalation decisions, and detection improvements.

> **Learning portfolio:** Scenarios are training simulations. Findings and response recommendations are documented from the available simulated evidence—not represented as real-world incident experience.

## Investigation methodology

For each scenario, I aim to follow a consistent workflow:

1. **Triage** — establish alert context, affected user/host, and initial severity.
2. **Evidence collection** — inspect relevant logs, artifacts, process activity, network indicators, and timestamps.
3. **Analysis** — validate hypotheses and correlate events; distinguish confirmed facts from assumptions.
4. **Timeline** — reconstruct activity in chronological order.
5. **Classification** — determine likely incident type and map relevant MITRE ATT&CK techniques where evidence supports it.
6. **Decision** — document disposition, escalation, and recommended containment.
7. **Detection improvement** — identify monitoring gaps and propose detection logic or follow-up.

## Repository structure

```
Challenges/
  ClickFix-Fake-CAPTCHA/
    README.md
    Evidence/
Detection-Rules/
Incident-Reports/
SOC-Notes/
```

## Challenges

| Challenge | Focus | Status |
|---|---|---|
| [ClickFix: The Fake CAPTCHA Trap](Challenges/ClickFix-Fake-CAPTCHA/) | Social engineering, clipboard abuse, user-launched PowerShell, endpoint investigation | In progress — initial triage documented |

## Reporting standards

- Record evidence and explain how it supports each conclusion.
- Separate observed facts, interpretations, and recommendations.
- Include relevant timestamps, host/user context, and defanged indicators when appropriate.
- Never publish credentials, live malicious links, personal information, or sensitive simulator data.
- Credit walkthroughs, hints, or external references used during a challenge.

## Disclaimer

This repository is for education and authorized simulation only. Analysis is performed in the SOC Simulator environment and does not endorse executing suspicious commands on real systems.

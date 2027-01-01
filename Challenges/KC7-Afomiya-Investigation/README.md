# KC7 — Afomiya Identity and Sensitive-Information Investigation

> **Scenario source:** KC7 educational investigation  
> **Portfolio status:** Investigation notes published; independent validation and full evidence capture remain incomplete  
> **Environment:** KC7 training dataset  
> **Purpose:** Demonstrate an evidence-led investigation workflow using KQL. This is a training exercise, not a production incident.

## Executive summary

This investigation examined suspicious activity associated with an IP address observed in KC7 network telemetry, searches concerning an individual's personal information, a suspicious authentication user-agent, and later email records whose subjects referred to payment details and a passport scan.

The available evidence supports further investigation of possible targeted reconnaissance and potential sensitive-information handling. It does not, by itself, establish the identity of an attacker, prove that the suspicious login succeeded, confirm that an email attachment existed, or demonstrate that data was exfiltrated.

**Analyst assessment:** Suspicious activity requiring further correlation and validation. Confidence is limited by the partial evidence retained in the learning notes.

## Scope and evidence limitations

This write-up records the investigation observations and KQL methods retained in the analyst's notes. It does not reproduce KC7's underlying datasets, challenge assets, answer keys or screenshots.

- Timestamps below are UTC as shown in the training data.
- The suspicious IP is defanged in this public write-up.
- The displayed IP geolocation is a lead only; it does not identify the operator's physical location.
- A user-agent string is client-supplied and can be spoofed.
- Email subjects are not proof of attachment contents or successful data transfer.
- The email records' attachment field was noted as empty in the available results.
- Complete raw rows, query outputs and independent corroborating telemetry were not retained here.

## Key observations

| Ref | Classification | Observation | What it supports | What it does not prove |
|---|---|---|---|---|
| OBS-01 | Observed | Network events associated with the same suspicious source IP included searches about clothing, social-media location clues, story screenshots, home-address information and payment-app history. | A pattern of queries concerning personal information and possible victim profiling. | The operator's identity, intent, or whether every request was malicious. |
| OBS-02 | Observed | KC7 displayed the source IP as geolocated to Jinan, Shandong, China, with a network range shown as 182.45.0.0/17. | A geolocation/network-enrichment lead for further validation. | The operator's actual location or attribution to a country or person. |
| OBS-03 | Observed | A suspicious authentication record contained a Windows/Trident/IE11-style user-agent string. | A client fingerprint worth correlating with authentication and endpoint records. | The actual operating system, browser, device, or successful account access. |
| OBS-04 | Observed | On 2025-04-08, email records from the simulated account to an external recipient had subjects referring to payment details and a passport scan. | A potential sensitive-information handling concern that warrants message-level review. | That an attachment was present, that its contents were sensitive, or that exfiltration occurred. The attachment field in the available results was empty. |

## Investigation conclusion

The evidence indicates suspicious reconnaissance-style searches and email activity that merits further validation. The relationship between the network activity, authentication record and later email events remains a hypothesis until corroborated with account, session, mailbox-rule, message-content and endpoint telemetry.

Do not classify this as confirmed account compromise or confirmed data exfiltration on the evidence currently retained.

## Recommended follow-up

1. Validate whether the suspicious authentication was successful and correlate it with sign-in status, source, device and session identifiers.
2. Review mailbox audit events, forwarding rules, delegates, message trace and original message metadata.
3. Confirm whether the email records represent manual forwarding, automated forwarding or another workflow.
4. Retrieve attachment metadata and content only through the authorised training environment; preserve hashes and timestamps if available.
5. Correlate the source IP and user-agent with other authentication and network events, treating both as leads rather than identity proof.
6. Establish whether the searches and email activity are causally connected before assigning a single incident narrative.
7. Escalate if corroborating evidence establishes unauthorised access or exposure of sensitive information.

## MITRE ATT&CK

No technique is asserted as confirmed in this report. Reconnaissance-oriented techniques may be considered as hypotheses only after the underlying activity and mapping are validated against the current ATT&CK knowledge base.

## Investigation files

- [Investigation guide](Investigation-Guide.md)
- [Evidence register](Evidence-Register.md)
- [Timeline](Timeline.md)
- [KQL query patterns](KQL-Queries.md)
- [Lessons learned](Lessons-Learned.md)

## Attribution and disclaimer

KC7 is the source of the training scenario. The investigation notes and analysis in this folder are the analyst's own educational commentary. KC7 datasets, assets and answer keys are not reproduced here. This portfolio is for non-commercial education and authorised training only.

# Evidence Register — KC7 Afomiya Case

> This register reflects the analyst's retained investigation notes, not a complete export of the KC7 dataset. Evidence references are local portfolio identifiers, not KC7 record IDs.

| Ref | Source | Time (UTC) | Observation | Classification | Confidence / limitation |
|---|---|---|---|---|---|
| EV-01 | Inbound network events | 2025-04-03 14:13:21 | Search request concerning the brand of leggings worn by Afomiya. | Observed | Exact row not retained in this document; context alone does not establish intent. |
| EV-02 | Inbound network events | 2025-04-03 14:23:21 | Search request concerning how to infer an influencer's location from an Instagram story. | Observed | Suggests interest in location information; no proof of physical tracking. |
| EV-03 | Inbound network events | 2025-04-04 10:57:29 | Search request asking whether an influencer can detect story screenshots. | Observed | Contextual lead only. |
| EV-04 | Inbound network events | 2025-04-04, time not retained | Search request concerning the individual's home address. | Observed | Exact timestamp and row not retained. |
| EV-05 | Inbound network events | 2025-04-04 14:21:29 | Search request concerning whether Afomiya's Venmo history was public. | Observed | Indicates interest in payment-related personal information; no access to an account is established. |
| EV-06 | Authentication event | Timestamp not retained | User-agent string reported a Windows NT 6.3 / WOW64 / Trident 7.0 / rv:11.0 client. | Observed | User-agent is client-reported and spoofable; authentication result and device identity require validation. |
| EV-07 | KC7 IP enrichment | Timestamp not retained | KC7 displayed the source IP as geolocated to Jinan, Shandong, China and associated with 182.45.0.0/17. | Observed enrichment | Geolocation is approximate and does not attribute an actor. |
| EV-08 | Email table | 2025-04-08 15:55:21 | Email subject referred to forwarded payment details / a direct-deposit form. | Observed | Attachment field was empty in the retained result; no document transfer is established. |
| EV-09 | Email table | 2025-04-08 15:56:38 | Email subject referred to a passport scan marked confidential. | Observed | Attachment field was empty in the retained result; no passport image or exfiltration is established. |

## Indicator handling

- Suspicious source IP: 182[.]45[.]67[.]89 (defanged).
- Related network range shown by KC7: 182[.]45[.]0[.]0/17 (defanged).
- Simulated sender and recipient addresses are not repeated here to avoid turning this note into a raw challenge-data dump.

## Gaps

1. Full raw network rows and complete URL values.
2. Authentication timestamp, result, status and correlation identifiers.
3. Message IDs, attachment metadata and message trace.
4. Mailbox audit events and forwarding-rule history.
5. Endpoint/device telemetry to validate the user-agent.
6. Evidence linking the network activity to the authentication and email events.

## Handling note

Do not convert a subject line, IP geolocation or user-agent into a confirmed incident fact. Preserve source context and record what each artefact cannot prove.

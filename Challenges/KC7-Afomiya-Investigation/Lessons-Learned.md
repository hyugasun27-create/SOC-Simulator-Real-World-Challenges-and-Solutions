# Lessons Learned — KC7 Afomiya Case

## Investigation lessons

1. **KQL is the instrument, not the investigation.** The value comes from choosing a useful pivot, understanding the result and deciding what to test next.
2. **A search term is a lead, not a verdict.** Context and corroborating telemetry determine whether activity is suspicious.
3. **Build the timeline early.** Preserve timestamps and time zones, sort events and mark gaps instead of filling them with assumptions.
4. **Treat enrichment carefully.** IP geolocation can guide a pivot but cannot identify a person or prove physical location.
5. **Treat user-agent strings as untrusted input.** They describe what the client reported, not necessarily the actual device or browser.
6. **Do not infer exfiltration from an email subject.** Confirm message content, attachment metadata, message trace and mailbox audit evidence.
7. **Separate correlation from causation.** Events occurring in the same broad period are not automatically part of one attack chain.
8. **Unknowns belong in the report.** A defensible conclusion is stronger when it states exactly what the evidence cannot establish.

## What I would improve next time

- Capture the complete relevant rows and exact query outputs as I investigate.
- Record query purpose, filters, result count and interpretation in a query log.
- Pivot from IP to account, session, device and message identifiers where available.
- Validate authentication success before using the phrase account compromise.
- Inspect mailbox rules and audit records before concluding that forwarding was automatic.
- Maintain an evidence register alongside the timeline rather than reconstructing it afterward.

## Analyst reflection

The strongest outcome of this exercise is not a dramatic attacker narrative. It is the ability to state a bounded conclusion: suspicious reconnaissance-style activity and potentially sensitive email handling were observed, but successful account takeover and data exfiltration were not established by the evidence retained.

## Next practice target

Repeat the investigation using a fresh evidence capture. Aim to produce a reproducible timeline, a concise customer update, a Tier 2 handover and an evidence appendix with source fields and exact timestamps.

# Investigation Guide — KC7 Afomiya Case

## Objective

Reconstruct what can be established from suspicious network, authentication and email activity while keeping observed facts separate from hypotheses.

## Investigation method

### 1. Establish the scope

Record the table names, time range, relevant identities, source IPs and available fields before querying. Confirm the schema rather than assuming field names.

Questions:
- Which events are directly associated with the suspicious source IP?
- What activity preceded the authentication event?
- Is there evidence of successful authentication?
- Are the later email records linked to the same identity and session?
- What evidence is missing?

### 2. Review network activity

Filter the relevant network-event table by the suspicious source IP and sort chronologically. Review the requested URLs and methods.

The retained notes describe searches concerning personal appearance, social-media location clues, story screenshots, home-address information and payment-app history.

**Interpretation:** The pattern is consistent with possible victim-focused reconnaissance. It is not sufficient to identify the operator or prove that the same person performed every action.

### 3. Validate the authentication event

Inspect the authentication record, including:
- timestamp and time zone;
- account identifier;
- source IP;
- result/status and failure reason;
- user-agent;
- device, session and correlation identifiers, if available.

The recorded user-agent resembles a Windows 8.1 / Internet Explorer 11 client. Treat this as a reported client string, not verified endpoint identity. Confirm the authentication result before describing the account as compromised.

### 4. Review email activity

Search the email table for the relevant simulated account and the records whose subjects referred to payment details and a passport scan.

Inspect sender and recipient, timestamp, subject, verdict, attachment metadata, message ID and direction, plus forwarding-rule or mailbox-audit evidence.

The retained result showed an empty attachment field. Do not infer that a passport or payment document was attached or transferred from the subject alone.

### 5. Correlate and challenge the hypothesis

Build a single timeline only where identifiers and timestamps support correlation. Ask:
- Is there a common account, session, message ID or device?
- Could the email events be legitimate business activity?
- Are there mailbox rules or audit events showing automatic forwarding?
- Do the network and authentication records share a reliable identifier?
- Are there missing events or gaps in the available dataset?

### 6. State a defensible conclusion

Use four labels:
- **Observed:** directly present in a retained record.
- **Inferred:** interpretation supported by one or more observations.
- **Unknown:** not established by available evidence.
- **Recommended:** proposed next action.

The current retained evidence supports suspicious reconnaissance-style activity and a sensitive-information concern. It does not establish successful account takeover or confirmed exfiltration.

## Escalation threshold

Escalate for Tier 2 review if additional evidence confirms successful unauthorised authentication, mailbox persistence, unauthorised forwarding, access to sensitive attachments or other material impact.

## Reproducibility checklist

- [ ] Confirm table and field names.
- [ ] Preserve the original query and time range.
- [ ] Record result counts and timestamps.
- [ ] Capture relevant rows without exposing secrets.
- [ ] Correlate account/session/message identifiers.
- [ ] Document failed pivots and missing telemetry.
- [ ] Record confidence and limitations.

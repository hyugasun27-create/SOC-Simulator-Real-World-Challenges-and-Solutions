# Manual Investigation Guide

This guide explains how to reproduce the analyst reasoning from the challenge panels. It is deliberately a method guide, not an answer dump.

## 1. Scope the endpoint

**Question to answer:** Which workstation produced the relevant endpoint telemetry?

1. Open the XDR Process Tree.
2. Identify the host and user shown in the process tree header.
3. Cross-check the host in the timeline events.
4. Ignore unrelated workstation heartbeat and routine network events.

**Record:** hostname, username, operating system and investigation window.

## 2. Trace the browser destination

1. Start with the browser ProcessCreate event that opened a local file.
2. Review the immediately following proxy/network event.
3. Correlate DNS query, DNS response, TLS SNI and network connection.
4. Distinguish the external relay destination from legitimate Microsoft services accessed on other dates.

**Record:** local file, domain, resolved IP, timestamp and telemetry source.

## 3. Classify the AiTM detection

1. Open the XDR Behaviors panel.
2. Locate the critical network detection at 20 April 10:16:05.
3. Read the technique name and ID assigned by the platform.
4. Open the event details and record the unusual request-body characteristic.
5. Correlate it with the browser destination and subsequent sign-in.

**Analyst check:** Do not map a generic phishing technique when the platform detection specifically identifies the in-path relay behavior.

## 4. Investigate session-cookie theft

1. Find the next identity/endpoint behavior detection after the successful sign-in.
2. Inspect the cookie-store file creation event.
3. Review the process responsible for writing the artefact.
4. Correlate file creation with the headless automation process and successful sign-in.

**Record:** detection label, technique ID, file path, process and timestamp.

## 5. Identify the shared ATT&CK tactic

1. Read the tactic labels for the two related detections.
2. Compare the tactic fields rather than the vendor's threat-family description.
3. Use the ATT&CK tactic name shown by the platform.

**Analyst check:** A phishing-as-a-service brand or delivery model is not an ATT&CK tactic.

## 6. Trace the delivered file

1. Find the Outlook attachment/FileCreated event on the affected endpoint.
2. Inspect the browser ProcessCreate command line.
3. Identify the local file path opened by the browser.
4. Correlate the filename with the email-delivery event and Downloads path.

**Record:** attachment name, delivery event, endpoint and open time.

## 7. Find the immediate parent process

1. Locate the headless automation binary in the Process Tree.
2. Record its PID and Parent PID.
3. Find the process entry matching that Parent PID.
4. Report the immediate parent process—not the child binary, grandparent or user account.

## 8. Separate mailbox collection from persistence

This distinction is important:

- **Mailbox collection:** non-interactive EWS session reads mailbox items. Record source IP, operation and item count.
- **Mailbox persistence:** inbox rule forwards incoming messages outside the tenant and may delete the original. Record the rule's exact behavior and destination.

The final containment-oriented task may describe the forwarding rule rather than the earlier mailbox-read detection. Read the full task wording carefully and match the behavior described to the correct XDR detection.

## 9. Build the incident timeline

Use a consistent table:

| Timestamp | Source | Event | User / host | Why it matters |
|---|---|---|---|---|
| | Email / endpoint | Attachment delivered or saved | | |
| | Endpoint | Browser opened local file | | |
| | DNS / proxy | Redirect and external connection | | |
| | XDR | AiTM behavior | | |
| | Identity | Successful sign-in / session reuse | | |
| | Endpoint | Automation and cookie artefact | | |
| | Identity audit | MFA method change | | |
| | Cloud mail | Mailbox read | | |
| | Cloud mail | Forwarding rule | | |

Normalize timezone before combining sources. If the challenge does not provide timezone, state that limitation rather than assuming UTC.

## 10. Final quality check

Before submitting an incident conclusion:
- Does every finding have a source and timestamp?
- Did you correlate at least two telemetry sources for the main attack chain?
- Did you distinguish the browser's parent process from the launched child?
- Did you separate mailbox reads from inbox-rule persistence?
- Did you exclude unrelated alerts and events?
- Did you avoid attributing the campaign to a named actor without evidence?
- Did you separate observed events from inferred intent and recommended actions?

# Evidence Register

## Handling notes

This register summarizes evidence visible in the SOC Simulator challenge and analyst-provided excerpts. It is not a substitute for original logs or forensic acquisition. No original screenshots or raw exports were included with this repository update.

Use sanitized copies only. Do not publish passwords, session IDs, access tokens, personal data, unredacted mailbox contents or sensitive internal identifiers.

## Evidence index

| ID | Source / panel | Timestamp | Observation | Supports | Limitation |
|---|---|---|---|---|---|
| E-01 | Timeline / endpoint FileCreated | 20 Apr 2025, 09:05 | Outlook saved a mail attachment to Downloads on `corp-wks-082` | Email-to-endpoint delivery chain | Filename must be confirmed from attachment detail / process path |
| E-02 | Process Tree / ProcessCreate | 20 Apr 2025, 10:15:22 | Edge opened `invoice.svg` from Amanda's Downloads folder | Attachment opened | Process event alone does not prove malicious script execution |
| E-03 | Proxy / DNS | 20 Apr 2025, 10:15:23 | Local-file navigation redirected to `ywnjb.com`; DNS resolved to `207.35.10.251` | External relay path | Reputation/ownership not independently established |
| E-04 | Network / XDR T1557 | 20 Apr 2025, 10:16:05 | Unusual U+FFA0 filler-character ratio in browser request bodies | AiTM behavior | Detection is simulator-assigned; preserve underlying raw event if available |
| E-05 | AAD sign-in | 20 Apr 2025, 10:18:45 | Successful Amanda sign-in from `207.35.10.251` | Account authentication through relay | Full authentication context not supplied |
| E-06 | Sysmon ProcessCreate | 20 Apr 2025, 10:19:39 | `phantomjs.exe` PID 1004; parent Edge PID 1000 | Browser-launched headless automation | Binary hash/signature not supplied |
| E-07 | File system / XDR T1539 | 20 Apr 2025, 10:19:40 | Cookie-store artefact written under user's Temp directory | Session-cookie theft hypothesis | File contents were not acquired or inspected |
| E-08 | AAD sign-in | 20 Apr 2025, 10:21:30 | Same session identifier observed from `142.49.148.88` | Session reuse/replay hypothesis | Full device and token telemetry not supplied |
| E-09 | AAD audit | 20 Apr 2025, 10:24:58 | New MFA method registered for Amanda | Identity persistence / account manipulation | Method type and registering actor details not supplied |
| E-10 | CloudAppEvent / EWS | 20 Apr 2025, 10:34:18 | Non-interactive EWS session from `45.227.255.101` read 48 mailbox items | Mailbox collection | Individual message IDs/content not supplied |
| E-11 | XDR behavior | 21 Apr 2025, 14:00 | Inbox rule forwarded externally and set `DeleteMessage` | Mailbox persistence / collection | Destination value and rule conditions not supplied |

## Correlation notes

- E-01 and E-02 establish a plausible delivery-to-open sequence on the same endpoint.
- E-02 and E-03 connect local-file browser activity to external infrastructure.
- E-04 and E-05 correlate the relay behavior with a successful account sign-in.
- E-06 and E-07 support investigation of browser-launched automation and cookie artefacts.
- E-05 and E-08 support a session-reuse hypothesis; retain the original identity events for validation.
- E-09, E-10 and E-11 show post-authentication account and mailbox activity.

## Evidence not available in the supplied excerpts

- Original email (.eml/.msg), full headers and message ID.
- SHA-256 hashes and forensic copies of `invoice.svg`, `phantomjs.exe` and cookie-store artefact.
- Full sign-in and audit JSON records, including complete device/user-agent fields.
- Complete EWS audit records and list of accessed messages.
- Full inbox rule object and external destination.
- Sanitized screenshots or exports from the simulator.

## Evidence preservation checklist

- [ ] Export original email and headers.
- [ ] Export endpoint process, file and network events.
- [ ] Preserve relevant browser artefacts using approved forensic procedure.
- [ ] Export identity sign-in and audit records.
- [ ] Export mailbox audit and inbox-rule details.
- [ ] Record acquisition time, timezone, collector and integrity hash.
- [ ] Redact user identifiers, tokens, session IDs and sensitive message content before publication.

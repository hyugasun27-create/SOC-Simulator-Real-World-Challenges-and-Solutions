# Tier 2 / DFIR Handover — MFA Fatigue

> Simulated training scenario. Recommended response actions are not represented as completed unless separately verified.

## Summary

A Dropbox-themed phishing lure led to an AiTM-style credential/session capture flow targeting `nora.beckett`. Five MFA prompts were denied before one approval. A token-based sign-in was followed by suspicious endpoint execution, C2 communication, reconnaissance and remote activity against `WS-MKT-02` using NTLM hash material. Simulator telemetry reported approximately 4.2 GB of outbound transfer to C2 over six hours.

**Priority:** High; validate potential confidentiality impact with data owners.  
**Primary assets:** `corp-wks-042`, `WS-MKT-02` (`10.0.1.112`).  
**Main unresolved question:** What data, if any, was included in the reported transfer?

## Confirmed observations

- Five MFA denials followed by an approval.
- Token-based logon from the observed source IP.
- Unsigned executable ran from the user's Temp directory.
- Suspicious process communicated with scenario C2 infrastructure.
- Reconnaissance commands queried identity, network and domain group information.
- Python launched `wmiexec.py` with NTLM hash material against `10.0.1.112`.
- Timeline recorded accepted SMB authentication and remote execution/file enumeration on `WS-MKT-02`.
- Marketing data was staged under `C:\Windows\Temp\staging\`.
- XDR/network telemetry reported approximately 4.2 GB transferred to C2 over six hours.

## Scope matrix

| Asset | Evidence | Assessment |
|---|---|---|
| `corp-wks-042` | User phishing/MFA chain, suspicious executable and C2 | Confirmed suspicious endpoint activity |
| `WS-MKT-02` (`10.0.1.112`) | Accepted remote authentication, execution, enumeration and staging | Confirmed remote activity; investigate full scope |
| `WS-HR-01` (`10.0.1.105`) | SMB attempt denied | Failed attempt; successful compromise not established by this event |
| `WS-SALES-01` (`10.0.1.98`) | SMB attempt denied | Failed attempt; successful compromise not established by this event |
| `LAPTOP-ENG-03` (`10.0.1.88`) | DNS lookup in supplied timeline | DNS alone does not establish compromise |

## Immediate Tier 2 priorities

1. Preserve identity, MFA, email, endpoint, DNS, firewall/proxy and cloud audit logs. Record event IDs, time zones and collection timestamps.
2. Revoke affected sessions/refresh tokens, reset credentials, re-enrol MFA and inspect active sessions, OAuth grants, mailbox rules and cloud access.
3. Validate and isolate `corp-wks-042` and `WS-MKT-02` through EDR under incident authority.
4. Acquire the suspicious executable's hash, signer and metadata; hunt across the estate.
5. Correlate source and target-side WMI, SMB, Windows logon and process-creation events.
6. Identify staged files, map them to data owners/classification and reconcile the 4.2 GB transfer with network and endpoint records.
7. Validate and block C2 indicators through DNS filtering and perimeter controls; monitor for alternate destinations.
8. Hunt for the same process, domains/IPs, command-line patterns and authentication behavior across endpoints.

## Indicators (defanged)

| Type | Indicator |
|---|---|
| User | `nora.beckett` |
| Initial workstation | `corp-wks-042` |
| C2 domain | `c2[.]flowerstorm-auth[.]net` |
| Phishing/redirect domains | `drbx-share[.]com`, `flowerstorm-auth[.]net` |
| C2 IP | `103[.]112[.]22[.]236` |
| Observed source IP | `198[.]88[.]230[.]252` |
| Suspicious process | `adversary-ai-agent.exe` |
| Remote tooling | `wmiexec.py` |
| Remote target | `WS-MKT-02` / `10.0.1.112` |

Do not publish NTLM hash values, passwords, tokens, session identifiers or raw credential material.

## ATT&CK mapping

- **T1621 — Multi-Factor Authentication Request Generation:** repeated prompts and eventual approval.
- **T1550.002 — Pass the Hash:** NTLM hash material used in remote authentication.
- **T1047 — Windows Management Instrumentation:** remote WMI execution evidence.
- **T1041 — Exfiltration Over C2 Channel:** reported transfer to C2; validate context and content.

Do not add T1021.002 solely because port 445 appears. Require evidence of SMB administrative-share use.

## Unknowns and evidence gaps

- Exact content, sensitivity and ownership of the reported transfer.
- Malware hash, complete binary analysis and persistence status.
- Whether additional accounts or endpoints were affected.
- Whether all sessions and tokens were revoked.
- Whether endpoint isolation and network blocks were successfully applied.
- Whether transfer volume includes non-sensitive or duplicate data.

## Requested Tier 2 / DFIR actions

- [ ] Acquire and preserve forensic images or targeted triage packages.
- [ ] Verify identity-provider session revocation and MFA reset.
- [ ] Determine whether AiTM token theft/replay is supported by identity telemetry.
- [ ] Hunt for executable hash and related process lineage.
- [ ] Review target-side WMI, SMB, logon and process events.
- [ ] Identify staged files and assess data classification.
- [ ] Reconcile transfer volume, destination and time window.
- [ ] Assess HR, Sales and Engineering endpoints using authentication and execution evidence, not DNS alone.
- [ ] Document confirmed containment/recovery outcomes and residual risk.

## Evidence handling

Record collector, source system, collection time/time zone, original filename, artifact hash and storage location. Preserve originals and analyze working copies. Redact secrets before adding evidence to a public portfolio.

## Handover note

The highest-priority unresolved business question is the nature and sensitivity of the data represented by the 4.2 GB transfer record. Treat it as a potential exposure requiring prompt validation, not proof that a particular regulated dataset was exfiltrated.

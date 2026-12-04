# Threat Intelligence Analysis: AiTM Phishing & Session Cookie Theft

## Source

Sekoia.io — [Global Analysis of Adversary-in-the-Middle Phishing Threats](https://blog.sekoia.io/global-analysis-of-adversary-in-the-middle-phishing-threats/)

This document summarizes the advisory supplied during the training challenge. Consult the source directly for its full analysis and current context.

## Executive intelligence summary

Adversary-in-the-middle (AiTM) phishing infrastructure can proxy a legitimate authentication flow through a lookalike page. When the victim completes authentication and MFA through the proxy, the operator may capture an authenticated session artefact and attempt to reuse it. This shifts the defender's focus from password theft alone to session integrity, token protection, identity risk and post-authentication activity.

The broader threat ecosystem includes commoditized phishing-as-a-service offerings. The advisory mentions Tycoon 2FA and discusses tradecraft associated with identity-centric intrusion groups. These are contextual examples only; the simulator evidence in this case does **not** attribute the activity to a named service or actor.

## Lifecycle mapped to this case

| General threat pattern | Case evidence | Assessment |
|---|---|---|
| Spearphishing lure | SVG attachment `invoice.svg` delivered to Amanda | Observed |
| Browser handoff to relay | Edge opened local SVG and navigated to `ywnjb.com` | Observed |
| Real-time AiTM behavior | T1557 detection and unusual request-body pattern | Observed by simulator |
| Session-cookie theft | T1539 detection and cookie-store artefact | Observed by simulator |
| Session replay | Same session identifier from two IP addresses | Observed; replay interpretation supported |
| MFA/account persistence | New MFA method registered | Observed |
| Mailbox collection | 48 items read through non-interactive EWS | Observed |
| Mailbox rule abuse | External forwarding rule with DeleteMessage enabled | Observed |

## ATT&CK mapping discipline

The advisory gives broad mappings including:
- **T1566 — Phishing:** the attachment-based lure.
- **T1078 — Valid Accounts:** legitimate account access using compromised authentication material.
- **T1098 — Account Manipulation:** changes to authentication methods or account configuration.

The simulator independently assigned:
- **T1557 — Adversary-in-the-Middle**
- **T1539 — Steal Web Session Cookie**
- **Use Alternate Authentication Material: Web Session Cookie**
- **Email Collection: Remote Email Collection**
- **Email Forwarding Rule**

Use the simulator's exact behavior labels for the challenge findings. Do not treat the advisory's generic lifecycle mappings as proof that every related technique occurred in this specific scenario.

## Detection opportunities

1. Correlate sign-ins with unusual IP, device, client application or user-agent changes.
2. Detect one session/token identifier used across distinct source networks or devices within an unusual interval.
3. Alert on new authentication-method registration followed by mailbox or sensitive cloud access.
4. Detect new external inbox forwarding rules and destructive rule actions.
5. Baseline EWS/Graph mailbox-read volume and flag unusual non-interactive access.
6. Correlate local HTML/SVG file opens, browser redirects, rare domains and suspicious child processes.
7. Hunt for browser cookie-store access or writes by unexpected processes.

## Mitigations

- Prefer phishing-resistant FIDO2/passkey authentication and deploy token/session protections supported by the identity platform.
- Use Conditional Access and device compliance/risk policies appropriate to the organization.
- Restrict or inspect risky attachment types such as SVG and HTML where business requirements permit.
- Alert on MFA-method changes, inbox-rule creation, external forwarding and abnormal mailbox access.
- Review session revocation and recovery procedures; a password reset alone may not remove every persistence artefact.
- Train high-risk business functions to report unexpected attachment-driven login flows.

## Attribution and confidence statement

The activity is **unattributed**. No supplied evidence proves use of Tycoon 2FA, Scattered Spider or another named actor. Similarity to a known AiTM tradecraft pattern is not attribution. Any campaign or actor claim requires independent infrastructure, tooling or intelligence corroboration.

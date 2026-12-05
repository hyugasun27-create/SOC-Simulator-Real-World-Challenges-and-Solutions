# SOC Playbook — Suspected Hybrid Cloud Identity and Data Staging

## Trigger

Use this playbook when multiple signals suggest suspicious cloud identity discovery, privileged Kubernetes API use, credential/configuration-file staging or unusual outbound activity from an endpoint.

## Severity guidance

**Initial severity: High — pending validation.**

Raise to Critical if investigation confirms active privileged token misuse, access to sensitive storage, credential persistence, or ongoing exfiltration. Lower severity only after the activity is validated as authorized and the evidence is documented.

## Triage

1. Confirm affected host, user, service account and event time.
2. Preserve endpoint, identity, DNS, firewall, Kubernetes and cloud audit telemetry.
3. Determine whether the activity was authorized maintenance or a known security assessment.
4. Validate the AzureHound process chain and service-account permissions.
5. Validate the `kubectl.exe` launcher and Kubernetes API audit events.
6. Review `.env` and etcd-related artifacts using approved forensic procedures.
7. Correlate DNS resolution with the exact outbound connection and firewall verdict.
8. Check Entra application consent, service-principal credentials, role assignments and storage access.

## Detection hypotheses

### A. Cloud directory enumeration
Alert when directory-enumeration tooling or unusual Graph API activity runs under a service account, especially from a workstation or outside an approved maintenance window.

**Enrichment:** parent process, command line, account, device, app ID, Graph API operations, role and group enumeration volume.

### B. Unusual Kubernetes administrative client
Alert when `kubectl.exe` is executed from an unexpected endpoint or account, particularly when followed by unusual API reads of secrets, config maps or cluster resources.

**Enrichment:** command line, parent process, user, API verb, resource, namespace, authorization result and cluster identity.

### C. Sensitive-file staging
Alert on new `.env`, key, token, certificate or etcd-related files in user Temp directories or unusual temporary paths. Prioritize events where the creator is a shell, script host or unexpected executable.

**Enrichment:** file hash, size, creator process, user, source URL/IP, file type and subsequent access.

### D. Suspicious DNS and outbound activity
Correlate rare process-to-domain lookups with subsequent outbound connections from the same host. DNS allowed/blocked status must be distinguished from the verdict on the later application-layer session.

**Enrichment:** query name, DNS answer, process hash/signature, destination IP, port, protocol, firewall rule and action.

## Response actions

Only execute actions under organizational authorization and incident-response policy.

1. **Containment:** consider isolating the affected endpoint while preserving forensic access.
2. **Identity protection:** revoke sessions/tokens and rotate affected credentials only after scope and dependencies are understood.
3. **Cloud control plane:** review app consents, service-principal credentials, role assignments, federated credentials and privileged account activity.
4. **Kubernetes:** review audit logs and consider disabling suspicious credentials or restricting API access.
5. **Storage:** review access keys, SAS tokens, public access, object reads and network exposure.
6. **Egress:** block confirmed malicious destinations using approved change control; avoid blocking shared infrastructure solely on weak indicators.
7. **Recovery:** validate endpoint integrity, rotate exposed secrets and monitor for recurrence.

## Closure criteria

- Initial access and identity scope documented.
- Process and file staging chain validated.
- DNS query and outbound session correlated or explicitly recorded as an evidence gap.
- Cloud and Kubernetes access reviewed.
- Credentials and sessions addressed where exposure is confirmed.
- Containment and recovery actions documented with owner and timestamp.
- Detection gaps and tuning recommendations handed to the detection team.

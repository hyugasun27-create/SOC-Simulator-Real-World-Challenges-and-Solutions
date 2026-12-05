# Cloud Identity Under Siege
## SOC Simulator — Operation 6/10

**Focus:** Hybrid cloud identity, Azure/Entra telemetry, Kubernetes administration, cloud-storage staging, endpoint investigation and perimeter egress review.

> **Portfolio status:** Simulated SOC investigation. This case study documents analysis of challenge telemetry; it is not a production incident or evidence of professional incident-response employment.

## Executive summary

This investigation followed suspicious activity across a hybrid environment containing Windows endpoints, Azure identity and network telemetry, Kubernetes infrastructure and cloud storage.

The investigation correlated successful Windows authentication, network-flow records, a break-glass sign-in candidate, Kubernetes API access, directory enumeration, local staging of Kubernetes-related material, a small file written to a workstation Temp directory and a perimeter verdict associated with an unfamiliar executable.

The strongest observed behaviors were:
- Microsoft Graph directory enumeration executed under the `dev_ops_automation` service account, with output redirected to `/tmp/graph_objects.json`.
- Kubernetes-related material written by `cmd.exe` under `ACME-CORP\marcus.aurelius` to `/tmp/etcd_secrets.txt`.
- A `.env` file created in the user's Windows Temp directory.
- An unfamiliar executable, `svggoblob.exe`, generated DNS traffic from `10.0.1.134` to `217.44.76.238:53`; the DNS firewall record showed **Allowed**.
- The final perimeter question was answered **Allowed** based on the user's matching network/firewall view. Preserve the exact corresponding firewall row or screenshot when publishing; the DNS event alone is not proof of the later data-transfer connection.

**Assessment:** The activity is consistent with cloud and Kubernetes discovery followed by collection/staging and suspicious outbound activity. The available evidence supports escalation for identity, endpoint and cloud-storage review. It does not independently prove the contents of transferred data, successful exfiltration, persistence through additional credentials, or attribution to a named threat actor.

## Environment and scope

| Field | Value |
|---|---|
| Scenario | Cloud Identity Under Siege |
| Operation | 6/10 |
| Primary endpoint | `corp-wks-8821` |
| Endpoint user | `marcus.aurelius` |
| Service account observed | `ACME-CORP\dev_ops_automation` |
| Kubernetes node | `k8s-node-primary-01` |
| Application server | `srv-app-prod-01` |
| Relevant internal IPs | `10.0.1.134`, `10.0.0.6`, `10.0.2.143`, `10.0.2.69` |
| Investigation window | 2025-09-24 to 2025-10-14 (challenge telemetry) |

## Key findings

### 1. Windows authentication baseline
A successful Windows logon was identified:
- Timestamp: `2025-09-24 07:07:57`
- Event ID: `4624`
- Account: `marcus.aurelius`
- Workstation: `corp-wks-8821`
- Logon type: `2` (interactive)

This established a baseline event; by itself it is not evidence of compromise.

### 2. Kubernetes API client
On `k8s-node-primary-01`, Sysmon network telemetry recorded:
- `kubectl.exe` (PID `27020`)
- Source: `10.0.0.6`
- Destination: `10.0.2.143:6443`
- Timestamp: `2025-10-14 04:30:05`
- Sysmon Event ID: `3`

The process is an administrative Kubernetes client, unlike expected node components such as `kubelet.exe` and `kube-proxy.exe`. Its presence is a lead for command and user-context review, not proof of malicious use on its own.

### 3. Microsoft Graph directory-enumeration output
On `corp-wks-8821`, process telemetry showed:
- User: `ACME-CORP\dev_ops_automation`
- Parent/child chain: PowerShell → `cmd.exe` → `AzureHound.exe`
- Command context: AzureHound collection using `--collect all`
- Redirected output: `/tmp/graph_objects.json`
- Timestamp: approximately `2025-10-08 01:37:19`

AzureHound is associated with Microsoft Entra/Azure relationship enumeration. The observed command and output redirection support a directory-discovery finding. Validate authorization and service-account ownership before concluding the activity was malicious.

### 4. Kubernetes material staged locally
A Sysmon File Create event showed:
- Timestamp: `2025-10-10 20:46:21.551`
- Image: `C:\Windows\System32\cmd.exe`
- PID: `29060`
- User: `ACME-CORP\marcus.aurelius`
- Target: `/tmp/etcd_secrets.txt`

This is evidence that a file with a Kubernetes/etcd-related name was created. The filename alone does not establish its exact contents or whether the contents were valid secrets.

### 5. Small file written to Windows Temp
XDR File Activity identified:
- Artifact: `.env`
- Action: Created
- Path: `C:\Users\marcus.aurelius\AppData\Local\Temp\`
- Size: approximately 1.2 KB

The challenge linked this artifact to a transfer from `srv-app-prod-01` over HTTP. Preserve the related process-creation and network event records to independently validate the transfer chain.

### 6. Suspicious executable and perimeter review
Network telemetry showed:
- Process: `svggoblob.exe`
- Source: `10.0.1.134:50811`
- Destination: `217.44.76.238:53`
- Protocol: UDP
- Timestamp: `2025-10-06 08:15:03`
- Firewall rule: `Allow-Outbound-DNS-Any`
- Verdict: **Allowed**

This is a DNS request, not the subsequent application-layer connection. The final challenge response was **Allowed**, based on the matching network/firewall view reviewed during the investigation. In a production case, correlate the DNS answer, process execution time and outbound connection to the resolved address before asserting that a transfer occurred.

## Timeline

| Time (UTC as presented by simulator) | Observation |
|---|---|
| 2025-09-24 07:07:57 | Successful interactive logon for `marcus.aurelius` (4624, type 2) |
| 2025-10-06 08:15:03 | `svggoblob.exe` DNS traffic to `217.44.76.238:53`; firewall allowed |
| 2025-10-08 01:37:19 | AzureHound process chain under `dev_ops_automation`; Graph output redirected to `/tmp/graph_objects.json` |
| 2025-10-09 10:59:54 | Firewall allowed outbound HTTPS from `10.0.2.69` to `13.107.6.158:443` by `AcmeOpsAgent.exe`; investigate alongside break-glass sign-in candidate |
| 2025-10-10 20:46:21.551 | `cmd.exe` created `/tmp/etcd_secrets.txt` under `marcus.aurelius` |
| Challenge window | `.env` created in the user's Windows Temp directory; scenario associates it with HTTP retrieval from the app server |
| Final task | Perimeter verdict reported as **Allowed** |

## MITRE ATT&CK mapping

Mappings below are hypotheses tied to observed behaviors; validate technique details against the underlying event records before treating them as confirmed.

| Technique | Relevance | Evidence strength |
|---|---|---|
| [T1087.004 — Account Discovery: Cloud Account](https://attack.mitre.org/techniques/T1087/004/) | AzureHound / Microsoft Graph directory enumeration | Supported by process command and redirected output |
| [T1526 — Cloud Service Discovery](https://attack.mitre.org/techniques/T1526/) | Cloud resource and service discovery | Plausible; requires full collection output |
| [T1552.001 — Unsecured Credentials: Credentials In Files](https://attack.mitre.org/techniques/T1552/001/) | `.env` and etcd-related staging artifacts | Needs file-content validation; filenames alone are insufficient |
| [T1530 — Data from Cloud Storage](https://attack.mitre.org/techniques/T1530/) | Scenario's cloud-storage access context | Validate storage read/download events before confirming |
| [T1071.004 — Application Layer Protocol: DNS](https://attack.mitre.org/techniques/T1071/004/) | DNS traffic from unfamiliar executable | DNS use is observed; command-and-control intent is not established |
| [T1041 — Exfiltration Over C2 Channel](https://attack.mitre.org/techniques/T1041/) | Possible outbound transfer | Not confirmed by DNS or firewall verdict alone |

## Analyst conclusion

**Disposition: Escalate for Tier 2 / cloud security investigation.**

The combined discovery and staging artifacts, administrative Kubernetes client activity, Temp-file creation and allowed DNS/perimeter activity warrant investigation. The evidence is not sufficient to claim confirmed token theft, successful bulk exfiltration, persistence through added cloud credentials or named-actor attribution.

## Recommended next steps

1. Preserve raw Windows Sysmon, Security, XDR, DNS, firewall, Entra sign-in, Azure Activity and storage diagnostic records.
2. Validate the break-glass sign-in identity, result, MFA state, source IP and target resource from the raw sign-in event.
3. Review AzureHound command execution, service-account authorization and the contents/handling of its output.
4. Acquire hashes and metadata for `svggoblob.exe`; inspect its process tree, DNS query name, DNS answer and matching outbound sessions.
5. Examine `.env` and `etcd_secrets.txt` in a controlled forensic workflow; do not expose secrets in the public repository.
6. Review storage read/list operations, SAS-token creation, role assignments and service-principal credential changes.
7. If confirmed in a real environment, revoke exposed tokens/credentials, rotate affected secrets, restrict access and follow the organization's incident-response process.

## Deliverables

- [Investigation guide](Investigation-Guide.md)
- [Evidence register](Evidence-Register.md)
- [SOC response playbook](Playbook.md)
- [Tier 2 handover](L2-Handover.md)
- [Threat advisory analysis](Threat-Intelligence/Threat-Advisory-Analysis.md)
- [AI correlation design](AI-Correlation-Design.md)

## Training and attribution note

This is a simulated challenge investigation. The broad threat advisory is contextual research, not proof that APT28, APT29, Lace Tempest or any other actor conducted this scenario. No actor attribution is made.

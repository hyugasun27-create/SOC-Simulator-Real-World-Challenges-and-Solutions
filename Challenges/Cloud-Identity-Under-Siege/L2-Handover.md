# Tier 2 / DFIR Handover — Cloud Identity Under Siege

## Handover summary

A simulated hybrid-cloud investigation identified cloud directory-enumeration tooling executed under a service account, Kubernetes administrative client activity, creation of Kubernetes/etcd-related and `.env` staging artifacts, and DNS/perimeter activity associated with an unfamiliar executable.

**Requested action:** Tier 2 / DFIR should validate identity authorization, inspect the process and file lineage, correlate DNS resolution with the exact outbound connection, and review cloud-storage and Kubernetes audit activity.

## Systems and identities

- Endpoint: `corp-wks-8821`
- User: `marcus.aurelius`
- Service account: `ACME-CORP\dev_ops_automation`
- Kubernetes node: `k8s-node-primary-01`
- Kubernetes API destination: `10.0.2.143:6443`
- Application server: `srv-app-prod-01`
- Key endpoint IP noted: `10.0.1.134`

## Confirmed observations in the available notes

1. Windows Event ID 4624 recorded an interactive successful logon for `marcus.aurelius` on `corp-wks-8821` on 2025-09-24.
2. Sysmon Event ID 3 recorded `kubectl.exe` PID 27020 connecting to `10.0.2.143:6443` from `10.0.0.6` on 2025-10-14.
3. A process chain under `dev_ops_automation` executed `AzureHound.exe` and redirected output to `/tmp/graph_objects.json`.
4. Sysmon File Create recorded `cmd.exe` PID 29060 creating `/tmp/etcd_secrets.txt` under `marcus.aurelius` on 2025-10-10 20:46:21.551.
5. XDR File Activity listed a `.env` file created in the user's Windows Temp directory, approximately 1.2 KB.
6. Firewall telemetry recorded `svggoblob.exe` DNS traffic from `10.0.1.134:50811` to `217.44.76.238:53` over UDP on 2025-10-06 08:15:03; rule `Allow-Outbound-DNS-Any`, verdict Allowed.
7. The final simulator perimeter question was answered Allowed based on the network/firewall view. The exact matching application-layer connection row should be preserved before making a production-grade exfiltration determination.

## Priority questions for Tier 2

### Identity
- Was the break-glass account actually used?
- Did the raw sign-in succeed, and what resource was accessed?
- Was MFA absent by design or due to an exception/attack path?
- Did any application consent, app-role assignment, service-principal credential or federated identity change occur?
- Were tokens or credentials reused from an unusual host or IP?

### Endpoint
- What is the hash, signature, origin and parent process of `svggoblob.exe`?
- What command line and parent process launched `AzureHound.exe`?
- What process created `/tmp/etcd_secrets.txt` and the `.env` file?
- Did either artifact contain secrets? Handle only in an approved forensic environment.

### Kubernetes and storage
- Which Kubernetes API verbs/resources were accessed by `kubectl.exe`?
- Were secrets or config maps read?
- Were cloud storage objects listed or downloaded?
- Were SAS tokens, storage keys, public-access settings or role assignments changed?
- Is there evidence of transfer to an external tenant or destination?

### Network
- What hostname did `svggoblob.exe` query?
- What IP did DNS return?
- Which subsequent outbound connection matched that answer?
- What exact firewall rule and verdict applied to that session?
- Was data transfer observed, and can its volume/content be established?

## Recommended evidence acquisition

- Windows Security and Sysmon EVTX exports
- XDR process, file and network telemetry
- DNS query and response logs
- Firewall session records with source/destination, rule, action and byte counts
- Entra sign-in and audit logs
- Azure Activity and storage diagnostic logs
- Kubernetes audit logs
- Hashes and metadata for relevant binaries and staged files

## Current confidence and gaps

| Assessment | Confidence |
|---|---|
| Cloud directory enumeration command was executed | High |
| Kubernetes-related file was created | High |
| `.env` was created in user Temp | High |
| `kubectl.exe` connected to Kubernetes API endpoint | High |
| DNS traffic from `svggoblob.exe` was allowed | High |
| Actual sensitive secrets were present in staged files | Not established |
| Token theft or persistence through added credentials occurred | Not established in retained evidence |
| Successful bulk cloud-storage exfiltration occurred | Not established |
| Named threat actor attribution | Not established |

## Handover disposition

**Escalate for identity, endpoint, Kubernetes and cloud-storage validation.** Do not close as confirmed exfiltration until the actual outbound session and data-access evidence are correlated.

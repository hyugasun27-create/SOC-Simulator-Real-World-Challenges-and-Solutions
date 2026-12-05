# Investigation Guide — Cloud Identity Under Siege

## Objective

Reconstruct suspicious identity, endpoint, Kubernetes, DNS, network and cloud-storage activity without treating isolated events as proof of compromise.

## Investigation workflow

### 1. Establish the endpoint and identity baseline
Start with the affected endpoint `corp-wks-8821`, user `marcus.aurelius` and service account `dev_ops_automation`.

Windows Security:
- Event ID 4624: successful logon
- Event ID 4625: failed logon
- Event ID 4688: process creation (if enabled)
- Event ID 4672: special privileges assigned

Sysmon:
- Event ID 1: process creation
- Event ID 3: network connection
- Event ID 11: file creation

Record timestamp, host, account, process, parent process, command line and event ID.

### 2. Investigate the break-glass sign-in
The challenge aggregate showed one sign-in at approximately `2025-10-09 10:59:53`, source IP `10.0.2.69`, and MFA marked `Not Used`.

Do not stop at the aggregate. Open the raw Entra sign-in event and validate:
- Exact account / user principal name
- Success or failure status
- Application and target resource
- Source IP and location
- Authentication details and conditional-access result
- Whether the account is designated as emergency/break-glass

A successful sign-in without MFA may be expected under a documented emergency-access design, but it requires prompt validation.

### 3. Review Kubernetes API access
On `k8s-node-primary-01`, pivot on destination `10.0.2.143:6443`.

Look for process names, PIDs, user context and timestamps. In this scenario, `kubectl.exe` connected to the Kubernetes API endpoint. Compare it with expected node services such as `kubelet.exe` and `kube-proxy.exe`.

Follow up with:
- Parent process and command line for `kubectl.exe`
- User or service identity that launched it
- Kubernetes audit events for the same time window
- API verbs, namespaces, resources and authorization outcomes

### 4. Trace cloud directory enumeration
On `corp-wks-8821`, search process creation around `2025-10-08 01:37`.

Reconstruct:
1. PowerShell parent process
2. `cmd.exe` child process
3. `AzureHound.exe` execution
4. User context `ACME-CORP\dev_ops_automation`
5. Command-line output redirection to `/tmp/graph_objects.json`

Determine whether the service account was approved to run the tool. Preserve the output securely; it may contain sensitive directory relationships.

### 5. Trace Kubernetes-related staging
Search Sysmon Event ID 11 / XDR File Activity for `corp-wks-8821`, user `marcus.aurelius`, and the October 10 window.

Correlate file creation with process creation using ProcessGuid, PID and timestamp. The observed record identified:
- Image: `C:\Windows\System32\cmd.exe`
- PID: `29060`
- Target filename: `/tmp/etcd_secrets.txt`
- User: `ACME-CORP\marcus.aurelius`

Validate file type, hash, size, origin and content in a controlled environment. A filename is not proof that valid secrets were present.

### 6. Investigate the Temp artifact and HTTP transfer
In XDR File Activity, filter:
- Host: `corp-wks-8821`
- User: `marcus.aurelius`
- Action: Created
- Path contains: `AppData\Local\Temp`

The scenario identified `.env` (approximately 1.2 KB). Correlate the file event with:
- Process-creation telemetry
- Network connection to `srv-app-prod-01`
- HTTP request and response metadata
- File hash and timestamps

Do not publish the file contents; environment files may contain credentials.

### 7. Correlate DNS and perimeter events
For the unfamiliar process `svggoblob.exe`, the observed DNS firewall record was:

| Field | Value |
|---|---|
| Timestamp | 2025-10-06 08:15:03 |
| Source | `10.0.1.134:50811` |
| Destination | `217.44.76.238:53` |
| Protocol | UDP |
| Rule | `Allow-Outbound-DNS-Any` |
| Verdict | Allowed |

Important: this is a DNS request. Obtain the DNS query name and answer, then correlate the resolved address with the later outbound application connection. The final simulator response was reported as **Allowed**, based on the matching network/firewall view. Retain the exact connection row as supporting evidence.

### 8. Build the timeline and disposition
For every finding, label it:
- **Observed:** directly present in telemetry.
- **Inferred:** interpretation supported by multiple observations.
- **Unknown:** evidence not available or not yet validated.
- **Recommended:** next action for the response team.

## Evidence handling checklist

- [ ] Preserve raw event exports and screenshots with timestamps.
- [ ] Record source, event ID, host, account and relevant fields.
- [ ] Correlate process events using ProcessGuid/PID and time.
- [ ] Hash acquired files; do not execute suspicious binaries.
- [ ] Protect secrets and identity data; sanitize public screenshots.
- [ ] Record gaps and contradictions rather than filling them with assumptions.
- [ ] Attribute activity only when corroborating evidence exists.

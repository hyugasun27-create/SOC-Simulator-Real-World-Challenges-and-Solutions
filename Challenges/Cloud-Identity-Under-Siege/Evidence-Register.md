# Evidence Register — Cloud Identity Under Siege

> Simulated challenge evidence. Values below are limited to records and details surfaced during the investigation. Preserve original exports/screenshots separately and sanitize them before public release.

| ID | Time | Source / event | Observation | Assessment |
|---|---|---|---|---|
| E-01 | 2025-09-24 07:07:57 | Windows Security 4624 | Successful interactive logon for `marcus.aurelius` on `corp-wks-8821`; Logon Type 2 | Baseline only; not independently suspicious |
| E-02 | 2025-10-09 ~10:59:53 | Entra SignInLogs aggregate | One sign-in; source `10.0.2.69`; MFA shown as Not Used; principal ID `bee5b22f-1c12-348d-9228-3046df5de340` | Candidate break-glass event; raw identity, status and target resource require validation |
| E-03 | 2025-10-14 04:30:05 | Sysmon Event ID 3 | `kubectl.exe` PID 27020 from `10.0.0.6` to `10.0.2.143:6443` on `k8s-node-primary-01` | Administrative Kubernetes client; investigate launcher and API audit trail |
| E-04 | 2025-10-08 ~01:37:19 | Sysmon Event ID 1 / process tree | PowerShell → `cmd.exe` → `AzureHound.exe`; user `ACME-CORP\dev_ops_automation`; output redirected to `/tmp/graph_objects.json` | Supports cloud directory enumeration and local output staging |
| E-05 | 2025-10-10 20:46:21.551 | Sysmon File Create | `cmd.exe`, PID 29060, user `ACME-CORP\marcus.aurelius`, target `/tmp/etcd_secrets.txt` | File creation observed; content and sensitivity not established by filename |
| E-06 | Challenge window; exact timestamp not retained in notes | XDR File Activity | `.env` created under `C:\Users\marcus.aurelius\AppData\Local\Temp\`, approximately 1.2 KB | Scenario associates it with HTTP retrieval from `srv-app-prod-01`; correlate raw process/network events |
| E-07 | 2025-10-06 08:15:03 | Firewall / network record | `svggoblob.exe`; `10.0.1.134:50811` → `217.44.76.238:53`; UDP; `Allow-Outbound-DNS-Any`; Allowed | DNS traffic allowed; query name and answer needed to correlate subsequent connection |
| E-08 | Final task; exact matching row not preserved in notes | Network/firewall view | User reported final perimeter verdict as `Allowed` | Preserve the exact matching external-connection row before treating as independently documented |

## Evidence limitations

1. The raw DNS query name and DNS answer were not captured in the notes.
2. The exact outbound application-layer connection row for the final task was not retained here; the verdict is recorded as user-reported.
3. The raw Entra sign-in details were not captured; break-glass identity and success status remain to be confirmed.
4. File contents for `/tmp/etcd_secrets.txt` and `.env` are not reproduced.
5. No evidence in this register establishes named threat-actor attribution.
6. No exact cloud-storage object-read volume or confirmed exfiltration quantity is recorded.

## Public-release safety

Never upload raw token material, passwords, session cookies, private keys, production-like secrets or unredacted identity exports. Replace sensitive values with safe placeholders and retain only the minimum evidence required to explain the investigation.

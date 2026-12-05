# AI-Assisted Correlation Design — Cloud Identity Under Siege

## Objective

Design a human-reviewed workflow that correlates identity, endpoint, DNS, firewall, Kubernetes and cloud-storage events into an evidence-backed incident narrative.

The goal is not to let an LLM decide that an incident occurred. The goal is to reduce manual pivoting while preserving raw evidence, uncertainty and analyst control.

## Normalized event model

Normalize each source into a common record:

| Field | Purpose |
|---|---|
| `event_time` | UTC timestamp |
| `source_type` | Entra, Windows, Sysmon, XDR, DNS, firewall, Kubernetes, storage |
| `host` | Endpoint or workload name |
| `user_or_identity` | User, service account, app or managed identity |
| `process_name` / `process_id` | Process context |
| `parent_process` | Process lineage |
| `src_ip` / `src_port` | Network source |
| `dst_ip` / `dst_port` | Network destination |
| `domain` | DNS query name |
| `action` / `result` | Allowed, blocked, success, failure, created, read, etc. |
| `resource` | Cloud resource, API, file or Kubernetes object |
| `evidence_id` | Stable pointer to raw event |
| `raw_event_ref` | Link or location of source record |

## Correlation sequence

1. Start from the affected endpoint and user identity.
2. Build process lineage for AzureHound, `cmd.exe`, `kubectl.exe` and `svggoblob.exe`.
3. Correlate file creation with creator process and user.
4. Link DNS events to the queried hostname and returned IP.
5. Join the DNS answer to outbound firewall sessions by host, destination IP and a bounded time window.
6. Correlate identity sign-ins and audit events with cloud API and storage operations.
7. Produce a timeline with each claim linked to one or more evidence IDs.

## Example analytic logic (pseudocode)

```text
FOR each endpoint DNS event:
  find process execution on same host near event_time
  extract query_name and answer_ip

  find outbound firewall session where:
    source_host == DNS host
    destination_ip == answer_ip
    session_time is within configured correlation window

  enrich with:
    process hash and signer
    destination reputation
    firewall rule and action
    bytes sent/received

  emit analyst lead only when correlation is present
  retain DNS-only events as DNS observations, not exfiltration findings
```

## Identity-to-storage correlation

```text
FOR each cloud identity event:
  correlate principal_id / app_id / user_id across:
    sign-in logs
    audit logs
    role and credential changes
    storage data-plane events

  prioritize sequences such as:
    unusual sign-in
    -> privilege or credential change
    -> storage enumeration
    -> bulk object reads
    -> external transfer

  require raw event references for every step
```

## Analyst-facing output

The assistant should produce:

- **Observed:** event facts with timestamps and evidence IDs.
- **Inferred:** interpretation, rationale and confidence.
- **Unknown:** missing fields or unresolved contradictions.
- **Recommended:** next query or response action.

Example:
- Observed: a process on the endpoint made a DNS request to a resolver.
- Unknown: queried hostname and returned address are not yet available.
- Recommended: obtain DNS query/answer telemetry and correlate the answer with the subsequent firewall session.
- Prohibited conclusion: “data was exfiltrated” based on DNS alone.

## Guardrails

- No unsupported claims or invented fields.
- Do not infer file contents from filenames.
- Do not treat a DNS allow decision as proof that an application-layer connection was allowed.
- Do not infer successful cloud access from an aggregate sign-in record without the raw status.
- No named actor attribution from generic technique overlap.
- Keep raw telemetry immutable and preserve event identifiers.
- Human approval required for account disablement, token revocation, host isolation and blocking actions.

## Evaluation metrics

- Evidence citation accuracy
- Unsupported-claim rate
- Correct event correlation precision/recall
- False-positive rate
- Time to assemble an incident timeline
- Analyst correction rate
- Percentage of high-impact actions requiring and receiving human approval

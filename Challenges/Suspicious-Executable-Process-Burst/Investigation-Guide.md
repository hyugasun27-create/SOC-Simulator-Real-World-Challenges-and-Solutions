# Investigation Guide — Suspicious Process Burst

## Objective

Identify the unusual executable in an XDR process burst, establish its file identity, and collect enough context for an evidence-backed escalation.

## Step 1 — Scope the endpoint

In the XDR console:
1. Filter the device/host to `corp-wks-442`.
2. Set the time range around the process burst shown in the challenge.
3. Filter or visually inspect process-execution events.
4. Record the account, timestamp, image name and process ID for each event.

Do not assume that processes displayed close together share the same parent or belong to one attack chain.

## Step 2 — Compare the process names

Separate familiar Windows components and business applications from unknown executables. Treat names such as `net.exe`, `taskmgr.exe`, `services.exe` and `svchost.exe` as legitimate Windows filenames, while still validating their paths and signatures if they are relevant.

In this scenario, `JustAskJacky.exe` is the unusual outlier. A filename alone is not a malware verdict.

## Step 3 — Pivot to file-system artifacts

Search the XDR file-system artifact view for the exact filename. Record:
- Full path
- Creation or modification time
- SHA256
- File size
- Artifact action (created, modified, quarantined, deleted)

For this case, the artifact was listed in Amanda Garcia's user Temp directory and had SHA256:

`9b1746e5d0a83c27f4b016e9d5c8207a3f61b4e082dc9375a1e6f0b24c78d539`

## Step 4 — Validate execution

Open the detailed process event and inspect:
- Image / ImagePath
- CommandLine
- User
- ParentImage / ParentProcessId
- ProcessId / ProcessGuid
- Hashes
- Event timestamp

Correlate the process event with the file artifact. A file creation event and a process event are different evidence types; both should be retained.

## Step 5 — Determine scope and impact

Pivot on the SHA256 across endpoints. Review:
- Network connections and DNS lookups
- Child processes
- File and registry writes
- Services and scheduled tasks
- User logons and interactive activity
- Security-tool detections and quarantine records

A reputation lookup may add context but should not replace local evidence.

## Step 6 — Write the finding

Use the following structure:
1. **Observed:** what the telemetry directly records.
2. **Inferred:** what the evidence suggests and why.
3. **Unknown:** what has not yet been established.
4. **Recommended:** next steps to reduce uncertainty or risk.

## Validation questions

Before closing the investigation, answer:
- Does the process image path match the file-system artifact path?
- Do the hashes match?
- What launched the executable?
- What command line was used?
- What child processes and network connections followed?
- Is the file signed, and does the signature validate?
- Is the same hash present on other endpoints?
- Was the file blocked, quarantined or allowed to complete?

## Learning point

The goal is not simply to identify a strange filename. It is to move from an anomaly to a validated file identity, reconstruct its execution context, determine scope, and communicate uncertainty accurately.
# KQL Query Patterns — KC7 Afomiya Case

> These are investigation patterns based on the table and field names retained in the analyst's notes. Confirm the schema in the KC7 environment before execution. Replace placeholders with values from your authorised training session. This file intentionally omits the original challenge's raw indicators and answer values.

## 1. Pivot on a suspicious source IP

~~~kql
InboundNetworkEvents
| where src_ip == "<SUSPICIOUS_IP>"
| project timestamp, method, src_ip, url
| order by timestamp asc
~~~

**Purpose:** Build a chronological view of requests associated with one source IP.

**Analyst check:** Confirm whether src_ip is the correct field and whether the dataset stores IPv4 addresses in this format.

## 2. Search for personal-information themes

~~~kql
InboundNetworkEvents
| where src_ip == "<SUSPICIOUS_IP>"
| where url contains "location"
    or url contains "address"
    or url contains "screenshot"
    or url contains "Venmo"
| project timestamp, method, src_ip, url
| order by timestamp asc
~~~

**Purpose:** Narrow the activity to a few investigative themes.

**Caution:** Keyword matches are leads, not proof of malicious intent. Review the full event context and surrounding requests.

## 3. Review email subjects and attachment metadata

~~~kql
Email
| where subject contains "passport"
    or subject contains "payment"
| project timestamp, sender, recipient, subject, verdict, attachments
| order by timestamp asc
~~~

**Purpose:** Identify potentially relevant messages and inspect whether attachment metadata is present.

**Caution:** A subject does not prove message contents. Validate message IDs, attachment metadata, message trace and mailbox audit events.

## 4. Pivot on a simulated sender

~~~kql
Email
| where sender == "<SIMULATED_SENDER>"
| project timestamp, sender, recipient, subject, verdict, attachments
| order by timestamp asc
~~~

**Purpose:** Review all retained messages associated with one sender.

## Query discipline

- Apply a bounded time range when the dataset is large.
- Use project to retain the fields needed to answer the question.
- Sort by timestamp before building a timeline.
- Check the schema and result count before interpreting a query.
- Preserve the original query and note why each filter was selected.
- Do not treat take as chronological; sort explicitly when order matters.
- Record empty results as a limitation or investigative lead, not as proof that an event never occurred.

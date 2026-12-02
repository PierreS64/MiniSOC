# MiniSOC architecture

**Scope:** offline security log analysis and alert triage on a Windows host. The project uses no virtual machine or live SIEM service.

## Implemented pipeline

```text
Synthetic JSON or CSV file
  -> format-specific parser -> raw event dictionaries
  -> shared normalizer -> SQLite events table
  -> DET-001 -> CLI alert JSON
```

`cli.py` selects JSON or CSV by file suffix and runs the shared pipeline. `parsers.py` reads the file format and maps CSV values to Python types. `normalize.py` validates the seven-field event contract and converts timestamps to UTC. `storage.py` stores events and skips duplicates using `UNIQUE(source, event_identifier)`. `detection.py` groups failed logins by `(host, user)` and applies an inclusive five-minute, three-event threshold. Tests use temporary databases; the local `minisoc.db` is not a test fixture.

The normalized event has `timestamp` (UTC ISO 8601 text), `event_id` (integer), `host`, `user`, `source_ip` (nullable), `source`, and `event_identifier`. `host`, `user`, `source`, and `event_identifier` must be nonempty strings. The current alert identifies the rule, host, user, time window, and contributing event identifiers. Re-importing an event does not insert another row, but detection over stored events can print the same alert again; alert deduplication is not implemented.

## Windows Event XML ingestion design

This interface is **proposed**, not implemented. Development and tests can use a synthetic or sanitized XML fixture. Reading a host log with `Get-WinEvent` would be a separate, read-only acquisition method when access is available.

```text
XML fixture or authorized Windows Event Log
  -> acquisition (one XML string per event)
  -> Windows XML parser (one raw event dictionary per XML string)
  -> existing normalizer -> existing SQLite storage -> existing DET-001
```

Acquisition handles file or log access errors and does not map event fields. The XML parser handles XML syntax and namespaces, extracts Windows-specific fields, and produces the existing event contract. The normalizer remains responsible for required-field validation and UTC conversion.

| MiniSOC field | Windows Event XML source | Parser output |
| --- | --- | --- |
| `timestamp` | `System/TimeCreated/@SystemTime` | Original timestamp string |
| `event_id` | `System/EventID` | Integer |
| `host` | `System/Computer` | Computer name |
| `user` | `EventData/Data[@Name='TargetUserName']` | Target account or `None` if absent |
| `source_ip` | `EventData/Data[@Name='IpAddress']` | IP text, or `None` if absent, blank, or `-` |
| `source` | `System/Computer` and `System/Channel` | `windows:<Computer>:<Channel>` |
| `event_identifier` | `System/EventRecordID` | String |

For failed-login event 4625, `TargetUserName` identifies the target account. A missing target account becomes `None` in the raw event, so the existing normalizer rejects it. The parser must not substitute `SubjectUserName` or an invented account. Placeholder values such as `-` in a required field need an explicit validity policy before accepting real XML. An absent IP does not block DET-001 because the rule groups by host and user.

`EventRecordID` is scoped to a log, so including computer and channel in `source` distinguishes equal record IDs from different hosts or channels under the current SQLite key. This identity is not permanent: log clearing can reuse record IDs, and host renames or duplicate computer names can change or collide with the source value. The current schema also omits provider, LogonType, domain, and original XML. Revisit event identity and traceability before treating this as a production ingestion design.

## Planned work and limits

Implement and test the Windows XML parser before connecting any host acquisition method. Security log access was denied in the current PowerShell session; no Security log content was acquired or exported. The existing System and Application metadata exercises were read-only and do not prove Security log ingestion. Preserve the no-VM boundary and keep sensitive host logs out of the repository.

Later roadmap items include configurable YAML rules, additional detections, a documented public dataset, triage artifacts, and an English README. An alert is a lead for investigation, not proof of an attack.

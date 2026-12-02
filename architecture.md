# MiniSOC architecture

**Scope:** offline security log analysis and alert triage on a Windows host. The project uses no virtual machine or live SIEM service.

## Implemented pipeline

```text
Synthetic JSON or CSV file
  -> format-specific parser -> raw event dictionaries
  -> shared normalizer -> SQLite events table
  -> DET-001 (validated YAML configuration) -> CLI alert JSON
```

`cli.py` selects JSON or CSV by file suffix, loads a validated rule, and runs the shared pipeline. `parsers.py` reads the file format and maps CSV values to Python types. `normalize.py` validates the seven-field event contract and converts timestamps to UTC. `storage.py` stores events and skips duplicates using `UNIQUE(source, event_identifier)`. `rules.py` safely loads and validates the custom YAML rule. `detection.py` filters and groups events according to that rule, then applies an inclusive sliding time window. Tests use temporary databases; the local `minisoc.db` is not a test fixture.

The normalized event has `timestamp` (UTC ISO 8601 text), `event_id` (integer), `host`, `user`, `source_ip` (nullable), `source`, and `event_identifier`. `host`, `user`, `source`, and `event_identifier` must be nonempty strings. The current alert identifies the rule, severity, configured group values, host/user when included in that group, time window, and contributing event identifiers. Re-importing an event does not insert another row, but detection over stored events can print the same alert again; alert deduplication is not implemented.

## DET-001 configuration

The default `rules/det_001.yaml` preserves Day 1/2 behavior: Event ID 4625, three events in an inclusive five-minute window, grouped by `(host, user)`, with one alert per group per run. A caller may pass another validated rule file using CLI `--rule`. The rule can configure `enabled`, `severity`, `event_id`, `threshold`, `window_minutes`, and `group_by`; its ID must remain `DET-001` for this detector. Grouping is limited to `host`, `user`, and `source_ip`. Events missing a configured grouping value are excluded from that rule, so an absent IP is never combined into an artificial source-IP group. When a field is not part of `group_by`, its legacy alert field (`host` or `user`) is `null` rather than a potentially misleading value; `group_by` contains the actual group key.

The loader requires every field, rejects unknown fields, invalid types, duplicate or unsupported group fields, and nonpositive integers. Boolean values cannot stand in for integer settings. The window is limited to 1–1440 minutes. It uses `yaml.safe_load()` and raises errors for invalid YAML; it never silently substitutes a fallback rule. Rules are a **custom MiniSOC format, not Sigma-compatible**. Changing `event_id` changes which event type is counted, but the implementation remains a threshold detector; rule authors must ensure the chosen event type matches the intended security meaning.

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

Later roadmap items include additional detections, a documented public dataset, and triage artifacts. An alert is a lead for investigation, not proof of an attack.

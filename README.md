# MiniSOC

MiniSOC is an offline Windows-host security log analysis project. It ingests JSON, CSV, and documented Windows Event XML files, normalizes events, stores them in a versioned SQLite database, and prints DET-001 through DET-005 alerts from validated YAML rules. No VM, WSL, Docker, Wazuh service, or live Security log collection is required.

## Run locally

From the MiniSOC project directory in PowerShell:

```powershell
$env:PYTHONPATH = (Join-Path (Get-Location) 'src')
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m minisoc.cli --input samples\synthetic\failed_logins.json --db demo.db
.\.venv\Scripts\python.exe -m minisoc.cli --input samples\synthetic\failed_logins.csv --db demo-csv.db
.\.venv\Scripts\python.exe -m minisoc.cli --input samples\synthetic\failed_logins.xml --db demo-xml.db
.\.venv\Scripts\python.exe -m minisoc.cli --input samples\synthetic\auth_correlation.json --db demo-day6.db --rule rules\det_001.yaml --rule rules\det_002.yaml
.\.venv\Scripts\python.exe -m minisoc.cli --input samples\synthetic\account_management.xml --db demo-day7.db --rule rules\det_001.yaml --rule rules\det_002.yaml --rule rules\det_003.yaml --rule rules\det_004.yaml

$day8Db = Join-Path $env:TEMP ("minisoc-day8-" + [guid]::NewGuid().ToString("N") + ".db")
.\.venv\Scripts\python.exe -m minisoc.cli --input samples\synthetic\mvp_day8.xml --db $day8Db --rule rules\det_001.yaml --rule rules\det_002.yaml --rule rules\det_003.yaml --rule rules\det_004.yaml --rule rules\det_005.yaml
```

The CLI accepts one or more `--rule path\to\rule.yaml` arguments; with none, it loads only `rules/det_001.yaml`. Each selected file is validated before database initialization. Duplicate rule IDs are rejected. The input is parsed, normalized, and stored once, then all selected rules evaluate the same stored-event snapshot in command-line order. An existing command with one `--rule` still selects just that rule. Disabled rules ingest events but produce no alerts. Default DET-001 finds at least three Event ID 4625 records within an inclusive five-minute window for the same host and user. Its original alert fields remain present, with added rule name, source-scoped evidence and ATT&CK metadata.

The YAML rule format is specific to MiniSOC and is **not Sigma-compatible**. DET-001 keeps its original required fields: `rule_id` (`DET-001`), `enabled` (Boolean), `severity` (`low`, `medium`, `high`, or `critical`), `event_id` (positive integer), `threshold` (positive integer), `window_minutes` (integer from 1 to 1440), and `group_by` (a nonempty list of unique fields from `host`, `user`, and `source_ip`). An optional `detection_type: threshold` is accepted for DET-001, so the old rule file stays valid. If a grouping field is absent from an event, that event is excluded from DET-001. An alert's `host` or `user` is `null` when that field is not part of the group key.

## DET-002 authentication sequence

`rules/det_002.yaml` defines `detection_type: sequence`, `rule_id: DET-002`, name, description, enabled state, severity, failure/success Event IDs, failure threshold, window in seconds, correlation fields, false-positive notes, and MITRE ATT&CK references. The default is three 4625 failures followed by a strictly later 4624 success within **300 seconds inclusive**. These are experimental project settings, not a universal SOC standard. The failure/success IDs, threshold, and window are configurable; the window is capped at 86,400 seconds. The `correlate_by` list must contain exactly `source`, `host`, `user`, `domain`, `source_ip`, `logon_type`, `workstation_name`, and `authentication_package`; removing one is rejected to avoid unsafe broadening.

Every correlation field is compared exactly. A missing optional value matches another missing value but never a known value. Case differences in usernames, hostnames, and domains remain distinct. Machine-account names ending in `$` are treated literally. Failures at the same timestamp as a success are excluded because their order cannot be inferred; failures after the success are also excluded. One alert is emitted for the first qualifying success per strict identity per run. Its `failed_events` and `success_event` references each include both `source` and `event_identifier` plus timestamp. `failure_count`, `start_time`, `end_time`, `success_time`, and `correlation` provide context. A matching sequence is a lead for investigation, not proof of brute force or account compromise. Legitimate mistyped passwords followed by a successful sign-in or an authorized password reset can produce false positives. Strict matching can miss a real sequence when Windows omits or changes source metadata.

## DET-003 and DET-004 account management

Both rules use `detection_type: single_event` with required ID, name, description, enabled flag, severity, Event ID, false-positive notes, and MITRE ATT&CK references. DET-003 matches Event ID **4720** and emits one medium alert for each new account event. It reports the actor separately from the newly created account. Its ATT&CK reference is T1136; the record alone does not establish a local account, so the rule does not automatically claim T1136.001.

DET-004 matches Event ID **4732**, a member added to a security-enabled local group. It reports actor, target group, and added member separately. The default severity is medium. The rule's `sensitive_groups` map holds configured SIDs and labels: Administrators (`S-1-5-32-544`), Backup Operators (`S-1-5-32-551`), Remote Desktop Users (`S-1-5-32-555`), and Remote Management Users (`S-1-5-32-580`). A matching `TargetSid` raises severity to the configured `sensitive_severity` (high by default), regardless of a localized group name; validation does not allow a lower severity than the base rule. An unknown or absent group SID is not classified as sensitive solely from its name. A missing `MemberName` remains `null` while a valid `MemberSid` is retained; both missing is rejected. Member names may be distinguished names. These events warrant review but do not prove unauthorized account creation or privilege escalation.

The XML parser accepts 1102, 4624, 4625, 4720, and 4732 in one document. For 4720, normalized `user` means the created account. For 4732, it means the target group. For 1102, it means the actor name, or the actor SID if no name was supplied. Actor and member fields stay separate. JSON and CSV can provide the same optional fields. See `architecture.md` for exact mapping and limits.

## Windows Event XML input

`.xml` input must contain one `<Event>` or one `<Events>` root with direct `<Event>` children. The Windows Event XML namespace and an unnamespaced equivalent are supported. IDs 4624/4625/4720/4732 use named `EventData`; ID 1102 uses `UserData/LogFileCleared` with its documented namespace, independent of prefix spelling. A missing, blank, or `-` required identity is rejected by normalization. Missing optional IP or actor fields become `None`. The parser truncates fractional timestamp digits beyond six, so sub-microsecond precision is lost. All events are parsed and normalized before database initialization; one invalid event rejects the whole file without partial insertion.

The parser uses `defusedxml` with DTD, entity, and external-reference processing forbidden. XML input is capped at 5,000,000 bytes and 10,000 events. Concatenated XML fragments and EVTX files are not accepted directly. See `samples/sources.md` for the documented offline conversion of one public Splunk dataset. Converted public logs are kept outside the repository.

## Event schema and database version

New databases use schema V4 (`PRAGMA user_version = 4`). The event table retains its V3 columns unchanged: the original seven fields, V2 investigation metadata, V3 actor/target/member identity, and storage-generated `ingested_at`. V4 adds persistent alert, evidence and activity tables. Event time is distinct from ingestion and alert creation time. Legacy rows have `NULL` for metadata they never stored. XML maps named `EventData` or 1102 `UserData` fields; JSON and CSV may omit optional metadata. `logon_type` accepts a 32-bit unsigned integer or decimal string; missing, blank, and `-` become `NULL`. Required host/user/source/identifier reject blanks and `-`; account and domain case is preserved.

The event identity remains `(source, event_identifier)`. Exact reimports insert zero rows. If the same identity arrives with different event content, the whole insertion batch rolls back with a clear error. This protects against silently losing conflicting data, but the key cannot prove forensic identity after log clearing, host renaming, or collection-path changes. The detector still groups DET-001 by `(host, user)`; accounts with the same username in different domains can be combined by that rule. See `architecture.md` for the field contract and index details.

### Explicit migration on a copy

`init_db()` and the CLI **do not migrate** an existing V1, V2 or V3 database; they reject it with an explicit-migration message. Keep the original database as a backup and migrate a separate copy only after reviewing its provenance. For example, in PowerShell from this project directory, replace the sample names with paths to your own nonproduction copy:

```powershell
$env:PYTHONPATH = (Join-Path (Get-Location) 'src')
Copy-Item -LiteralPath .\legacy-example.db -Destination .\legacy-example-v4.db
.\.venv\Scripts\python.exe -c "from minisoc.storage import migrate_db; print(migrate_db('legacy-example-v4.db'))"
.\.venv\Scripts\python.exe -c "import sqlite3; c=sqlite3.connect('file:legacy-example-v4.db?mode=ro', uri=True); print(c.execute('PRAGMA user_version').fetchone()[0]); print(c.execute('PRAGMA integrity_check').fetchone()[0]); print(c.execute('PRAGMA foreign_key_check').fetchall()); c.close()"
```

`migrate_db()` accepts only recognized V1 (version 0 or 1), V2 (version 2), or V3 (version 3) event schemas, adds any missing event columns and the V4 alert tables in one transaction, checks integrity, and is safe to rerun on V4. It rejects unsupported future versions. The existing `minisoc.db` was not migrated during Day 5–10.

## DET-005 and ATT&CK metadata

`rules/det_005.yaml` defines a high-severity `single_event` rule for Windows Security Event 1102. A matching record must include `provider: Microsoft-Windows-Eventlog` and `channel: Security`; missing or conflicting metadata is skipped, including JSON/CSV rows lacking those fields. This avoids treating another provider's numeric 1102 as Security audit-log clearing but can miss incomplete records. The alert reports the actor (`user`, domain, SID, logon ID), provider, channel, timestamp, host and `(source, event_identifier)` evidence. A 1102 says the Security audit log was cleared; authorized maintenance is one possible explanation. It does not detect all log deletion or logging impairment.

Rules support optional `attack_metadata` entries with `technique_id`, `technique_name`, `tactic`, `reference_url`, `verified_date` and `attack_version`. Validation checks types, ID consistency, date and official URL format; old YAML without this metadata still loads. The checked-in rules pin ATT&CK website **v20.1**, verified **2026-12-02**, without runtime network access. DET-001/002 map to T1110, DET-003 to T1136, DET-004 to T1098.007 and DET-005 to current T1685.005 (Defense Impairment). Historical T1070.001 is documented in [the coverage matrix](docs/detection-coverage.md), not emitted as a current mapping. A technique association is a lead for investigation, never proof of an attack or complete coverage. The v20.1 catalog version differs from the version number on an individual technique page.

The synthetic `mvp_day8.xml` has seven events. With all five rules it yields five matches: one for each rule, two medium and three high. Exact re-import inserts zero events and still prints the five matches. When `--persist-alerts` is used, it creates no duplicate stored alerts. The converted public authentication dataset has 71 events and no 4720/4732/1102, so all five rules emit zero matches there. See [coverage and limitations](docs/detection-coverage.md) and [source provenance](samples/sources.md).

## Day 9 alert management

Persistence is **opt-in**: add `--persist-alerts` to an ingest command using a fresh V4 database. Without it, legacy commands still print matched alerts without storing them. With it, the CLI prints imported-event count, matched-alert count, newly persisted count and already-existing count before the alert JSON. The raw `Alerts:` count means detection matches, including matches already stored. A repeated run may print the same five matches but stores no second copy.

```powershell
$env:PYTHONPATH = (Join-Path (Get-Location) 'src')
$day9Db = Join-Path $env:TEMP ("minisoc-day9-" + [guid]::NewGuid().ToString("N") + ".db")
.\.venv\Scripts\python.exe -m minisoc.cli --input samples\synthetic\mvp_day8.xml --db $day9Db --persist-alerts --rule rules\det_001.yaml --rule rules\det_002.yaml --rule rules\det_003.yaml --rule rules\det_004.yaml --rule rules\det_005.yaml
.\.venv\Scripts\python.exe -m minisoc.cli --action list --db $day9Db --severity high
$alertId = (& .\.venv\Scripts\python.exe -m minisoc.cli --action list --db $day9Db --rule-id DET-005 | ConvertFrom-Json | Select-Object -First 1).alert_id
.\.venv\Scripts\python.exe -m minisoc.cli --action show --db $day9Db --alert-id $alertId
.\.venv\Scripts\python.exe -m minisoc.cli --action status --db $day9Db --alert-id $alertId --set-status in_progress
.\.venv\Scripts\python.exe -m minisoc.cli --action note --db $day9Db --alert-id $alertId --note 'DEMO ONLY: reviewing synthetic event'
.\.venv\Scripts\python.exe -m minisoc.cli --action disposition --db $day9Db --alert-id $alertId --set-disposition benign_positive --note 'DEMO ONLY: approved maintenance'
.\.venv\Scripts\python.exe -m minisoc.cli --action activity --db $day9Db --alert-id $alertId
.\.venv\Scripts\python.exe -m minisoc.cli --action timeline --db $day9Db --alert-id $alertId --context-minutes 2
$jsonExport = Join-Path $env:TEMP ("minisoc-alerts-" + [guid]::NewGuid().ToString("N") + ".json")
$csvExport = Join-Path $env:TEMP ("minisoc-alerts-" + [guid]::NewGuid().ToString("N") + ".csv")
.\.venv\Scripts\python.exe -m minisoc.cli --action export --db $day9Db --format json --output $jsonExport
.\.venv\Scripts\python.exe -m minisoc.cli --action export --db $day9Db --format csv --output $csvExport
```

Use `--rule-id`, `--severity`, `--filter-status` and `--filter-disposition` with `list` or `export`. `show`, `status`, `disposition`, `note`, `activity` and `timeline` require `--alert-id`. `status` needs `--set-status`; `disposition` needs `--set-disposition`. Exports create a **new** file and refuse to overwrite one. The JSON export keeps full alert, evidence, context and activity information. CSV includes JSON text columns for nested evidence, ATT&CK data, context and activity; potentially executable spreadsheet cells are prefixed with an apostrophe. Use JSON when the original text must be preserved exactly. No upload occurs.

Valid status transitions: `new → in_progress/escalated/closed`, `in_progress → escalated/closed`, `escalated → in_progress/closed`, `closed → in_progress`. Closing requires a non-`undetermined` disposition and a nonempty justification note. Dispositions are `undetermined` (not yet decided), `true_positive` (supported suspicious activity), `false_positive` (rule matched incorrectly), and `benign_positive` (real event, authorized/expected). These are analyst classifications, not automatic incident declarations. Notes and status/disposition changes are stored in local activity history without authenticated analyst identity or tamper-proofing. Reopen a closed alert before changing its disposition.

The fingerprint is SHA-256 of canonical JSON containing rule ID, effective rule configuration, sorted evidence `(source,event_identifier)` pairs, and relevant correlation context. It excludes run time, database row IDs, triage fields, names/descriptions, false-positive notes and ATT&CK metadata. Rule settings such as threshold, window, correlation, severity, SID classifications and required provider/channel participate. A materially changed rule or evidence set creates a distinct stored alert; overlapping windows are **not** consolidated automatically. Rule name, ATT&CK mapping and complete generated alert JSON are snapshotted at creation. If only descriptive metadata changes, the existing alert remains unchanged. `event_time_start/end` refer to event occurrence; `created_at/updated_at` refer to local alert activity. The `alert_evidence` table uses foreign keys to stored events; `alert_activity` records triage changes atomically with the alert update. The timeline labels direct evidence as `evidence` and nearby same-host records as `context`, without claiming causal connection. DET-002 still reports only the first qualifying success per strict group per run.

## Day 10 investigations and SOC playbooks

The [investigation index](reports/README.md) links three **simulated lab** reports, their verified synthetic alert/timeline exports, a reusable [report template](reports/investigation-report-template.md), and a [public password-spraying detection-gap analysis](reports/detection-gap-password-spraying.md). [PB-001](docs/playbooks/PB-001-suspicious-authentication.md) covers authentication; [PB-002](docs/playbooks/PB-002-account-changes-and-log-clearing.md) covers account creation, local group additions, and Security audit-log clearing. Reports separate direct evidence, same-host context and analyst inference. No simulated report claims a confirmed intrusion or a production impact.

The Vietnamese [Day 10 Study Guide](../../Documentation/StudyNotes/MiniSOC-Day-10.md) explains the investigation workflow, evidence limits, decision points and interview questions.

Run all three reproducible investigations from PowerShell. The script invokes the existing CLI, creates disposable SQLite databases under the system temporary directory and writes only synthetic exports to a **new** directory:

```powershell
$output = Join-Path $env:TEMP ("minisoc-day10-exports-" + [guid]::NewGuid().ToString("N"))
.\.venv\Scripts\python.exe scripts\demo_day10.py --output-dir $output
```

Each case runs ingestion twice, checks exact persistent deduplication and triage retention, resolves evidence pairs in the timeline, verifies V4 integrity/foreign keys, and exports alert JSON/CSV plus selected timeline JSON. The verified Day 10 outputs are 14 events/3 alerts for DET-001/002, 6 events/6 alerts for DET-003/004, and 5 events/3 alerts for DET-005; all second imports create zero new events/alerts. The public converted dataset remains outside Git and yields 71 events and zero matches across all five rules. No new schema, GUI, rule or live host collection was added. [Day 11 release-readiness backlog](docs/day11-release-readiness.md) is documented but not implemented.

## Verify

```powershell
$env:PYTHONPATH = (Join-Path (Get-Location) 'src')
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m pip check
```

Tests use temporary databases. Avoid using the existing `minisoc.db` for experiments. Input fixtures under `samples/synthetic/` are invented test data, not evidence of a real attack.

## Current limits

The CLI reruns detection over all stored events, so it may print the same matched alert again when a reimport inserts zero events. With `--persist-alerts`, exact matches are deduplicated in SQLite; incident-level consolidation is not implemented. Native EVTX ingestion and direct collection from the host Security channel are not implemented; the current PowerShell session could not read that channel. Event 4733 and other group changes remain unsupported. The public authentication-only sample produces zero DET-001 through DET-005 matches and zero persisted alerts; it contains no 4720, 4732, or 1102 telemetry. DET-006 password spraying remains optional future work. See `architecture.md` and `docs/detection-coverage.md` for details.

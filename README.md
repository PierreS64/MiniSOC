# MiniSOC

MiniSOC is an offline Windows-host security log analysis project. It ingests JSON, CSV, and documented Windows Event XML files, normalizes events, stores them in SQLite with event deduplication, and prints DET-001 alerts from a validated YAML rule. No VM, WSL, Docker, Wazuh service, or live Security log collection is required.

## Run locally

From the MiniSOC project directory in PowerShell:

```powershell
$env:PYTHONPATH = (Join-Path (Get-Location) 'src')
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m minisoc.cli --input samples\synthetic\failed_logins.json --db demo.db
.\.venv\Scripts\python.exe -m minisoc.cli --input samples\synthetic\failed_logins.csv --db demo-csv.db
.\.venv\Scripts\python.exe -m minisoc.cli --input samples\synthetic\failed_logins.xml --db demo-xml.db
```

The CLI accepts `--rule path\to\rule.yaml`; otherwise it loads `rules/det_001.yaml`. Default DET-001 finds at least three Event ID 4625 records within an inclusive five-minute window for the same host and user. The alert includes `rule_id`, `severity`, `group_by`, `host`, `user`, `start_time`, `end_time`, and `event_identifiers`.

The YAML rule format is specific to MiniSOC and is **not Sigma-compatible**. Required fields are `rule_id` (`DET-001`), `enabled` (Boolean), `severity` (`low`, `medium`, `high`, or `critical`), `event_id` (positive integer), `threshold` (positive integer), `window_minutes` (integer from 1 to 1440), and `group_by` (a nonempty list of unique fields from `host`, `user`, and `source_ip`). Missing or invalid configuration fails before the CLI creates a database. If a grouping field is absent from an event, that event is excluded from this rule. An alert's `host` or `user` is `null` when that field is not part of the group key.

## Windows Event XML input

`.xml` input must contain one `<Event>` or one `<Events>` root with direct `<Event>` children. The Windows Event XML namespace and an unnamespaced equivalent are supported. Only authentication Event IDs 4624 and 4625 are currently mapped; other IDs cause a clear error. `TargetUserName` supplies the account, while missing, blank, or `-` accounts are rejected by normalization. Missing, blank, or `-` IP addresses become `None`. The parser truncates fractional timestamp digits beyond six, so sub-microsecond precision is lost. All events are parsed and normalized before database initialization; one invalid event rejects the whole file without partial insertion.

The parser uses `defusedxml` with DTD, entity, and external-reference processing forbidden. XML input is capped at 5,000,000 bytes and 10,000 events. Concatenated XML fragments and EVTX files are not accepted directly. See `samples/sources.md` for the documented offline conversion of one public Splunk dataset. Converted public logs are kept outside the repository.

## Verify

```powershell
$env:PYTHONPATH = (Join-Path (Get-Location) 'src')
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m pip check
```

Tests use temporary databases. Avoid using the existing `minisoc.db` for experiments. Input fixtures under `samples/synthetic/` are invented test data, not evidence of a real attack.

## Current limits

The CLI reruns detection over all stored events, so it may print the same alert again even when a reimport inserts zero events. Persistent alert storage and alert deduplication are not implemented. Native EVTX ingestion and direct collection from the host Security channel are not implemented; the current PowerShell session could not read that channel. The event identity key may collide after a log clear or hostname change. See `architecture.md` for details.

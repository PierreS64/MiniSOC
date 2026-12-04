# MiniSOC

MiniSOC is an **offline Windows security log analysis, detection, and alert-triage toolkit** built as a portfolio project. It ingests JSON, CSV, and Windows Event XML, stores normalized events in SQLite, applies five YAML rules, and supports local investigations. It is not a production SIEM. It needs Python 3.12, not a VM or running service.

The project demonstrates traceable detection logic, safe ingestion, repeatable analyst workflows, and an honest account of detection gaps. Its stack is Python, PyYAML, defusedxml, SQLite, pytest, and coverage.py.

## Architecture

```mermaid
flowchart LR
    A[JSON / CSV / Windows Event XML] --> B[Format parser]
    B --> C[Shared normalizer]
    C --> D[(SQLite V4 events)]
    D --> E[DET-001 to DET-005 YAML rules]
    E --> F[(Persisted alerts and evidence)]
    F --> G[CLI triage, timeline, JSON/CSV export]
```

The database deduplicates events by `(source, event_identifier)`. With `--persist-alerts`, an alert fingerprint deduplicates exact matches across runs and links evidence to stored events. [Architecture details](architecture.md) explain schema migrations, rule algorithms, and identity limits.

## Repository layout

- `src/minisoc/`: parsers, normalization, storage, detections, CLI, and bundled YAML rules.
- `samples/synthetic/` and `rules/`: reproducible test inputs and editable detection rules.
- `tests/` and `scripts/`: regression tests and local demonstrations.
- `reports/` and `docs/`: simulated investigations, playbooks, coverage, and release documentation.

## Detection coverage

| Rule | Windows Event ID | Signal | Default severity |
| --- | --- | --- | --- |
| DET-001 | 4625 | Three failed logons for one host and user in five minutes | Medium |
| DET-002 | 4625 then 4624 | Three failures followed by a later success for an exact authentication identity | High |
| DET-003 | 4720 | Account creation | Medium |
| DET-004 | 4732 | Member added to a security-enabled local group; sensitive group SIDs raise severity | Medium / High |
| DET-005 | 1102 | Security audit log cleared with matching provider and channel | High |

Rules use a MiniSOC-specific YAML format, **not Sigma**. ATT&CK mappings are investigative context, not proof of malicious intent. The [coverage matrix](docs/detection-coverage.md) lists required telemetry, false positives, and blind spots.

## Install and quick start

From the repository root in PowerShell with Python 3.12:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\minisoc.exe --help
$demoDb = Join-Path $env:TEMP ("minisoc-demo-" + [guid]::NewGuid().ToString("N") + ".db")
.\.venv\Scripts\minisoc.exe --input samples\synthetic\mvp_day8.xml --db $demoDb --persist-alerts --rule DET-001 --rule DET-002 --rule DET-003 --rule DET-004 --rule DET-005
```

Verified synthetic output begins:

```text
Inserted rows: 7
Alerts: 5
Matched alerts: 5
Newly persisted alerts: 5
Already existing alerts: 0
```

An identical second ingest yields 0 inserted rows, 5 matches, 0 new alerts, and 5 existing alerts. Without `--rule`, only DET-001 runs. Rule arguments also accept custom YAML paths. Installed use needs no manual `PYTHONPATH`; `python -m minisoc.cli` remains supported. The five bundled rules work from outside this repository. Input and database paths can be absolute.

## Investigate and present

```powershell
.\.venv\Scripts\minisoc.exe --action list --db $demoDb --severity high
$alertId = (& .\.venv\Scripts\minisoc.exe --action list --db $demoDb --rule-id DET-005 | ConvertFrom-Json | Select-Object -First 1).alert_id
.\.venv\Scripts\minisoc.exe --action show --db $demoDb --alert-id $alertId
.\.venv\Scripts\minisoc.exe --action status --db $demoDb --alert-id $alertId --set-status in_progress
.\.venv\Scripts\minisoc.exe --action note --db $demoDb --alert-id $alertId --note 'DEMO ONLY: reviewing synthetic evidence'
.\.venv\Scripts\minisoc.exe --action timeline --db $demoDb --alert-id $alertId --context-minutes 2
.\.venv\Scripts\minisoc.exe --action export --db $demoDb --format json --output (Join-Path $env:TEMP ("minisoc-export-" + [guid]::NewGuid().ToString("N") + ".json"))
```

`list` supports rule, severity, status, and disposition filters. `show` includes source-scoped evidence. Status, disposition, and notes are recorded as local activity; closing requires a disposition and justification. Timeline distinguishes direct evidence from nearby same-host context. Exports create new files and refuse overwrite; CSV guards spreadsheet formula cells. See the [five-minute demo](docs/demo-guide.md) and [project overview](docs/project-overview.md).

Three **simulated** investigations are [IR-001 authentication](reports/IR-001-suspicious-authentication.md), [IR-002 account/group change](reports/IR-002-account-privilege-changes.md), and [IR-003 audit-log clearing](reports/IR-003-security-audit-log-clearing.md). The human procedures are [PB-001](docs/playbooks/PB-001-suspicious-authentication.md) and [PB-002](docs/playbooks/PB-002-account-changes-and-log-clearing.md). Run all cases with:

```powershell
$exports = Join-Path $env:TEMP ("minisoc-cases-" + [guid]::NewGuid().ToString("N"))
.\.venv\Scripts\python.exe scripts\demo_day10.py --output-dir $exports
```

The [report index](reports/README.md) links verified synthetic exports and separates observed evidence from analyst hypotheses. No report represents a real incident.

## Public dataset and tests

The [Splunk Attack Data provenance record](samples/sources.md) documents source URL, upstream license, conversion, and checksums. The converted 71-event authentication sample is **not included** in this repository. Its 50 failures and 21 successes produce zero alerts across all five rules. Failures target 50 distinct `(host, user)` groups, demonstrating a [password-spraying detection gap](reports/detection-gap-password-spraying.md). Synthetic fixtures validate positive detections; the public sample demonstrates a limitation. Neither is production telemetry.

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m coverage run -m pytest -q
.\.venv\Scripts\python.exe -m coverage report -m
.\.venv\Scripts\python.exe -m pip check
```

The v1.0.0 release verification passed **232 tests**, with measured **93.39% line coverage** and **87.97% branch coverage**. A separate temporary Python 3.12 venv repeated the README editable install on 2026-12-04: the installed `minisoc.exe` ran from outside the source directory, 232 tests passed, and a synthetic temporary-DB smoke test inserted 7 rows and produced 5 alerts. The original project venv currently lacks the installed package and entry point; this is local environment drift, while the isolated installation succeeded. See [release QA](docs/release-qa.md) for module-level results, clean-install checks, and security findings. Dependencies are declared in `pyproject.toml`; `requirements.txt` remains a compatibility shim.

## Security and limits

XML uses `defusedxml` and size/event limits. YAML uses a safe loader with duplicate-key rejection. SQL values are parameterized, evidence has foreign keys, and migrations are explicit. The CLI does not collect host Security logs, clear logs, or change audit settings. Local notes are unauthenticated and not tamper-proof.

The MVP lacks native EVTX parsing, live collection, DET-006 password-spray detection, authenticated multi-user triage, incident-level consolidation, and automated response. DET-002 emits only the first qualifying success per exact identity per run. Source-scoped event IDs can still collide after log clearing or host renaming. Future work should address these limits with separately validated telemetry and rules.

## License

Original MiniSOC project material is licensed under the [MIT License](LICENSE), added after the local `v1.0.0` release tag. Bundled MITRE ATT&CK® mappings retain [MITRE's terms](THIRD_PARTY_NOTICES.md). The public Splunk dataset is not distributed in this repository; its provenance and upstream terms are recorded in [the source inventory](samples/sources.md). Dependencies retain their own licenses. The historical [release-readiness record](docs/day11-release-readiness.md) describes the earlier pending decision.

**AI disclosure:** implementation, tests, and documentation were developed with AI assistance and checked through local tests and reproducible CLI runs. Detection and investigation conclusions require human review.

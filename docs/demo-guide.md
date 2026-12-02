# Five-minute MiniSOC demonstration

Use synthetic fixtures only. Install Python 3.12 and run `python -m pip install -e ".[dev]"` from the repository root. This demonstration uses a disposable database and does not access Windows host logs.

| Time | Show | Explain |
| --- | --- | --- |
| 0:00–0:45 | README architecture | Parsers adapt three formats; normalization validates a common schema; SQLite preserves source-scoped evidence. |
| 0:45–1:45 | Ingest `mvp_day8.xml` | Five rules detect authentication, account/group change, and log-clearing signals. State that fixtures are synthetic. |
| 1:45–2:30 | Reimport same file | 0 new events and 0 new persisted alerts despite 5 rule matches. |
| 2:30–3:30 | List, show, note, timeline | Explain alert versus incident, evidence versus same-host context, and analyst triage. |
| 3:30–4:15 | Run `scripts/demo_day10.py` | Three reproducible simulated reports and two playbooks. |
| 4:15–5:00 | Public dataset gap report | 50 failed logons across 50 identities yield 0 alerts: per-account threshold misses spraying. Discuss limits and next work. |

## PowerShell commands

Run from the repository root after installation. `minisoc.exe` can also be invoked from another directory with absolute input and DB paths.

```powershell
$db = Join-Path $env:TEMP ("minisoc-interview-" + [guid]::NewGuid().ToString("N") + ".db")
$inputXml = (Resolve-Path samples\synthetic\mvp_day8.xml).Path
$cli = (Resolve-Path .venv\Scripts\minisoc.exe).Path
& $cli --input $inputXml --db $db --persist-alerts --rule DET-001 --rule DET-002 --rule DET-003 --rule DET-004 --rule DET-005
& $cli --input $inputXml --db $db --persist-alerts --rule DET-001 --rule DET-002 --rule DET-003 --rule DET-004 --rule DET-005
& $cli --action list --db $db --severity high
$alertId = (& $cli --action list --db $db --rule-id DET-005 | ConvertFrom-Json | Select-Object -First 1).alert_id
& $cli --action show --db $db --alert-id $alertId
& $cli --action status --db $db --alert-id $alertId --set-status in_progress
& $cli --action note --db $db --alert-id $alertId --note 'DEMO ONLY: checking synthetic evidence'
& $cli --action timeline --db $db --alert-id $alertId --context-minutes 2
$out = Join-Path $env:TEMP ("minisoc-cases-" + [guid]::NewGuid().ToString("N"))
.\.venv\Scripts\python.exe scripts\demo_day10.py --output-dir $out
```

The first ingest was verified to print 7 inserted rows, 5 matches, and 5 newly persisted alerts; the second printed 0 inserted rows and 5 existing alerts. High severity filter returned 3. The [report index](../reports/README.md) links IR-001 to IR-003, and the [coverage matrix](detection-coverage.md) explains the recorded public-data blind spot.

Answer questions without claiming that any alert proves an intrusion. The model does not support live monitoring, native EVTX, multi-user audit identity, or password-spray detection. State which observations came from synthetic fixtures and which came from the public lab dataset.

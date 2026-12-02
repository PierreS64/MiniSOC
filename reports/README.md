# MiniSOC Day 10 investigation index

All three reports below are **simulated lab investigations** of existing synthetic fixtures. They do not document production incidents. The public dataset analysis is separate and does not reuse synthetic findings.

| Deliverable | Input / rule | Verified output |
| --- | --- | --- |
| [IR-001 Suspicious Authentication](IR-001-suspicious-authentication.md) | `auth_correlation.json`, DET-001/002 | 14 events, 3 alerts; selected DET-002 evidence 4 rows |
| [IR-002 Account and Privilege Changes](IR-002-account-privilege-changes.md) | `account_management.xml`, DET-003/004 | 6 events, 6 alerts; selected DET-004 evidence 1 row |
| [IR-003 Security Audit Log Clearing](IR-003-security-audit-log-clearing.md) | `audit_log_cleared.xml`, DET-005 | 5 events, 3 alerts; selected DET-005 evidence 1 row |
| [Public password-spraying detection gap](detection-gap-password-spraying.md) | Converted Splunk public XML, DET-001–005 | 71 events, 0 alerts |

Use the [reusable investigation template](investigation-report-template.md), [PB-001 authentication](../docs/playbooks/PB-001-suspicious-authentication.md), and [PB-002 account/group/log clearing](../docs/playbooks/PB-002-account-changes-and-log-clearing.md). The [synthetic evidence exports](evidence-verified/) contain each case's full alert JSON and CSV, selected timeline JSON and run summary. Alert IDs in the reports were checked against these actual exports. Alert creation/activity timestamps vary on a fresh rerun; event timestamps and source-scoped event identities come from the fixtures.

## Reproduce all three simulated cases
From `D:\Codes\CyberLab\Projects\MiniSOC` in PowerShell:

```powershell
$output = Join-Path $env:TEMP ("minisoc-day10-exports-" + [guid]::NewGuid().ToString("N"))
.\.venv\Scripts\python.exe scripts\demo_day10.py --output-dir $output
```

The script invokes the existing CLI for each fixture, uses a separate **temporary V4 database**, persists and rechecks alerts, applies `in_progress` plus a `DEMO ONLY` note to one alert per case, resolves every selected evidence pair to a timeline row, verifies DB integrity/foreign keys, and exports alerts in JSON and CSV. It does not overwrite existing export files. It never opens the retained `minisoc.db`.

## Reproduce the public-dataset check
Use the converted file verified in [`samples/sources.md`](../samples/sources.md). Keep it and the temporary database outside Git:

```powershell
$env:PYTHONPATH = (Join-Path (Get-Location) 'src')
$publicXml = '<path-to-verified-converted-public-xml>'
$publicDb = Join-Path $env:TEMP ("minisoc-day10-public-" + [guid]::NewGuid().ToString("N") + ".db")
.\.venv\Scripts\python.exe -m minisoc.cli --input $publicXml --db $publicDb --persist-alerts --rule rules\det_001.yaml --rule rules\det_002.yaml --rule rules\det_003.yaml --rule rules\det_004.yaml --rule rules\det_005.yaml
```

Repeat the final command to verify 0 imported events and 0 new alerts. Verify the converted XML checksum before attributing these counts to the documented public dataset. The public file is not shipped with this repository.

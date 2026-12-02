# IR-003 — Security Audit Log Clearing

**Simulated lab investigation.** No Windows Event Log was read or cleared to produce this report.

## 1. Executive summary
The synthetic fixture contains an ID 1102 record at `2026-01-15T15:00:00.123456Z` for `WIN-AUDIT01`, actor `WIN-AUDIT01\operator`. DET-005 matched the required provider and Security channel, yielding a high-severity alert. The record suggests a log-clearing action in the simulated scenario; it does not prove malicious intent, actual data loss on this host, or who operated the account. Disposition: **undetermined**.

## 2. Scope and provenance
Input: synthetic [`audit_log_cleared.xml`](../samples/synthetic/audit_log_cleared.xml), five Event 1102-like records from `15:00` to `15:04` UTC on `WIN-AUDIT01`. The source timestamp for record `4001` had seven fractional digits; MiniSOC normalized it to six (`.123456Z`) because Python datetime precision is microseconds. A temporary V4 database was used. Retained synthetic [alert JSON](evidence-verified/IR-003/alerts.json), [CSV](evidence-verified/IR-003/alerts.csv), [selected timeline](evidence-verified/IR-003/timeline.json), and [run summary](evidence-verified/IR-003/summary.json) were inspected. No real host Security log or independent collector was accessed.

## 3. Trigger, alert and affected entities
DET-005 requires ID `1102`, provider exactly `Microsoft-Windows-Eventlog` and channel exactly `Security`. It persisted three alerts, one each for source-scoped record IDs `4001`, `4002`, `4003`. The selected alert is `ALR-8d22fa34d8593b6b0c6c888d1ebbfada6e34ff567679da37cc2ad157e57aee1a` (high, `in_progress`, disposition `undetermined`). Its direct evidence is `windows:WIN-AUDIT01:Security` + `4001`.

Record `4001` lists actor user `operator`, SID `S-1-5-21-100-200-300-500`, domain `WIN-AUDIT01`, logon ID `0xabc`. Host is `WIN-AUDIT01`; provider/channel are `Microsoft-Windows-Eventlog`/`Security`. The actor fields describe the event record; the fixture does not independently authenticate the person behind the account.

## 4. Chronological timeline and evidence (UTC)
The selected alert timeline uses ±4 minutes. Only record `4001` is direct DET-005 evidence for this alert.

| UTC time | Role for selected alert | Event ID | Source + identifier | Observation |
| --- | --- | ---: | --- | --- |
| 2026-01-15T15:00:00.123456Z | **evidence** | 1102 | `windows:WIN-AUDIT01:Security` + `4001` | Required provider/channel; actor `operator`, SID ending `500`, logon ID `0xabc` |
| 2026-01-15T15:01:00Z | context | 1102 | `windows:WIN-AUDIT01:Security` + `4002` | Separate DET-005 alert for actor `LAB\admin` |
| 2026-01-15T15:02:00Z | context | 1102 | `windows:WIN-AUDIT01:Security` + `4003` | Separate DET-005 alert; only actor SID present |
| 2026-01-15T15:03:00Z | context | 1102 | `windows:WIN-AUDIT01:Security` + `4004` | Provider `Other-Provider`: **not** a DET-005 match |
| 2026-01-15T15:04:00Z | context | 1102 | `windows:WIN-AUDIT01:System` + `4005` | Channel `System`: **not** a DET-005 match |

The same-host context rows do not establish causal connection to `4001`. Record `4004` and `4005` were stored as normalized events, but their provider/channel fail DET-005's strict requirements.

## 5. Methodology, facts and hypotheses
The [demo script](../scripts/demo_day10.py) invoked the CLI with DET-005 and persistence, listed/inspected the alert, changed its status, added a `DEMO ONLY` note, retrieved activity/timeline, reran detection and exported JSON/CSV. First run: **5 inserted events, 3 matched, 3 new alerts**. Repeat: **0 inserted, 3 matched, 0 new, 3 existing alerts**. Status and two activity entries survived. The temporary V4 DB had `integrity_check=ok` and zero foreign-key violations. Selected evidence `4001` resolved to exactly one timeline event.

**Observed:** in the fixture, `4001` has ID 1102 and the expected provider/channel/actor fields. **Hypothesis:** if equivalent genuine telemetry were seen, a Security audit log may have been cleared and local monitoring history could be impaired. To assess that, obtain approved central copies, log service/retention records, change approvals, actor session activity and independent endpoint or identity telemetry. The synthetic record alone does not prove a real log was cleared or a malicious actor acted.

## 6. Alternatives, ATT&CK and assessment
Authorized maintenance, a retention operation or an approved rebuild may explain an actual 1102. Validate the change record and interview the system owner; do not assume an explanation is true without evidence. The rule snapshot maps to [T1685.005 Clear Windows Event Logs](https://attack.mitre.org/techniques/T1685/005/). Its **high** severity reflects potential monitoring impairment, not confirmed intent. Confidence in the simulated rule match is high; confidence in an actual intrusion is **insufficient**. Disposition remains **undetermined** and no incident is declared.

## 7. Potential impact, response, limits and improvements
In a real unauthorized case, missing local log history might limit reconstruction. Preserve unaffected independent sources and current system state, seek authorized read-only collection, verify approvals and escalate if the owner denies the change, related suspicious activity exists, or central records reveal a gap. Any containment, account disablement or recovery must follow approved procedures; none was executed. Do not clear logs to reproduce this detection.

The XML fixture does not contain pre-clear log contents, exact clearing mechanism, central collector receipts, change tickets or asset criticality. Local alert activity lacks authenticated analyst attribution and tamper protection. A future improvement is correlation with independent collector health and approved change metadata, without weakening the strict provider/channel check.

## 8. Reproduction
From the MiniSOC root: `& .\.venv\Scripts\python.exe scripts\demo_day10.py --output-dir <new-export-directory>`. The script invokes the CLI with this XML and DET-005, uses a temporary DB, and emits synthetic alert/timeline exports. Existing export files are never overwritten.

Equivalent underlying ingest and selected timeline commands:

```powershell
$env:PYTHONPATH = (Join-Path (Get-Location) 'src')
$db = Join-Path $env:TEMP ("ir003-" + [guid]::NewGuid().ToString("N") + ".db")
.\.venv\Scripts\python.exe -m minisoc.cli --input samples\synthetic\audit_log_cleared.xml --db $db --persist-alerts --rule rules\det_005.yaml
.\.venv\Scripts\python.exe -m minisoc.cli --action timeline --db $db --alert-id ALR-8d22fa34d8593b6b0c6c888d1ebbfada6e34ff567679da37cc2ad157e57aee1a --context-minutes 4
```

Observed first-run count lines: `Inserted rows: 5`, `Alerts: 3`, `Newly persisted alerts: 3`, `Already existing alerts: 0`. The repeat returned `0`, `3`, `0`, `3`. The script also used `list`, `show`, `status`, `note`, `activity` and JSON/CSV `export` actions and verified the saved outputs.

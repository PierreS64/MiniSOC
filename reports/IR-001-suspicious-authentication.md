# IR-001 — Suspicious Authentication Activity

**Simulated lab investigation.** All entities are invented fixture values. No production host or account was investigated.

## 1. Executive summary
On 2026-01-15, three synthetic 4625 failures for `CONTOSO\admin` on `PC-A` from `192.0.2.10` were followed by one 4624 success within three minutes. MiniSOC generated DET-001 and DET-002 alerts for the PC-A sequence. This warrants investigation, but the fixture does not establish compromise or malicious intent. Disposition: **undetermined**.

## 2. Investigation scope and provenance
Input: [`auth_correlation.json`](../samples/synthetic/auth_correlation.json), a synthetic Day 6 fixture with 14 events. Investigated PC-A from `2026-01-15T10:00:00Z` through `10:03:00Z`; PC-E generated a separate DET-001 alert and is outside the PC-A conclusion. The [reproduction script](../scripts/demo_day10.py) created a temporary V4 SQLite database; only synthetic [alert exports](evidence-verified/IR-001/alerts.json), [CSV](evidence-verified/IR-001/alerts.csv), [timeline](evidence-verified/IR-001/timeline.json), and [run summary](evidence-verified/IR-001/summary.json) were retained. The export records local alert creation times; the event timestamps below come from the fixture.

## 3. Detection trigger and alert identifiers
DET-001: at least three ID 4625 events in five minutes grouped by `(host,user)`. DET-002: at least three ID 4625 failures before an ID 4624 success within 300 seconds using strict source, host, user, domain, source IP, logon type, workstation and authentication-package matching.

| Rule | Full persisted alert ID | Severity | Evidence |
| --- | --- | --- | --- |
| DET-001 | `ALR-71cbbf73f2595642e6c6eccfdb7b39e71613bd9ac1efe1250217c1ab9dbad501` | medium | `day6-001`–`day6-003` |
| DET-002 | `ALR-3b83241883d1cc98f0ae7f66897d007defaa426f397657e5726960dae34ece53` | high | `day6-001`–`day6-004` |

The selected DET-002 alert was moved to `in_progress`; a `DEMO ONLY` note was added. Its disposition remains `undetermined`. The third stored alert is DET-001 for PC-E/bob (`ALR-05900a34cf1a7d4c4b6586c17d39549de6fad63106603e490a7f54c7ad71ce84`); it is unrelated to this PC-A sequence.

## 4. Affected entities and chronological timeline (UTC)
Host `PC-A`; account `admin`; account domain `CONTOSO`; fixture source IP `192.0.2.10` (documentation-range address, not independently attributed to a real actor). Logon type `3`, workstation `WKS-1`, authentication package `NTLM` appear in all four stored records. Provider, channel, status and substatus are unavailable in this JSON fixture.

| UTC time | Role for selected DET-002 | Event ID | Source + identifier | Observation |
| --- | --- | ---: | --- | --- |
| 2026-01-15T10:00:00Z | evidence | 4625 | `synthetic-day6` + `day6-001` | Failed authentication for `CONTOSO\admin` |
| 2026-01-15T10:01:00Z | evidence | 4625 | `synthetic-day6` + `day6-002` | Second failure, same strict correlation key |
| 2026-01-15T10:02:00Z | evidence | 4625 | `synthetic-day6` + `day6-003` | Third failure, DET-001 threshold met |
| 2026-01-15T10:03:00Z | evidence | 4624 | `synthetic-day6` + `day6-004` | Successful authentication, DET-002 sequence met |

The DET-002 failure count is **3**. First failure to success is **180 seconds**, within the configured 300-second window. The selected timeline has four direct evidence rows and no extra context rows. Every evidence pair resolves to the same stored event in the timeline.

## 5. Evidence and methodology

| Evidence reference | Actual source | Fact supported | Limit |
| --- | --- | --- | --- |
| `synthetic-day6`, `day6-001`–`day6-003` | `timeline.json` and DET-001/002 `alert_evidence` | Three 4625 failures at one strict identity | Fixture is simulated; no original Windows XML or status codes |
| `synthetic-day6`, `day6-004` | `timeline.json` and DET-002 `alert_evidence` | One 4624 success at 10:03 UTC | Success does not establish who controlled the account |
| DET-001/002 alert IDs | `alerts.json` | Rule matches, severity, saved context and evidence | Alert is a detection result, not an incident verdict |

The script ran the CLI with both rules and `--persist-alerts`, listed and inspected the selected alert, retrieved timeline and activity, changed status, added a simulated note, and exported JSON/CSV. First run: **14 inserted events, 3 matched and 3 newly persisted alerts**. Identical repeat: **0 inserted, 3 matched, 0 new and 3 existing alerts**. Status and two activity entries survived reanalysis. Temporary DB: V4, `integrity_check=ok`, zero foreign-key violations.

## 6. Facts, hypotheses and alternatives
**Observed:** the four fixture records share host, user, domain, source IP and authentication context; the three failures precede a success. **Hypothesis:** a credential guessing attempt may have succeeded. Confirming it would require account-owner verification, independent authentication/session logs, source-host attribution and activity after the login. A user mistyping a password, a password reset, or authorized testing could produce the same pattern. The PC-E/bob success at 12:08 occurs outside DET-002's five-minute window and must not be folded into the PC-A sequence.

## 7. ATT&CK, severity, confidence and disposition
The rule snapshot maps to [MITRE ATT&CK T1110 Brute Force](https://attack.mitre.org/techniques/T1110/). DET-002 severity is **high** and DET-001 is **medium**; these are rule outputs, not operational priority. Confidence in the fixture sequence is high because four direct evidence rows agree. Confidence in malicious intent or compromise is **insufficient**. Disposition remains **undetermined**; no incident is declared.

## 8. Potential impact, response and limits
If the successful login were unauthorized, the account and resources reachable from PC-A could be exposed; no such access or business impact is shown here. In a real authorized investigation, preserve source logs, verify the user's activity and change records, inspect subsequent sessions and MFA/identity-provider telemetry, then escalate if the owner denies the session, the source is anomalous, or follow-on activity is suspicious. Credential reset, session revocation or host isolation would require organizational approval and evidence preservation. No response action was executed in this lab.

The fixture omits provider/channel, failure status/substatus, session identifiers, MFA, asset criticality, log provenance and later activity. The local activity history has no authenticated analyst identity and is not tamper-proof. A future improvement is richer failure-cause and identity-provider context; DET-002 still reports only the first qualifying success per strict group per run.

## 9. Reproduction
From the MiniSOC root, run `& .\.venv\Scripts\python.exe scripts\demo_day10.py --output-dir <new-export-directory>`. The script invokes `python -m minisoc.cli` for this fixture with DET-001/002, uses a disposable database, applies simulated triage, verifies evidence and exports JSON/CSV. It refuses to overwrite existing exports. See the [Day 10 index](README.md) for individual CLI commands.

The underlying ingest command used by the script is equivalent to:

```powershell
$env:PYTHONPATH = (Join-Path (Get-Location) 'src')
$db = Join-Path $env:TEMP ("ir001-" + [guid]::NewGuid().ToString("N") + ".db")
.\.venv\Scripts\python.exe -m minisoc.cli --input samples\synthetic\auth_correlation.json --db $db --persist-alerts --rule rules\det_001.yaml --rule rules\det_002.yaml
.\.venv\Scripts\python.exe -m minisoc.cli --action timeline --db $db --alert-id ALR-3b83241883d1cc98f0ae7f66897d007defaa426f397657e5726960dae34ece53 --context-minutes 10
```

Observed first-run count lines: `Inserted rows: 14`, `Alerts: 3`, `Newly persisted alerts: 3`, `Already existing alerts: 0`. The repeat returned `0`, `3`, `0`, `3` for those lines respectively. The script additionally ran `list`, `show`, `status`, `note`, `activity`, `export --format json` and `export --format csv` CLI actions and verified the saved outputs.

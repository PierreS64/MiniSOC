# IR-002 — Suspicious Account Creation and Privilege Changes

**Simulated lab investigation.** The XML represents invented Windows events. No account was created and no group was changed on this computer.

## 1. Executive summary
The fixture records creation of `WIN-ACC01\newhire` at 13:00 UTC and addition of the same target SID to local Administrators at 13:02 UTC. The actor SID and logon ID also match across those two records. This supports treating the records as related for investigation, while neither timing nor matching identity establishes authorization, intent or a confirmed persistence attempt. Disposition: **undetermined**.

## 2. Scope and provenance
Input: synthetic [`account_management.xml`](../samples/synthetic/account_management.xml), six events on `WIN-ACC01` from `2026-01-15T13:00:00Z` through `13:05:00Z`. A temporary V4 DB was created by the [demo script](../scripts/demo_day10.py). Retained synthetic outputs: [alert JSON](evidence-verified/IR-002/alerts.json), [CSV](evidence-verified/IR-002/alerts.csv), [selected alert timeline](evidence-verified/IR-002/timeline.json), [run summary](evidence-verified/IR-002/summary.json). No production asset or change ticket was consulted.

## 3. Trigger, alert IDs and entities
DET-003 matches each ID 4720 account creation. DET-004 matches each ID 4732 local security group addition; target group SID `S-1-5-32-544` is configured as sensitive and raises severity from medium to high. Two DET-003 and four DET-004 alerts were persisted. The two principal alerts are:

| Rule | Full persisted alert ID | Severity/status | Direct evidence |
| --- | --- | --- | --- |
| DET-003 | `ALR-22cb8eebb3c4ff6c721908219371e3521773b4390187421852a6884b627e333a` | medium/new | `windows:WIN-ACC01:Security`, `2001` |
| DET-004 | `ALR-833264e95953a7b7e829663bf9fdf40cd725d39b2717ab2df9203bf3215e9916` | high/in_progress | `windows:WIN-ACC01:Security`, `2003` |

The selected DET-004 alert has a `DEMO ONLY` investigation note and remains `undetermined`. The full export contains the other four alert IDs, including a separate high-severity group addition at record `2005`; these are not silently merged into the selected alert.

For `2001`, actor `WIN-ACC01\operator`, SID `S-1-5-21-100-200-300-500`, logon ID `0x123`; new account `WIN-ACC01\newhire`, SID `S-1-5-21-100-200-300-1001`. For `2003`, the same actor SID/logon ID added member SID `S-1-5-21-100-200-300-1001` to `Builtin\Administrators`, target group SID `S-1-5-32-544`. The member name is absent in `2003`; its association with `newhire` rests on the **matching SID** in `2001`, not a manufactured name.

## 4. Chronological timeline and evidence (UTC)
The timeline below was requested for selected DET-004/`2003` with ±4 minutes. Only `2003` is **direct evidence for that alert**. The other events are **same-host context**; `2001`, `2002`, `2004`, `2005`, and `2006` also have their own DET-003/004 alerts where applicable.

| UTC time | Role for selected alert | Event ID | Source + identifier | Observation |
| --- | --- | ---: | --- | --- |
| 2026-01-15T13:00:00Z | context | 4720 | `windows:WIN-ACC01:Security` + `2001` | `newhire` created; target SID ends `1001`; actor SID ends `500` |
| 2026-01-15T13:01:00Z | context | 4720 | `windows:WIN-ACC01:Security` + `2002` | `svc-build` created; actor and target SID unavailable |
| 2026-01-15T13:02:00Z | **evidence** | 4732 | `windows:WIN-ACC01:Security` + `2003` | Member SID ending `1001` added to Administrators SID `S-1-5-32-544` |
| 2026-01-15T13:03:00Z | context | 4732 | `windows:WIN-ACC01:Security` + `2004` | Same member SID added to Project Readers SID `S-1-5-32-545` |
| 2026-01-15T13:04:00Z | context | 4732 | `windows:WIN-ACC01:Security` + `2005` | Different member SID ending `1002` added to localized Administrators name; same sensitive group SID |
| 2026-01-15T13:05:00Z | context | 4732 | `windows:WIN-ACC01:Security` + `2006` | Unknown group SID and missing member SID; relationship to `newhire` unverified |

## 5. Methodology and observed facts
The script ran DET-003/004 with persistence, listed and inspected alerts, selected record `2003`, set `in_progress`, added a simulated note, reran the same input, retrieved activity/timeline and exported alerts. First run: **6 inserted events, 6 matched and 6 new alerts**. Repeat: **0 inserted, 6 matched, 0 new, 6 existing**. Selected status and two activity entries survived. V4 DB integrity was `ok`; foreign-key violations: 0. The `2003` evidence reference resolved to exactly one stored event.

**Observed:** `2001` and `2003` share host, actor SID/logon ID, and account/member SID; `2003` names a sensitive group SID. **Inference:** the same simulated administrative session may have created an account and added it to Administrators. This is a supported investigative link, not proof the account was used, that the actor intended persistence, or that the change was unauthorized. `2002` has no SID for linking; `2006` has no member SID. Do not equate account names alone with identity.

## 6. Alternatives, ATT&CK and assessment
Onboarding, an approved service account workflow, delegated provisioning or authorized maintenance could explain the events. Verify change tickets, approvals, account owner, directory/group membership history and actor session records. The rule snapshots map to [T1136 Create Account](https://attack.mitre.org/techniques/T1136/) and [T1098.007 Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/). ATT&CK mapping identifies possible behavior, not malicious intent.

DET-004/`2003` severity is **high** because the group SID is sensitive. Confidence in the SID relationship and event order is high within the synthetic fixture; confidence in authorization and malicious intent is **insufficient**. Operational priority cannot be fixed without asset and business context. Disposition is **undetermined**, with no confirmed incident.

## 7. Potential impact, response, limits and improvements
If unauthorized and usable, membership in Administrators could enable elevated access or persistence; the fixture does not show a login, privilege use or business impact. For a real case, preserve central and endpoint logs, confirm actual membership, query the account creation and group-change approval trail, verify actor identity/session and any later account use. Escalate promptly if the privileged addition lacks approval, the actor denies it, or the account is used unexpectedly. Removal/disablement of an account or group membership requires authorized incident procedures and evidence preservation; none was performed here.

The local XML fixture lacks change requests, account lifecycle history, identity-provider logs, asset criticality and independent corroboration. `2005` demonstrates localization-safe SID matching; `2006` demonstrates that an unknown SID is not automatically privileged. Improving cross-event correlation could make the `2001`/`2003` SID relationship explicit, but that was not implemented in Day 10.

## 8. Reproduction
From the MiniSOC root: `& .\.venv\Scripts\python.exe scripts\demo_day10.py --output-dir <new-export-directory>`. The script invokes the CLI with this XML and DET-003/004 on a disposable DB. It exports the actual alerts, selected timeline and summary without overwriting an existing report.

Equivalent underlying ingest and selected timeline commands:

```powershell
$env:PYTHONPATH = (Join-Path (Get-Location) 'src')
$db = Join-Path $env:TEMP ("ir002-" + [guid]::NewGuid().ToString("N") + ".db")
.\.venv\Scripts\python.exe -m minisoc.cli --input samples\synthetic\account_management.xml --db $db --persist-alerts --rule rules\det_003.yaml --rule rules\det_004.yaml
.\.venv\Scripts\python.exe -m minisoc.cli --action timeline --db $db --alert-id ALR-833264e95953a7b7e829663bf9fdf40cd725d39b2717ab2df9203bf3215e9916 --context-minutes 4
```

Observed first-run count lines: `Inserted rows: 6`, `Alerts: 6`, `Newly persisted alerts: 6`, `Already existing alerts: 0`. The repeat returned `0`, `6`, `0`, `6`. The script also used `list`, `show`, `status`, `note`, `activity` and JSON/CSV `export` actions and verified the saved outputs.

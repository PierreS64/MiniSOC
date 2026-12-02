# Public dataset provenance

## Splunk Attack Data: PurpleSharp remote password spray XML

| Field | Verified value |
| --- | --- |
| Dataset | `purplesharp_remote_spray_xml` / `windows-security.log` |
| Publisher | Splunk Attack Data; dataset author Mauricio Velazco |
| Scenario | PurpleSharp remote password spraying against one host using NTLM in `attack_range` |
| Original artifact | [windows-security.log](https://github.com/splunk/attack_data/blob/master/datasets/attack_techniques/T1110.003/purplesharp_remote_spray_xml/windows-security.log) ([direct LFS content](https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/attack_techniques/T1110.003/purplesharp_remote_spray_xml/windows-security.log)) |
| Dataset metadata | [purplesharp_remote_spray_xml.yml](https://github.com/splunk/attack_data/blob/master/datasets/attack_techniques/T1110.003/purplesharp_remote_spray_xml/purplesharp_remote_spray_xml.yml) |
| Source revision | Last artifact commit `1e3eb3a67c83c2f621b22b09c8f74dd2324d2130` |
| Repository license | [Apache License 2.0](https://github.com/splunk/attack_data/blob/master/LICENSE); retain attribution and license terms for redistribution |
| Acquisition date | 2026-12-02 (Asia/Bangkok) |
| Original format | 292,831-byte `XmlWinEventLog` text log containing 232 concatenated Windows Event XML fragments, some spanning lines; not EVTX and not a single well-formed XML document |
| Original SHA-256 | `92ab741ca691f9b7308cc684864bee0b0bff1bb1e01440c4ab874a3afa3f4307` (matches the Git LFS object ID) |

### Offline conversion and observed results

Only the single public log file was downloaded. The original and derived files were kept in a local temporary work directory outside the MiniSOC Git repository. No host log was used or uploaded.

`scripts/prepare_splunk_xml.py` safely wraps the fragments, parses them without DTD or entity processing, selects Event IDs 4624 and 4625, and serializes a new `<Events>` document. It does not invent or change event field values. XML namespace prefixes and formatting are reserialized; unrelated Event IDs are excluded. The resulting 126,408-byte file had SHA-256 `7e53153c43671f0906ea4ea47f3db50e3ce28ce944902311b1c4e86a318f619f`.

```powershell
$env:PYTHONPATH = (Join-Path (Get-Location) 'src')
.\.venv\Scripts\python.exe scripts\prepare_splunk_xml.py --input <downloaded-windows-security.log> --output <auth-events.xml>
.\.venv\Scripts\python.exe -m minisoc.cli --input <auth-events.xml> --db <temporary-db>
```

Observed original event counts: 232 total; Event ID 4624: 21; Event ID 4625: 50; Event ID 4634: 21; Event ID 4648: 50; Event ID 4672: 3; Event ID 4688: 36; Event ID 4719: 1; Event ID 4776: 50. The converted file contains 71 authentication events. MiniSOC parsed and normalized all 71, inserted 71 rows on the first import and zero on the second, and produced **zero DET-001 alerts** on both runs. The 50 failed logons belonged to 50 distinct `(host, user)` groups, so the default threshold of three was not met. This result does not imply that the password-spraying scenario was benign; DET-001's current grouping is not designed to detect one attempt per account.

The source is **publicly released lab telemetry**, not a synthetic MiniSOC fixture, a Microsoft documentation example, or production telemetry. The conversion is not native EVTX ingestion. MiniSOC discards sub-microsecond timestamp digits when importing Windows XML. Schema V2 retains relevant optional investigation context, including LogonType, status, domain, and provider; it does not retain original XML or acquisition provenance. No raw public dataset was committed to Git.

Day 6 reran both DET-001 and DET-002 against the unchanged converted XML using a fresh temporary database. The first import stored 71 events (50 failures, 21 successes); reimport stored zero new events. Both rules returned zero alerts on both runs. All 50 failures had distinct `(host, user)` keys, and no failure key overlapped a success key. Domain, source IP, logon type, and authentication package were non-null in all 71 normalized events; workstation name was non-null in 50. These are observed dataset properties, not reasons to weaken either rule or claim the scenario was benign.

Day 7 reran DET-001 through DET-004 on another fresh temporary database using the same converted XML. First import stored 71 events, repeat stored 0; all four rules returned 0 alerts on both runs. The file contains zero Event ID 4720 and zero Event ID 4732 records because the Day 4 converter deliberately selected only authentication events. Absence of DET-003/004 alerts is therefore absence of relevant telemetry in this dataset, not evidence that the new rules fail. No public account-management dataset was acquired during Day 7; synthetic account/group fixtures are labeled separately under `samples/synthetic/`.

Day 8 verified the same converted file SHA-256 as `7E53153C43671F0906EA4EA47F3DB50E3CE28CE944902311B1C4E86A318F619F`, then ran DET-001 through DET-005 on a new temporary database. The first import stored 71 events (50 ID4625, 21 ID4624), repeat stored 0, and all five rules returned 0 alerts on both runs. This auth-only conversion has no ID4720, ID4732, or ID1102, so it does not validate DET-003/004/005 against recorded public examples. The MiniSOC Day 8 XML fixtures are explicitly synthetic; no real Windows log was cleared or collected. No additional public dataset was acquired.

Day 10 reverified the converted file's SHA-256 above and repeated the unchanged five-rule pipeline with persistent alert storage on a fresh temporary V4 database. The first run inserted 71 events and generated 0 matches/0 new stored alerts; the identical repeat inserted 0 and again generated 0 matches/0 new stored alerts. The 50 failures occupied 50 distinct `(host,user)` groups, with no overlap between failure and success `(host,user)` keys. See the separate [password-spraying detection-gap analysis](../reports/detection-gap-password-spraying.md). No raw or converted public data was committed or modified.

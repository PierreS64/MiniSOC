# Detection gap — public password-spraying sample

## Provenance and scope
This analysis uses the public Splunk Attack Data `purplesharp_remote_spray_xml` lab telemetry, **not** a MiniSOC synthetic fixture or production log. [Source provenance](../samples/sources.md) records the [original artifact](https://github.com/splunk/attack_data/blob/master/datasets/attack_techniques/T1110.003/purplesharp_remote_spray_xml/windows-security.log), dataset author, Apache 2.0 repository license, acquisition date, original SHA-256 and conversion method. The original `XmlWinEventLog` text contains 232 XML fragments. The existing converter selected IDs 4624 and 4625 into a 71-event XML document outside Git. Its SHA-256 was reverified as `7E53153C43671F0906EA4EA47F3DB50E3CE28CE944902311B1C4E86A318F619F`. Neither raw nor converted public log is committed.

## Actual Day 10 run
Using a fresh temporary V4 DB, `--persist-alerts`, and unchanged DET-001 through DET-005 YAML files:

| Run | Imported events | 4625 failures | 4624 successes | Matched alerts | New persistent alerts | Existing alerts |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| First | 71 | 50 | 21 | 0 | 0 | 0 |
| Identical repeat | 0 | Stored: 50 | Stored: 21 | 0 | 0 | 0 |

Both CLI runs exited 0. The 50 failures occupied **50 distinct `(host,user)` groups**. No failed `(host,user)` group overlapped a successful `(host,user)` group. The normalized events retained domain, source IP, logon type and authentication package for all 71 records, per [source analysis](../samples/sources.md). This result is specific to the converted sample and current rules.

## Why the rules did not match

| Rule | Detection result and reason |
| --- | --- |
| DET-001 | Requires three ID 4625 failures for the same `(host,user)` within five minutes. Every failed user group in this sample has one failure, so no threshold is reached. |
| DET-002 | Requires at least three failures before a success within 300 seconds for an even stricter key: source, host, user, domain, source IP, logon type, workstation and authentication package. No failed `(host,user)` key overlaps a successful one; its prerequisite already fails. |
| DET-003/004/005 | The converted input includes only 4624 and 4625. It has no 4720, 4732 or 1102 telemetry, so these rules cannot be assessed against the selected dataset. |

This is a **detection logic gap** for low-frequency, many-account authentication attempts: per-account thresholds can miss one attempt per account. It is also a **telemetry coverage gap** for account creation, group changes and log clearing in this converted view. The **dataset/conversion limit** is that the converter deliberately dropped 161 other event fragments; it did not perform native EVTX ingestion or preserve original XML/provenance in SQLite. The observed zero-alert result is a possible **false negative** for password spraying, not proof the activity was benign or that every omitted event type was absent from the source environment.

## Candidate future improvement and safeguards
Consider DET-006 for [MITRE ATT&CK T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/): count distinct targeted users per source endpoint across a bounded window, require an appropriate minimum user diversity and failure pattern, and review success/lockout context. Validate source identity quality, NAT/shared IPs, scheduled jobs, approved tests, service accounts, clock normalization, missing source IPs and expected authentication volume before choosing thresholds. Test with authorized public/synthetic positive and negative examples. **DET-006 was not implemented in Day 10**; no existing thresholds or dataset records were changed to manufacture an alert.

## Reproduction
Use the converted XML whose checksum is above and a **new temporary** DB, with the five `rules/det_00N.yaml` files and `--persist-alerts`. Run the same command twice. The exact conversion command and public source reference are in [`samples/sources.md`](../samples/sources.md). Do not substitute `minisoc.db` or commit the public raw log. The [Day 10 index](README.md) gives a PowerShell command template.

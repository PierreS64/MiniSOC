# Investigation report template

> Classification: [simulated lab investigation / authorized public dataset / approved operational case]. Never present a lab hypothesis as a confirmed production incident. Replace every bracketed prompt; use **unknown** when evidence is unavailable.

## 1. Report ID and title
`[IR-NNN]` — `[title]`. Analyst attribution: `[only if verified]`.

## 2. Executive summary
`[Two or three sentences describing what was observed, what remains uncertain, and current disposition.]`

## 3. Investigation scope
`[Fixture or approved data source, time range in UTC, hosts, accounts, rules, and exclusions.]`

## 4. Data classification and provenance
`[Synthetic/public/operational classification, source path and provenance, collection/conversion method, checksum when relevant, database/export location, access limitations.]`

## 5. Detection trigger
`[Rule configuration, event types, threshold/correlation, and exact reason for this match.]`

## 6. Alert identifiers
`[Full alert IDs, rule IDs, status, related alerts, and whether links are proven or only hypotheses.]`

## 7. Affected entities
`[Host, account/domain, actor, target, group, SID, source IP; mark missing values explicitly.]`

## 8. Chronological event timeline (UTC)

| UTC time | Role for selected alert | Event ID | Source + event identifier | Observation |
| --- | --- | ---: | --- | --- |
| `[time]` | `evidence/context` | `[ID]` | `[source]` + `[identifier]` | `[observation]` |

## 9. Evidence table

| Evidence reference | Source field or export | Fact supported | Integrity/limit |
| --- | --- | --- | --- |
| `[source, identifier]` | `[path/field]` | `[fact]` | `[limit]` |

## 10. Investigation methodology
`[Reproducible ingestion, rules, persistence, list/show, timeline, identity resolution, triage, export, and checks performed.]`

## 11. Observed facts
`[Only facts directly supported by event records and CLI output.]`

## 12. Analysis and hypotheses
`[Conditional interpretations; state what evidence would confirm or refute each.]`

## 13. Alternative legitimate explanations
`[Authorized changes, user errors, maintenance, or other plausible causes; do not assume one is true.]`

## 14. MITRE ATT&CK mapping
`[Rule snapshot technique and link; mapping describes a possible behavior, not proof of adversary activity.]`

## 15. Severity and confidence assessment
`[Rule severity; separately assess confidence in event interpretation and in malicious intent. Assign operational priority only if asset/business context exists.]`

## 16. Disposition
`[undetermined / true_positive / false_positive / benign_positive, status, rationale, and whether an incident was declared.]`

## 17. Potential impact
`[Conditional impact only; do not invent production effects.]`

## 18. Recommended response actions
`[Evidence preservation, verification, escalation criteria, and actions requiring organizational approval. Record only actions actually executed.]`

## 19. Evidence limitations
`[Missing telemetry, source identity ambiguity, timestamp precision, retention, lack of provenance/authenticated analyst identity, and what cannot be concluded.]`

## 20. Lessons learned and detection improvements
`[Specific rule/data improvements; defer out-of-scope implementation.]`

## 21. Reproduction instructions
`[Exact project commands, fixture, rules, temporary DB, export path and expected counts. Link immutable-looking alert IDs only after verifying actual output; explain volatile creation timestamps.]`

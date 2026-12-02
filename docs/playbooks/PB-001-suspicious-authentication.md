# PB-001 — Suspicious authentication investigation

**Purpose and scope:** Guide authorized analysts investigating MiniSOC DET-001 (three 4625 failures per host/user in five minutes) and DET-002 (three strictly correlated 4625 failures before 4624 success within 300 seconds). This is a local lab playbook, not an organization-wide incident-response policy or NIST certification. Adapt authorization, retention and escalation contacts before operational use. Related simulated case: [IR-001](../../reports/IR-001-suspicious-authentication.md).

## Trigger and first triage
1. Record alert ID, rule/version fingerprint, severity, status, event time range and detection context. Confirm that the underlying source-scoped evidence pairs `(source,event_identifier)` exist in storage. Detection severity is a starting signal; asset criticality and business impact determine operational priority.
2. Distinguish DET-001 threshold from DET-002 sequence. For DET-002, verify that each failure precedes the success, all key fields match, and the difference between first relevant failure and success is within 300 seconds. A success after failures is **not** itself proof of account compromise.
3. Move the alert to `in_progress` and add a factual note only after starting review. Keep disposition `undetermined` until evidence supports another value. Repeated ingestion must not reset triage.

## Evidence collection and account/host verification
1. Export the alert as JSON and an investigation timeline; record export location, creation time, input provenance, checksums if preserving a case package, and who accessed it through an approved case system. CSV is for review convenience; JSON preserves nested values exactly.
2. Verify host identity and account/domain from independent authorized inventory or directory records. Check source IP and workstation name without assuming either uniquely identifies an actor; record NAT, proxy and missing-field limits. Confirm logon type, authentication package, failure status/substatus, MFA and session details **when available**. Do not fill missing fields with guesses.
3. Obtain approved original Windows/identity-provider, VPN, endpoint and central-collector logs around the window. Preserve source/time zone and acquisition method. Use read-only collection where practical; avoid changing security settings or clearing logs.
4. Build a UTC timeline. Mark direct rule evidence separately from nearby context; investigate other hosts or accounts only when an identity/source link supports doing so. Check follow-on sessions, privilege use and account changes if available. Temporal adjacency alone is not causal proof.

## Classification and escalation decision points
| Finding | Next step |
| --- | --- |
| User confirms typo or approved password reset; independent records agree | Document evidence and consider `benign_positive`. |
| Rule fired on malformed or misattributed data | Document parser/rule issue and consider `false_positive`. |
| Unauthorized attempt is supported but impact/use is still unknown | Consider `true_positive` for the suspicious behavior; assess incident classification separately. |
| Evidence is incomplete or conflicting | Keep `undetermined`, request specific telemetry, and set follow-up ownership. |

Escalate according to organizational procedure if the account owner denies the session, the source or location is anomalous, there are multiple affected accounts, successful access is followed by suspicious activity, privileged credentials are involved, or independent logs show broader activity. Record which criterion was met. Do not automatically declare an incident from an ATT&CK mapping.

## Containment, recovery and closure
If escalation is warranted, propose credential reset, session revocation, access restriction, endpoint investigation or temporary isolation to the authorized incident lead. **Obtain approval before disabling accounts, blocking IPs, isolating hosts or changing controls.** Preserve evidence first and consider business disruption and attacker awareness. Recovery may involve verified credential rotation, access restoration, owner notification, monitoring for recurrence and control review under the same approval process.

Close only when disposition is supported, an explanation note is recorded, evidence links and timeline are retained, outstanding gaps or escalation ownership are documented, and the organizational case record is updated. MiniSOC requires a non-`undetermined` disposition and justification note for `closed`; a local alert closure is not proof that an incident was resolved.

## Documentation and reference
Record the alert ID, event pairs, UTC window, rule configuration, facts versus hypotheses, legitimate alternatives, reviewer decisions, approvals, requested telemetry and actual actions. Follow the reusable [report template](../../reports/investigation-report-template.md). [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) provides incident-response recommendations in a broader cybersecurity-risk-management context; this playbook implements only a small lab investigation workflow.

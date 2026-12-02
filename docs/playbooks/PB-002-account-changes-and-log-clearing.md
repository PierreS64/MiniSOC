# PB-002 — Account changes and Security audit log clearing

**Purpose and scope:** Guide authorized review of DET-003 (4720 account creation), DET-004 (4732 security-enabled local group addition), and DET-005 (1102 Security audit-log clearing). Related simulated cases: [IR-002](../../reports/IR-002-account-privilege-changes.md) and [IR-003](../../reports/IR-003-security-audit-log-clearing.md). This is a lab playbook, not a complete organizational response plan or NIST certification.

## Shared first steps
1. Capture alert ID, source-scoped evidence, UTC occurrence time, rule/config fingerprint, severity and persisted status. Open the alert and distinguish direct evidence from same-host timeline context. Preserve original fields and missing values; do not invent actor or target identities.
2. Move to `in_progress` when review begins. Record factual notes, evidence provenance, an approved case reference and any change ticket **only when verified**. Determine asset owner, business context and authorized analyst/incident lead through organizational procedures. MiniSOC itself does not authenticate the analyst.
3. Seek approved independent sources: original event logs or central collector, directory/group state and audit history, change-management records, account/session telemetry and endpoint telemetry. Preserve exports and access history. Obtain approval before broadening collection to restricted logs.

## Branch A — new account (DET-003 / 4720)
1. Verify target user, domain and target SID; confirm actor username, SID, domain and logon ID if present. A missing actor or target SID stays **unknown**.
2. Compare account creation time and SID with authorized provisioning records, directory creation metadata, sponsor/owner, account type and subsequent logons. Determine whether the account was expected, enabled and used; the 4720 record alone does not answer these questions.
3. If looking for a later group addition, require a matching target/member SID or other independent identity evidence. A similar name or nearby timestamp is insufficient.

## Branch B — security group addition (DET-004 / 4732)
1. Verify actor and member identities separately. Record target group name **and SID**. Use the SID to recognize configured sensitive groups even when display names are localized. If target SID is absent or unknown, do not automatically classify the group as privileged.
2. Confirm the membership change in an independent directory/local-group snapshot and change ticket. Review prior/follow-on memberships and any use of newly granted access. Check whether the member SID matches a newly created account SID before associating alerts.
3. Escalate if a sensitive-group addition lacks approval, identities conflict, actor denies the change, or follow-on privileged use is suspicious. Preserve evidence before any reversal. Removal of membership, account disablement and session revocation **require authorization** under the incident/change process.

## Branch C — Security audit log clearing (DET-005 / 1102)
1. Verify ID 1102 **and** exact `Microsoft-Windows-Eventlog` provider and `Security` channel. Record host, actor user/SID/domain/logon ID; missing fields remain missing. Contextual same-host events with a different provider/channel are not DET-005 evidence.
2. Check approved maintenance/retention/rebuild records. Seek independent central collector receipts, log-forwarder health, backup/retention evidence, system-management records and authorized account/session activity. Determine whether a genuine gap exists without clearing logs to reproduce the alert.
3. Escalate when the change is denied or unapproved, independent sources show lost coverage, or suspicious adjacent actions are corroborated. Log clearing alone does not prove malicious intent. Any containment, privilege change, forensic acquisition or recovery step requires the appropriate approval and evidence-preservation plan.

## Disposition, escalation, closure and recovery
Classify `true_positive` only when evidence supports the suspicious behavior; `false_positive` when the detection or data is wrong; `benign_positive` when the event occurred but was authorized/expected; otherwise keep `undetermined`. These labels do **not** automatically declare incidents. Distinguish technical severity from priority and confidence. Refer confirmed or likely unauthorized privileged changes and monitoring impairment to the authorized incident lead according to local thresholds.

Before closing: document evidence pairs, UTC timeline, actor/target verification, legitimate alternatives, independent corroboration, ATT&CK mapping as a hypothesis, disposition rationale, all approvals and actual actions, remaining gaps and follow-up owner. MiniSOC requires a supported disposition plus a nonempty closure note. Recovery may include restoring approved group state, account lifecycle controls, log forwarding/retention and monitoring, subject to authorization; do not claim these steps were executed in the synthetic cases.

## Reference
[NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) discusses integrating incident response into risk management. This playbook covers selected triage and evidence tasks only. Use the [report template](../../reports/investigation-report-template.md) for case documentation.

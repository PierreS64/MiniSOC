# MiniSOC v2 architecture

**Scope:** offline security log analysis and alert triage on a Windows host.

```text
Windows EVTX / PowerShell JSON / CSV / public or synthetic Linux samples
  -> input adapter -> normalized event -> SQLite (deduplicated)
  -> detection rules -> alert output -> analyst triage/report
```

The first milestone uses one synthetic JSON fixture and one failed-login rule implemented in Python. YAML rules, PowerShell EVTX ingestion, and public datasets follow after the end-to-end path works.

## Proposed repository layout

```text
MiniSOC/
  README.md
  architecture.md
  requirements.txt
  src/minisoc/
    cli.py
    parsers.py
    normalize.py
    storage.py
    detection.py
    reporting.py
  rules/  # later YAML milestone
  samples/
    synthetic/
    sources.md
  tests/
  playbooks/
  incident-reports/
```

Only this architecture document exists now; the layout above is a proposal, not a claim that code or evidence has been produced.

## Event and alert contracts

A normalized event should retain `event_id`, UTC `timestamp`, `host`, optional `user` and `source_ip`, `provider`, `source_record_id`, and `source_file`. Preserve the original record separately or its hash for traceability. Define a stable deduplication key from source identity and record identity. An alert should name the rule, time window, matching event IDs, reason, and evidence references. Missing optional values must remain missing rather than fabricated.

Start with a failed-login threshold by account or source IP within an explicit time window. State how absent source IPs, duplicate events, ordering, and the exact boundary time are handled. Treat an alert as a lead for triage, not proof of an attack.

The old Wazuh dashboard, agent enrollment, VMware network, Linux endpoints, and real-time monitoring criteria are deprecated. The current audit found no ISO or VM directory in this workspace. Five approved installer files were moved to the Recycle Bin; Burp and Sysmon installers remain.

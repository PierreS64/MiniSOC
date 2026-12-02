# MiniSOC project overview

**Purpose.** MiniSOC is a local learning and portfolio toolkit for Windows security event analysis. It demonstrates a complete path from offline input to traceable alert and human investigation. It is not deployed in a production SOC.

**Inputs and stack.** Python 3.12 reads JSON, CSV, and documented Windows Event XML. `defusedxml` protects XML parsing; PyYAML loads validated detection configuration; SQLite V4 stores events, alerts, evidence, and activity. pytest and coverage.py verify behavior. Installation uses `pyproject.toml` and a bundled `minisoc` command.

**Core functions.** Format parsers produce raw event dictionaries; `normalize_event` validates and converts timestamps; storage inserts events with source-scoped identity and explicit migrations. DET-001 uses a per-group sliding time window. DET-002 correlates failed logons with a later success under exact identity fields. DET-003–005 emit one alert per qualifying account, group, or log-clearing event. Persistent alert fingerprints suppress exact duplicates. The CLI supports filters, status, disposition, notes, evidence timeline, and new-file exports.

**Evidence.** The five-rule synthetic fixture produces five matches from seven events. Three simulated investigation reports link alerts to verified synthetic evidence; two playbooks guide human review. The separate converted Splunk lab sample yields zero alerts for 71 authentication events. Its 50 failed logons span 50 host/user groups, exposing a password-spraying blind spot. [Detection coverage](detection-coverage.md) and [dataset provenance](../samples/sources.md) record the distinction.

**Tradeoffs.** Source-scoped record IDs can collide after log reuse; DET-002 chooses one success per exact identity per run. Triage history is local and unauthenticated. There is no live collection, EVTX reader, DET-006, incident consolidation, or automated response. The [release QA record](release-qa.md) states measured test and audit results. The [demo guide](demo-guide.md) gives a five-minute presentation path.

**Authorship.** This project was developed with AI assistance and reviewed through local tests and CLI runs. Detection mappings and SOC conclusions require human interpretation.

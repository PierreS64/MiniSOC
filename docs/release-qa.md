# MiniSOC 1.0.0 local release QA — 2026-12-02

This record describes observed local checks on Python 3.12.10. Test data and databases were disposable; the retained `minisoc.db` was not opened for write. Exit codes were zero unless stated otherwise. The technical release is local; no hosted CI or public publication has run.

## Installation, package and dependencies

- A fresh temporary virtual environment outside the repository installed `pip install -e ".[dev]"`. From outside the repository and without `PYTHONPATH`, `minisoc.exe --help`, `python -m minisoc.cli --help`, imports, bundled rule loading, and a five-rule ingest worked.
- `pip wheel --no-deps .` built `minisoc_offline-1.0.0-py3-none-any.whl`. A second fresh temporary environment installed the final wheel, PyYAML, defusedxml, pytest and coverage. Its console entry point and packaged rules worked from outside the repository. No dependency was installed globally or in the retained project `.venv` for these release checks.
- Runtime dependencies: PyYAML 6.0.4 and defusedxml 0.7.1. Development extras: pytest 9.2.0 and coverage.py 7.18.0 (resolved within `>=7.17,<8`). Build isolation uses setuptools and wheel. Other installed packages are transitive test/build tooling, not direct MiniSOC runtime imports. `pip check` exited 0 in both clean environments.
- `pip-audit` 2.10.1 audited the **installed final wheel environment**, including runtime and development packages. The virtualenv seed `pip 25.0.1` initially produced known advisories; it was updated **only in that disposable environment** to 26.3. The final audit returned exit 0, “No known vulnerabilities found.” The tool checks published dependency advisories, not MiniSOC source code, and cannot establish absence of vulnerabilities. No source or log data was submitted to an external analysis service.

## Tests and coverage

The pre-change regression baseline was **219 passed, 0 failed, 0 skipped**. After packaging and targeted validation tests, the fresh editable environment ran **232 passed, 0 failed, 0 skipped** under coverage. The clean final-wheel environment ran **232 passed, 0 failed, 0 skipped** without `PYTHONPATH`; `pip check` exited 0.

Measured with `coverage run -m pytest -q` and branch mode on the editable install:

| Module | Covered / statements | Line coverage | Covered / branches | Branch coverage |
| --- | ---: | ---: | ---: | ---: |
| `alerts.py` | 235 / 258 | 91.09% | 75 / 92 | 81.52% |
| `cli.py` | 84 / 91 | 92.31% | 35 / 42 | 83.33% |
| `detection.py` | 107 / 113 | 94.69% | 58 / 64 | 90.63% |
| `normalize.py` | 47 / 53 | 88.68% | 30 / 34 | 88.24% |
| `parsers.py` | 170 / 175 | 97.14% | 75 / 78 | 96.15% |
| `rules.py` | 228 / 241 | 94.61% | 110 / 120 | 91.67% |
| `storage.py` | 146 / 158 | 92.41% | 34 / 44 | 77.27% |
| **Total** | **1017 / 1089** | **93.39%** | **417 / 474** | **87.97%** |

Important untested branches include some invalid CLI option combinations and exception paths, unusual alert/triage validation failures, and rare storage rollback/migration outcomes. Existing tests cover the main parser validation, malicious XML, rule validation, detection boundaries, migrations, event conflicts, alert fingerprints, triage, evidence, and export safety. Coverage is a measure of exercised code, not proof of correctness.

## Source security review

| Area | Reviewed outcome |
| --- | --- |
| SQL and transaction behavior | SQL values use bound parameters; migrations are explicit, and integrity/foreign-key checks pass on temporary V4 databases. Event conflicts and alert persistence are tested. |
| YAML | Safe loader, rule schema, duplicate-key rejection (including nested mappings), and 100 KB rule file cap. |
| XML and input validation | `defusedxml` rejects DTD/entity content. JSON/CSV/XML enforce 5 MB and 10,000 event limits; JSON/CSV now reject duplicate object/header fields. |
| Files and output | Export uses exclusive create, rejecting overwrite. CSV prefixes spreadsheet-formula cells. CLI input/database paths are local user-provided paths, so the operator controls their destination. |
| Evidence and disclosure | Alert evidence references source-scoped event identities with foreign keys. No retained DB, private host log, credential, public raw/converted dataset, or generated build artifact is tracked. |

Remaining design limits: detection reads all stored events into memory; the 5 MB cap applies per ingest file, not total DB growth. Local triage activity lacks authenticated identity and tamper protection. Event identity can change after log clearing or hostname changes. The program is intended for trusted local operation and is not a multi-user service.

## End-to-end acceptance on the installed final wheel

The CLI and demo ran from a temporary directory, with no `PYTHONPATH`, on a fresh temporary database. The synthetic `mvp_day8.xml` first pass inserted **7** rows and produced **5** matches/**5** new stored alerts; second and third passes inserted **0**, matched **5**, and stored **0** new/**5** existing. Five alerts listed, three filtered `high`. The selected DET-005 alert showed one direct evidence reference; changing status to `in_progress` and adding one demo note produced two activity entries. A ±2-minute timeline had three rows. JSON and CSV exports each contained five alerts. Rerunning detection preserved status/activity. SQLite `integrity_check=ok` and `foreign_key_check=[]`.

All three `scripts/demo_day10.py` synthetic cases exited 0 from the wheel environment: IR-001 imported 14 and stored 3 alerts, IR-002 imported 6 and stored 6, IR-003 imported 5 and stored 3. Each repeat imported 0/new 0, retained triage state, verified direct evidence against timelines, and passed integrity/foreign-key checks.

The separately acquired and converted Splunk authentication sample matched the documented SHA-256 `7E53153C43671F0906EA4EA47F3DB50E3CE28CE944902311B1C4E86A318F619F`. A fresh V4 DB imported **71** rows (21 ID 4624, 50 ID 4625); repeat imported **0**. DET-001–005 matched **0** on both passes; persistent alert count was **0**. This is a recorded lab dataset coverage gap, not a synthetic positive test or proof of benign activity. See [provenance](../samples/sources.md) and [gap analysis](../reports/detection-gap-password-spraying.md).

## Repository and publication

The retained `minisoc.db` SHA-256 before and after development was `22A204E1165F8743ADB128FCD1D5AF1AD3C1E5C5A7FE8E11D96798A13130AD9B`. Git tracked-path and history-name checks found no database, environment, key, personal Windows log, or public dataset blob. A machine-specific path in the report index was removed. No Git remote is configured. Historical commits contain the owner's configured name/email; history was not rewritten. Before any public push, the owner must decide whether historical email exposure is acceptable and select a MiniSOC source license. Check [release readiness](day11-release-readiness.md) for the publication checklist.

# Day 11 release-readiness backlog

**Planning only.** Day 10 does not implement these items. Prioritize after reviewing the three simulated investigations and public detection gap.

| Task | Concrete acceptance check |
| --- | --- |
| Python packaging and editable install | Add a minimal package configuration and verify `pip install -e .` in a **fresh** isolated project environment. |
| Remove manual `PYTHONPATH` | Run CLI and tests from a clean shell after installation without setting `PYTHONPATH`. |
| Actual test coverage review | Measure branch/line coverage if an approved tool is available; inspect untested parser, migration, rule and triage branches before adding meaningful tests. Do not pursue a test count alone. |
| Dependency declarations | Audit direct versus transitive packages, version constraints, license/provenance and `pip check`; keep standard-library-only modules unlisted. |
| Fresh environment verification | Recreate an isolated environment outside protected retained `.venv`, install declared dependencies, run tests and demos, and record exact versions/commands. Obtain approval before installing system applications. |
| Documentation organization | Ensure README, architecture, report index, playbooks, Study Guides and dataset provenance have consistent links and status wording. |
| Final README and demo | Provide a short clean-shell quickstart, safe temporary DB example, Day 10 report index, expected counts and troubleshooting notes. |
| Git metadata privacy | Review committed author/email, remotes, file history and generated artifacts before any public publishing decision; do not rewrite history without explicit authorization. |
| License and dataset attribution | Select an appropriate project license; retain Splunk Attack Data attribution/license terms and avoid redistributing raw logs without review. |
| Final release checklist | Verify clean tests, `pip check`, file scan, safe ignore rules, original DB checksum, docs links and a reproducible demo. Publishing or pushing requires separate user authorization. |

Known product limits remain: no DET-006 password-spray rule, native EVTX reader, live Security-log collector, authenticated multi-user triage, incident-level consolidation or automated response.

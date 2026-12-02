# Changelog

## 1.0.0 — 2026-12-02 (local technical release)

- Package the existing offline MiniSOC pipeline for Python 3.12 with a console entry point and bundled DET-001–005 rule files.
- Preserve `python -m minisoc.cli` and support installed use without manual `PYTHONPATH`.
- Harden JSON/CSV input size, event count, and duplicate field validation; reject duplicate YAML keys.
- Verify clean editable and wheel installations, synthetic investigation workflows, public dataset regression, dependency audit, and actual line/branch coverage.
- Add portfolio README, five-minute demo, project overview, and release QA documentation.

The five detection rules, SQLite V4 schema, and prior investigation workflows remain the MVP scope. The tag is local; public publication and source-license selection are pending.

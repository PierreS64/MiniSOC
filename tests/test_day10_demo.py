"""End-to-end regression for the reproducible synthetic investigations."""

import csv
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
REPORTS = {
    "IR-001": ("IR-001-suspicious-authentication.md", 14, 3, 4),
    "IR-002": ("IR-002-account-privilege-changes.md", 6, 6, 1),
    "IR-003": ("IR-003-security-audit-log-clearing.md", 5, 3, 1),
}


def test_day10_demo_exports_resolve_evidence_and_preserve_triage(tmp_path):
    export_dir = tmp_path / "exports"
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "demo_day10.py"),
         "--output-dir", str(export_dir)],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    summaries = [json.loads(line) for line in result.stdout.splitlines()]
    assert {row["case_id"] for row in summaries} == set(REPORTS)
    for summary in summaries:
        case_id = summary["case_id"]
        report_name, expected_events, expected_alerts, expected_evidence = REPORTS[case_id]
        assert summary["classification"].startswith("simulated lab")
        assert summary["first_run"]["inserted_events"] == expected_events
        assert summary["first_run"]["new_alerts"] == expected_alerts
        assert summary["repeat_run"]["inserted_events"] == 0
        assert summary["repeat_run"]["new_alerts"] == 0
        assert summary["repeat_run"]["existing_alerts"] == expected_alerts
        assert summary["selected_status_after_repeat"] == "in_progress"
        assert summary["activity_count_after_repeat"] == 2
        assert summary["timeline_evidence_rows"] == expected_evidence
        assert summary["integrity_check"] == "ok"
        assert summary["foreign_key_violations"] == 0

        case_dir = export_dir / case_id
        alerts = json.loads((case_dir / "alerts.json").read_text(encoding="utf-8"))
        timeline = json.loads((case_dir / "timeline.json").read_text(encoding="utf-8"))
        saved_summary = json.loads((case_dir / "summary.json").read_text(encoding="utf-8"))
        with (case_dir / "alerts.csv").open(encoding="utf-8", newline="") as file:
            csv_rows = list(csv.DictReader(file))
        assert len(alerts) == len(csv_rows) == expected_alerts
        assert saved_summary == summary
        selected = next(a for a in alerts if a["alert_id"] == summary["selected_alert_id"])
        assert selected["status"] == "in_progress"
        assert len(selected["activity"]) == 2
        refs = {(ref["source"], ref["event_identifier"])
                for ref in selected["evidence"]}
        rows = {(row["source"], row["event_identifier"])
                for row in timeline if row["role"] == "evidence"}
        assert refs == rows
        assert summary["selected_alert_id"] in (
            ROOT / "reports" / report_name).read_text(encoding="utf-8")

"""Reproduce three synthetic investigations without touching the retained DB."""

import argparse
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = (
    ("IR-001", "samples/synthetic/auth_correlation.json", ("DET-001", "DET-002"),
     "DET-002", "day6-004", 10),
    ("IR-002", "samples/synthetic/account_management.xml", ("DET-003", "DET-004"),
     "DET-004", "2003", 4),
    ("IR-003", "samples/synthetic/audit_log_cleared.xml", ("DET-005",),
     "DET-005", "4001", 4),
)
COUNT_LABELS = {
    "Inserted rows": "inserted_events",
    "Alerts": "matched_alerts",
    "Newly persisted alerts": "new_alerts",
    "Already existing alerts": "existing_alerts",
}


def run_cli(*arguments):
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(ROOT / "src")
    environment["PYTHONIOENCODING"] = "utf-8"
    command = [sys.executable, "-m", "minisoc.cli", *map(str, arguments)]
    result = subprocess.run(command, cwd=ROOT, env=environment, text=True,
                            capture_output=True, check=False, encoding="utf-8")
    if result.returncode:
        raise RuntimeError(f"CLI exit {result.returncode}: {result.stderr}")
    return result.stdout


def counts(output):
    result = {}
    for label, key in COUNT_LABELS.items():
        match = re.search(rf"^{re.escape(label)}: (\d+)$", output, re.MULTILINE)
        if match is None:
            raise ValueError(f"Missing CLI count: {label}")
        result[key] = int(match.group(1))
    return result


def write_json(path, data):
    with path.open("x", encoding="utf-8") as file:
        json.dump(data, file, ensure_ascii=False, indent=2)
        file.write("\n")


def investigate(case_id, fixture, rule_ids, selected_rule, selected_event, minutes,
                output_directory, database):
    rule_args = [value for rule_id in rule_ids
                 for value in ("--rule", ROOT / "rules" / f"{rule_id.lower().replace('-', '_')}.yaml")]
    ingest_args = ("--input", ROOT / fixture, "--db", database,
                   "--persist-alerts", *rule_args)
    first = counts(run_cli(*ingest_args))
    alerts = json.loads(run_cli("--action", "list", "--db", database))
    selected = [alert for alert in alerts if alert["rule_id"] == selected_rule
                and any(ref["event_identifier"] == selected_event
                        for ref in alert["evidence"])]
    if len(selected) != 1:
        raise AssertionError(f"{case_id}: expected exactly one selected alert")
    alert_id = selected[0]["alert_id"]
    details = json.loads(run_cli("--action", "show", "--db", database,
                                 "--alert-id", alert_id))
    run_cli("--action", "status", "--db", database, "--alert-id", alert_id,
            "--set-status", "in_progress")
    run_cli("--action", "note", "--db", database, "--alert-id", alert_id,
            "--note", f"DEMO ONLY: reviewing synthetic investigation {case_id}")
    second = counts(run_cli(*ingest_args))
    after = json.loads(run_cli("--action", "show", "--db", database,
                               "--alert-id", alert_id))
    activity = json.loads(run_cli("--action", "activity", "--db", database,
                                  "--alert-id", alert_id))
    if after["status"] != "in_progress" or len(activity) != 2:
        raise AssertionError(f"{case_id}: triage state was not preserved")
    timeline = json.loads(run_cli("--action", "timeline", "--db", database,
                                  "--alert-id", alert_id, "--context-minutes", minutes))
    evidence = {(item["source"], item["event_identifier"])
                for item in details["evidence"]}
    resolved = {(row["source"], row["event_identifier"])
                for row in timeline if row["role"] == "evidence"}
    if evidence != resolved:
        raise AssertionError(f"{case_id}: timeline evidence mismatch")
    case_directory = output_directory / case_id
    case_directory.mkdir(parents=True, exist_ok=True)
    alerts_json = case_directory / "alerts.json"
    alerts_csv = case_directory / "alerts.csv"
    run_cli("--action", "export", "--db", database, "--format", "json",
            "--output", alerts_json)
    run_cli("--action", "export", "--db", database, "--format", "csv",
            "--output", alerts_csv)
    write_json(case_directory / "timeline.json", timeline)
    connection = sqlite3.connect(database)
    try:
        stored_count = connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
        foreign_keys = connection.execute("PRAGMA foreign_key_check").fetchall()
        version = connection.execute("PRAGMA user_version").fetchone()[0]
    finally:
        connection.close()
    if stored_count != len(alerts) or integrity != "ok" or foreign_keys or version != 4:
        raise AssertionError(f"{case_id}: database verification failed")
    summary = {
        "classification": "simulated lab investigation; synthetic fixture only",
        "case_id": case_id,
        "fixture": fixture,
        "rules": list(rule_ids),
        "first_run": first,
        "repeat_run": second,
        "stored_alerts": stored_count,
        "selected_alert_id": alert_id,
        "selected_rule": selected_rule,
        "selected_evidence": [
            {"source": item["source"], "event_identifier": item["event_identifier"]}
            for item in details["evidence"]
        ],
        "selected_status_after_repeat": after["status"],
        "activity_count_after_repeat": len(activity),
        "timeline_rows": len(timeline),
        "timeline_evidence_rows": sum(row["role"] == "evidence" for row in timeline),
        "database_version": version,
        "integrity_check": integrity,
        "foreign_key_violations": len(foreign_keys),
    }
    write_json(case_directory / "summary.json", summary)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True,
                        help="New directory for synthetic JSON/CSV evidence exports")
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="minisoc-day10-") as temp:
        for case_id, fixture, rules, rule, event, minutes in SCENARIOS:
            db_path = Path(temp) / f"{case_id}.db"
            result = investigate(case_id, fixture, rules, rule, event, minutes,
                                 args.output_dir, db_path)
            print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()

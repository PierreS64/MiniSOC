"""Day 9 persistent alert identity, triage, migration, timeline and CLI."""

import csv
from copy import deepcopy
from dataclasses import replace
import json
import sqlite3
import sys
from pathlib import Path

import pytest
import yaml

import minisoc.storage as storage
from minisoc.alerts import (
    add_note, alert_fingerprint, change_status, effective_rule_config,
    export_alerts, get_alert, get_timeline, list_alerts, persist_alerts,
    rule_config_fingerprint, set_disposition,
)
from minisoc.cli import main
from minisoc.detection import detect_events
from minisoc.normalize import normalize_event
from minisoc.parsers import load_xml_events
from minisoc.rules import load_rule


ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "samples" / "synthetic" / "mvp_day8.xml"
RULES = [ROOT / "rules" / f"det_{number:03}.yaml" for number in range(1, 6)]


def prepared(tmp_path):
    db = tmp_path / "alerts.db"
    rows = [normalize_event(row) for row in load_xml_events(SAMPLE)]
    rules = [load_rule(path) for path in RULES]
    storage.init_db(db)
    assert storage.insert_events(db, rows) == 7
    alerts = detect_events(storage.fetch_events(db), rules)
    assert len(alerts) == 5
    return db, rows, rules, alerts


def test_fingerprint_is_order_and_format_independent(tmp_path):
    _, _, rules, alerts = prepared(tmp_path)
    first = alerts[0]
    reordered = deepcopy(first)
    reordered["evidence"].reverse()
    reordered["event_identifiers"].reverse()
    assert alert_fingerprint(first, rules[0]) == alert_fingerprint(reordered, rules[0])
    alternate_yaml = tmp_path / "alternate.yaml"
    config = yaml.safe_load(RULES[0].read_text(encoding="utf-8"))
    alternate_yaml.write_text(yaml.safe_dump(config, sort_keys=True), encoding="utf-8")
    assert rule_config_fingerprint(load_rule(RULES[0])) == rule_config_fingerprint(
        load_rule(alternate_yaml)
    )
    assert alert_fingerprint(first, rules[0]) != alert_fingerprint(
        first, replace(rules[0], threshold=4)
    )
    extra = deepcopy(first)
    extra["evidence"].append({
        "source": first["evidence"][0]["source"],
        "event_identifier": "5004", "timestamp": "2026-01-15T16:03:00Z",
    })
    assert alert_fingerprint(first, rules[0]) != alert_fingerprint(extra, rules[0])
    assert "attack_metadata" not in effective_rule_config(rules[0])


def test_distinct_rule_ids_with_same_evidence_have_distinct_fingerprints(tmp_path):
    _, _, rules, alerts = prepared(tmp_path)
    a = deepcopy(alerts[2])
    b = deepcopy(alerts[4])
    b["evidence"] = a["evidence"]
    assert alert_fingerprint(a, rules[2]) != alert_fingerprint(b, rules[4])


def test_persistence_dedup_and_snapshot_metadata(tmp_path):
    db, _, rules, alerts = prepared(tmp_path)
    assert persist_alerts(db, alerts, rules) == {"matched": 5, "new": 5, "existing": 0}
    assert persist_alerts(db, list(reversed(alerts)), rules) == {
        "matched": 5, "new": 0, "existing": 5,
    }
    rows = list_alerts(db)
    assert len(rows) == 5
    assert all(row["status"] == "new" and row["disposition"] == "undetermined"
               for row in rows)
    assert all(row["alert_fingerprint"] == row["alert_id"].removeprefix("ALR-")
               for row in rows)
    alert5 = next(row for row in rows if row["rule_id"] == "DET-005")
    assert alert5["mitre_attack"]["metadata"][0]["technique_id"] == "T1685.005"
    assert alert5["evidence"][0]["source"] == "windows:WIN-MVP01:Security"
    assert alert5["evidence"][0]["event_identifier"] == "5007"
    assert len(list_alerts(db, severity="high")) == 3
    assert len(list_alerts(db, rule_id="DET-003")) == 1
    assert len(list_alerts(db, status="new", disposition="undetermined")) == 5
    with sqlite3.connect(db) as conn:
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert conn.execute("SELECT COUNT(*) FROM alert_evidence").fetchone()[0] == 10


def test_material_rule_change_creates_new_alert_but_metadata_only_change_does_not(tmp_path):
    db, _, rules, alerts = prepared(tmp_path)
    assert persist_alerts(db, [alerts[0]], rules)["new"] == 1
    original = list_alerts(db)[0]
    changed_rule = replace(rules[0], severity="high")
    changed_alert = {**alerts[0], "severity": "high"}
    changed_rules = [changed_rule, *rules[1:]]
    assert persist_alerts(db, [changed_alert], changed_rules)["new"] == 1
    assert len(list_alerts(db)) == 2
    metadata_only = deepcopy(alerts[0])
    metadata_only["attack_metadata"] = [{"technique_id": "T9999"}]
    assert persist_alerts(db, [metadata_only], rules)["existing"] == 1
    assert get_alert(db, original["alert_id"])["mitre_attack"]["metadata"][0][
        "technique_id"
    ] == "T1110"


def test_alert_and_evidence_transaction_rolls_back_on_missing_event(tmp_path):
    db, _, rules, alerts = prepared(tmp_path)
    broken = deepcopy(alerts[4])
    broken["evidence"]["event_identifier"] = "not-stored"
    with pytest.raises(sqlite3.IntegrityError):
        persist_alerts(db, [alerts[0], broken], rules)
    assert list_alerts(db) == []
    with sqlite3.connect(db) as conn:
        conn.execute("PRAGMA foreign_keys=ON")
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("""INSERT INTO alert_evidence
                (alert_id, ordinal, source, event_identifier, event_time)
                VALUES ('missing', 0, 'none', 'none', '2026-01-15T16:00:00Z')""")


def test_lifecycle_disposition_notes_and_reanalysis(tmp_path):
    db, _, rules, alerts = prepared(tmp_path)
    persist_alerts(db, alerts, rules)
    alert_id = next(row["alert_id"] for row in list_alerts(db)
                    if row["rule_id"] == "DET-005")
    change_status(db, alert_id, "in_progress")
    add_note(db, alert_id, "DEMO ONLY: checking maintenance change record")
    set_disposition(db, alert_id, "benign_positive", note="DEMO ONLY: approved work")
    change_status(db, alert_id, "escalated")
    with pytest.raises(ValueError, match="justification"):
        change_status(db, alert_id, "closed")
    closed = change_status(db, alert_id, "closed", note="DEMO ONLY: review completed")
    assert closed["status"] == "closed"
    assert closed["disposition"] == "benign_positive"
    with pytest.raises(ValueError, match="Reopen"):
        set_disposition(db, alert_id, "true_positive")
    change_status(db, alert_id, "in_progress", note="DEMO ONLY: reopened")
    assert persist_alerts(db, alerts, rules)["existing"] == 5
    final = get_alert(db, alert_id)
    assert final["status"] == "in_progress"
    assert final["disposition"] == "benign_positive"
    assert [activity["action"] for activity in final["activity"]] == [
        "status", "note", "disposition", "status", "status", "status",
    ]
    assert final["activity"][1]["note"].startswith("DEMO ONLY")


def test_invalid_transitions_and_close_require_disposition(tmp_path):
    db, _, rules, alerts = prepared(tmp_path)
    persist_alerts(db, alerts, rules)
    alert_id = list_alerts(db)[0]["alert_id"]
    with pytest.raises(ValueError, match="Invalid alert status"):
        change_status(db, alert_id, "done")
    with pytest.raises(ValueError, match="transition"):
        change_status(db, alert_id, "new")
    with pytest.raises(ValueError, match="disposition"):
        change_status(db, alert_id, "closed", note="reviewed")
    with pytest.raises(ValueError, match="disposition"):
        set_disposition(db, alert_id, "maybe")
    with pytest.raises(ValueError, match="non-empty"):
        add_note(db, alert_id, " ")
    assert get_alert(db, alert_id)["activity"] == []


def test_timeline_evidence_vs_context_and_ties(tmp_path):
    db, _, rules, alerts = prepared(tmp_path)
    extra = normalize_event({
        "timestamp": "2026-01-15T16:05:00Z", "event_id": 4625,
        "host": "WIN-MVP01", "user": "guest", "source": "synthetic-context",
        "event_identifier": "ctx-1",
    })
    other_host = {**extra, "host": "OTHER", "event_identifier": "ctx-2"}
    storage.insert_events(db, [extra, other_host])
    persist_alerts(db, alerts, rules)
    alert_id = next(row["alert_id"] for row in list_alerts(db)
                    if row["rule_id"] == "DET-005")
    evidence_only = get_timeline(db, alert_id)
    assert len(evidence_only) == 1
    assert evidence_only[0]["role"] == "evidence"
    nearby = get_timeline(db, alert_id, context_minutes=2)
    assert [row["event_identifier"] for row in nearby] == [
        "5005", "ctx-1", "5006", "5007",
    ]
    assert [row["role"] for row in nearby] == [
        "context", "context", "context", "evidence",
    ]
    assert nearby[-1]["event_id"] == 1102
    assert nearby[-1]["actor_user"] == "operator"
    with pytest.raises(ValueError, match="context_minutes"):
        get_timeline(db, alert_id, context_minutes=-1)


def test_json_and_csv_exports_preserve_evidence_and_escape_formulas(tmp_path):
    db, _, rules, alerts = prepared(tmp_path)
    formula_event = normalize_event({
        "timestamp": "2026-01-15T16:07:00Z", "event_id": 4720,
        "host": "WIN-MVP01", "user": "=2+2", "source": "synthetic-export",
        "event_identifier": "formula-1", "actor_user": "operator",
    })
    storage.insert_events(db, [formula_event])
    augmented = detect_events(storage.fetch_events(db), rules)
    assert persist_alerts(db, augmented, rules)["new"] == 6
    json_path = tmp_path / "alerts.json"
    csv_path = tmp_path / "alerts.csv"
    assert export_alerts(db, json_path, "json") == 6
    assert export_alerts(db, csv_path, "csv") == 6
    json_rows = json.loads(json_path.read_text(encoding="utf-8"))
    with csv_path.open(encoding="utf-8", newline="") as file:
        csv_rows = list(csv.DictReader(file))
    assert len(json_rows) == len(csv_rows) == 6
    assert next(row for row in json_rows if row["account"] == "=2+2")["account"] == "=2+2"
    assert next(row for row in csv_rows if row["account"] == "'=2+2")["account"] == "'=2+2"
    assert all(json.loads(row["evidence_json"]) for row in csv_rows)
    assert all("mitre_attack_json" in row and "activity_json" in row for row in csv_rows)
    with pytest.raises(FileExistsError):
        export_alerts(db, json_path, "json")


def _v3_database(path):
    with sqlite3.connect(path) as conn:
        conn.execute(storage.CREATE_EVENTS)
        conn.execute("""INSERT INTO events
            (timestamp, event_id, host, user, source, event_identifier)
            VALUES ('2026-01-15T10:00:00Z', 4625, 'PC-A', 'admin', 'v3', '1')""")
        conn.execute("PRAGMA user_version = 3")


def test_explicit_v3_to_v4_migration_and_rollback(tmp_path, monkeypatch):
    path = tmp_path / "v3.db"
    _v3_database(path)
    with pytest.raises(ValueError, match="explicit migration"):
        storage.init_db(path)
    original_create = storage._create_alert_tables

    def fail_after_tables(conn):
        original_create(conn)
        raise RuntimeError("simulated failure")

    monkeypatch.setattr(storage, "_create_alert_tables", fail_after_tables)
    with pytest.raises(RuntimeError, match="simulated"):
        storage.migrate_db(path)
    with sqlite3.connect(path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 3
        assert conn.execute("SELECT name FROM sqlite_master WHERE name='alerts'").fetchone() is None
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1
    monkeypatch.setattr(storage, "_create_alert_tables", original_create)
    assert storage.migrate_db(path) is True
    assert storage.migrate_db(path) is False
    assert storage.fetch_events(path)[0]["event_identifier"] == "1"
    with sqlite3.connect(path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 4
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []


def _cli(monkeypatch, capsys, *args):
    monkeypatch.setattr(sys, "argv", ["minisoc", *map(str, args)])
    main()
    return capsys.readouterr().out


def test_cli_ingest_list_triage_timeline_and_export(tmp_path, monkeypatch, capsys):
    db = tmp_path / "cli.db"
    command = ["--input", SAMPLE, "--db", db, "--persist-alerts"]
    for path in RULES:
        command.extend(["--rule", path])
    first = _cli(monkeypatch, capsys, *command)
    assert "Inserted rows: 7" in first
    assert "Matched alerts: 5" in first
    assert "Newly persisted alerts: 5" in first
    assert "Already existing alerts: 0" in first
    second = _cli(monkeypatch, capsys, *command)
    assert "Inserted rows: 0" in second
    assert "Newly persisted alerts: 0" in second
    assert "Already existing alerts: 5" in second
    listing = json.loads(_cli(monkeypatch, capsys, "--action", "list", "--db", db,
                              "--severity", "high"))
    assert len(listing) == 3
    alert_id = next(row["alert_id"] for row in listing if row["rule_id"] == "DET-005")
    detail = json.loads(_cli(monkeypatch, capsys, "--action", "show", "--db", db,
                             "--alert-id", alert_id))
    assert detail["evidence"][0]["event_identifier"] == "5007"
    _cli(monkeypatch, capsys, "--action", "status", "--db", db, "--alert-id", alert_id,
         "--set-status", "in_progress")
    _cli(monkeypatch, capsys, "--action", "note", "--db", db, "--alert-id", alert_id,
         "--note", "DEMO ONLY: triage")
    _cli(monkeypatch, capsys, "--action", "disposition", "--db", db,
         "--alert-id", alert_id, "--set-disposition", "benign_positive")
    activity = json.loads(_cli(monkeypatch, capsys, "--action", "activity", "--db", db,
                               "--alert-id", alert_id))
    assert [row["action"] for row in activity] == ["status", "note", "disposition"]
    timeline = json.loads(_cli(monkeypatch, capsys, "--action", "timeline", "--db", db,
                               "--alert-id", alert_id, "--context-minutes", "2"))
    assert len(timeline) == 3
    assert timeline[-1]["role"] == "evidence"
    _cli(monkeypatch, capsys, *command)
    assert get_alert(db, alert_id)["status"] == "in_progress"
    assert len(get_alert(db, alert_id)["activity"]) == 3
    json_path = tmp_path / "out.json"
    csv_path = tmp_path / "out.csv"
    for format_name, path in (("json", json_path), ("csv", csv_path)):
        result = json.loads(_cli(monkeypatch, capsys, "--action", "export", "--db", db,
                                 "--format", format_name, "--output", path))
        assert result["exported"] == 5
        assert path.exists()

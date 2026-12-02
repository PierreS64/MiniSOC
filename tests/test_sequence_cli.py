"""CLI integration for DET-002 and multi-rule execution."""

import csv
import json
import sys
from pathlib import Path

import pytest
import yaml

import minisoc.cli as cli
from minisoc.storage import fetch_events


ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples" / "synthetic"
RULE_1 = ROOT / "rules" / "det_001.yaml"
RULE_2 = ROOT / "rules" / "det_002.yaml"


def _run(monkeypatch, capsys, input_path, db_path, *rules):
    argv = ["minisoc.cli", "--input", str(input_path), "--db", str(db_path)]
    for rule in rules:
        argv.extend(["--rule", str(rule)])
    monkeypatch.setattr(sys, "argv", argv)
    cli.main()
    lines = capsys.readouterr().out.splitlines()
    return lines[:2], json.loads("\n".join(lines[2:]))


def test_json_multirule_reimport_and_unique_evidence(
    tmp_path, monkeypatch, capsys
):
    db = tmp_path / "events.db"
    fixture = SAMPLES / "auth_correlation.json"
    for inserted in (14, 0):
        counts, alerts = _run(
            monkeypatch, capsys, fixture, db, RULE_1, RULE_2
        )
        assert counts == [f"Inserted rows: {inserted}", "Alerts: 3"]
        assert [alert["rule_id"] for alert in alerts] == [
            "DET-001", "DET-001", "DET-002"
        ]
        sequence_alert = alerts[-1]
        assert [ref["event_identifier"] for ref in
                sequence_alert["failed_events"]] == [
            "day6-001", "day6-002", "day6-003"
        ]
        assert sequence_alert["success_event"]["event_identifier"] == "day6-004"
        assert all(ref["source"] == "synthetic-day6" for ref in (
            sequence_alert["failed_events"] + [sequence_alert["success_event"]]
        ))
    assert len(fetch_events(db)) == 14


def test_det002_only_and_single_input_parse(tmp_path, monkeypatch, capsys):
    db = tmp_path / "single.db"
    fixture = SAMPLES / "auth_correlation.json"
    calls = []
    original_loader = cli.load_json_events

    def counted_loader(path):
        calls.append(path)
        return original_loader(path)

    monkeypatch.setattr(cli, "load_json_events", counted_loader)
    counts, alerts = _run(monkeypatch, capsys, fixture, db, RULE_1, RULE_2)
    assert counts == ["Inserted rows: 14", "Alerts: 3"]
    assert calls == [str(fixture)]
    other_db = tmp_path / "det002.db"
    counts, alerts = _run(monkeypatch, capsys, fixture, other_db, RULE_2)
    assert counts == ["Inserted rows: 14", "Alerts: 1"]
    assert alerts[0]["rule_id"] == "DET-002"


@pytest.mark.parametrize("format_name", ["csv", "xml"])
def test_csv_and_xml_support_both_rules(
    tmp_path, monkeypatch, capsys, format_name
):
    db = tmp_path / f"{format_name}.db"
    path = tmp_path / f"auth.{format_name}"
    if format_name == "csv":
        events = json.loads(
            (SAMPLES / "auth_correlation.json").read_text(encoding="utf-8")
        )
        with path.open("w", encoding="utf-8", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=list(events[0]))
            writer.writeheader()
            writer.writerows(events)
        expected_rows, expected_alerts = 14, 3
    else:
        xml = (SAMPLES / "failed_logins.xml").read_text(encoding="utf-8")
        path.write_text(xml.replace(
            '<Data Name="IpAddress">192.0.2.10</Data>',
            '<Data Name="IpAddress">-</Data>', 1,
        ), encoding="utf-8")
        expected_rows, expected_alerts = 4, 2
    counts, alerts = _run(monkeypatch, capsys, path, db, RULE_1, RULE_2)
    assert counts == [
        f"Inserted rows: {expected_rows}", f"Alerts: {expected_alerts}"
    ]
    assert {alert["rule_id"] for alert in alerts} == {"DET-001", "DET-002"}
    assert len(fetch_events(db)) == expected_rows


def test_invalid_or_duplicate_rules_fail_before_database_write(
    tmp_path, monkeypatch, capsys
):
    fixture = SAMPLES / "auth_correlation.json"
    bad_rule = tmp_path / "bad.yaml"
    bad_rule.write_text("detection_type: unknown", encoding="utf-8")
    db = tmp_path / "bad.db"
    with pytest.raises(ValueError, match="Missing rule fields"):
        _run(monkeypatch, capsys, fixture, db, RULE_1, bad_rule)
    assert not db.exists()
    with pytest.raises(ValueError, match="Duplicate rule IDs"):
        _run(monkeypatch, capsys, fixture, db, RULE_2, RULE_2)
    assert not db.exists()


def test_disabled_det002_still_ingests(tmp_path, monkeypatch, capsys):
    db = tmp_path / "disabled.db"
    path = tmp_path / "disabled.yaml"
    rule = yaml.safe_load(RULE_2.read_text(encoding="utf-8"))
    rule["enabled"] = False
    path.write_text(yaml.safe_dump(rule), encoding="utf-8")
    counts, alerts = _run(
        monkeypatch, capsys, SAMPLES / "auth_correlation.json", db, path
    )
    assert counts == ["Inserted rows: 14", "Alerts: 0"]
    assert alerts == []
    assert len(fetch_events(db)) == 14

"""Day 8: source-aware 1102 ingestion and pinned ATT&CK metadata."""

import json
import sys
from collections import Counter
from pathlib import Path

import pytest
import yaml

from minisoc.cli import main
from minisoc.detection import detect_single_events
from minisoc.normalize import normalize_event
from minisoc.parsers import load_xml_events
from minisoc.rules import load_rule, validate_rule
from minisoc.storage import fetch_events, init_db, insert_events


ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples" / "synthetic"
RULES = ROOT / "rules"
RULE_5 = RULES / "det_005.yaml"


def audit_rows():
    return [normalize_event(row) for row in load_xml_events(
        SAMPLES / "audit_log_cleared.xml"
    )]


def run_cli(monkeypatch, capsys, xml_path, db_path):
    argv = ["minisoc", "--input", str(xml_path), "--db", str(db_path)]
    for number in range(1, 6):
        argv.extend(["--rule", str(RULES / f"det_{number:03}.yaml")])
    monkeypatch.setattr(sys, "argv", argv)
    main()
    lines = capsys.readouterr().out.splitlines()
    return lines[:2], json.loads("\n".join(lines[2:]))


def test_1102_userdata_default_and_prefixed_namespaces():
    rows = audit_rows()
    assert len(rows) == 5
    first, prefixed, sid_only = rows[:3]
    assert first["event_id"] == 1102
    assert first["timestamp"] == "2026-01-15T15:00:00.123456Z"
    assert first["user"] == first["actor_user"] == "operator"
    assert first["actor_sid"] == "S-1-5-21-100-200-300-500"
    assert first["actor_domain"] == "WIN-AUDIT01"
    assert first["actor_logon_id"] == "0xabc"
    assert first["provider"] == "Microsoft-Windows-Eventlog"
    assert first["channel"] == "Security"
    assert prefixed["actor_user"] == "admin"
    assert prefixed["actor_sid"] == "S-1-5-21-100-200-300-501"
    assert sid_only["actor_user"] is None
    assert sid_only["user"] == sid_only["actor_sid"]
    assert sid_only["actor_domain"] is None
    assert sid_only["actor_logon_id"] is None


def test_1102_unnamespaced_event_wrapper(tmp_path):
    xml = (SAMPLES / "audit_log_cleared.xml").read_text(encoding="utf-8")
    xml = xml.replace(' xmlns="http://schemas.microsoft.com/win/2004/08/events/event"', "", 1)
    path = tmp_path / "unnamespaced.xml"
    path.write_text(xml, encoding="utf-8")
    assert len(load_xml_events(path)) == 5


def test_1102_alert_context_evidence_and_severity():
    alerts = detect_single_events(audit_rows(), load_rule(RULE_5))
    assert len(alerts) == 3
    first = alerts[0]
    assert (first["rule_id"], first["rule_name"], first["severity"]) == (
        "DET-005", "Security Audit Log Cleared", "high"
    )
    assert first["actor"] == {
        "user": "operator", "domain": "WIN-AUDIT01",
        "sid": "S-1-5-21-100-200-300-500", "logon_id": "0xabc",
    }
    assert first["provider"] == "Microsoft-Windows-Eventlog"
    assert first["channel"] == "Security"
    assert first["evidence"]["source"] == "windows:WIN-AUDIT01:Security"
    assert first["evidence"]["event_identifier"] == "4001"
    assert first["mitre_attack"] == ["T1685.005"]
    assert first["attack_metadata"][0]["tactic"] == "Defense Impairment"
    assert [alert["evidence"]["event_identifier"] for alert in alerts] == [
        "4001", "4002", "4003"
    ]
    assert "target_group" not in first and "new_account" not in first


@pytest.mark.parametrize("change", [
    {"provider": None}, {"channel": None},
    {"provider": "Other-Provider"}, {"channel": "System"},
])
def test_1102_context_fail_closed_when_missing_or_conflicting(change):
    row = {**audit_rows()[0], **change}
    assert detect_single_events([row], load_rule(RULE_5)) == []


def test_1102_disabled_rule():
    data = yaml.safe_load(RULE_5.read_text(encoding="utf-8"))
    data["enabled"] = False
    assert detect_single_events(audit_rows(), validate_rule(data)) == []


@pytest.mark.parametrize("replacement, error", [
    ("<UserData><OtherPayload/></UserData>", "LogFileCleared"),
    ("<UserData><LogFileCleared xmlns='urn:wrong'><SubjectUserName>operator</SubjectUserName></LogFileCleared></UserData>", "namespace"),
    ("<UserData><LogFileCleared xmlns=''><SubjectUserName>operator</SubjectUserName><SubjectUserName>other</SubjectUserName></LogFileCleared></UserData>", "invalid LogFileCleared"),
])
def test_malformed_userdata_is_rejected(tmp_path, replacement, error):
    xml = (SAMPLES / "audit_log_cleared.xml").read_text(encoding="utf-8")
    start = xml.index("<UserData>")
    end = xml.index("</UserData>", start) + len("</UserData>")
    path = tmp_path / "invalid.xml"
    path.write_text(xml[:start] + replacement + xml[end:], encoding="utf-8")
    with pytest.raises(ValueError, match=error):
        load_xml_events(path)


def test_no_actor_identity_is_rejected_before_db(tmp_path, monkeypatch):
    xml = (SAMPLES / "audit_log_cleared.xml").read_text(encoding="utf-8")
    xml = xml.replace("<SubjectUserName>operator</SubjectUserName>", "<SubjectUserName>-</SubjectUserName>", 1)
    xml = xml.replace("<SubjectUserSid>S-1-5-21-100-200-300-500</SubjectUserSid>", "<SubjectUserSid>-</SubjectUserSid>", 1)
    path = tmp_path / "no-actor.xml"
    path.write_text(xml, encoding="utf-8")
    db = tmp_path / "no-actor.db"
    monkeypatch.setattr(sys, "argv", [
        "minisoc", "--input", str(path), "--db", str(db),
        "--rule", str(RULE_5),
    ])
    with pytest.raises(ValueError, match="user"):
        main()
    assert not db.exists()


def test_malformed_fixture_and_xml_security(tmp_path):
    with pytest.raises(ValueError, match="LogFileCleared"):
        load_xml_events(SAMPLES / "invalid_audit_log_cleared.xml")
    xml = (SAMPLES / "audit_log_cleared.xml").read_text(encoding="utf-8")
    path = tmp_path / "dtd.xml"
    path.write_text('<!DOCTYPE Events [<!ENTITY x "oops">]>' + xml, encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid or unsafe XML"):
        load_xml_events(path)


def test_1102_schema_v3_and_conflicting_identity_rollback(tmp_path):
    db = tmp_path / "audit.db"
    rows = audit_rows()
    init_db(db)
    assert insert_events(db, rows[:2]) == 2
    assert insert_events(db, rows[:2]) == 0
    stored = fetch_events(db)
    assert stored[0]["actor_user"] == "operator"
    assert stored[0]["actor_logon_id"] == "0xabc"
    conflict = {**rows[0], "actor_user": "different"}
    with pytest.raises(ValueError, match="Conflicting event identity"):
        insert_events(db, [rows[2], conflict])
    assert len(fetch_events(db)) == 2


@pytest.mark.parametrize("field, value, error", [
    ("event_id", 4625, "event_id"),
    ("required_provider", "Other-Provider", "provider"),
    ("required_channel", "System", "channel"),
    ("attack_metadata", {}, "attack_metadata"),
    ("attack_metadata", [{"technique_id": "T1685.005"}], "attack_metadata"),
    ("mitre_attack", ["T1070.001"], "attack_metadata"),
])
def test_invalid_rule_configuration(field, value, error):
    data = yaml.safe_load(RULE_5.read_text(encoding="utf-8"))
    data[field] = value
    with pytest.raises(ValueError, match=error):
        validate_rule(data)


@pytest.mark.parametrize("field,value", [
    ("technique_name", 42),
    ("tactic", ""),
    ("reference_url", "https://example.com/T1685.005"),
    ("verified_date", "2026-02-30"),
    ("verified_date", "20261202"),
    ("attack_version", "20.1"),
])
def test_invalid_attack_metadata_field(field, value):
    data = yaml.safe_load(RULE_5.read_text(encoding="utf-8"))
    data["attack_metadata"][0][field] = value
    with pytest.raises(ValueError, match="attack_metadata"):
        validate_rule(data)


def test_all_five_rules_have_pinned_verified_mapping_and_legacy_config():
    for number in range(1, 6):
        rule = load_rule(RULES / f"det_{number:03}.yaml")
        assert len(rule.mitre_attack) == len(rule.attack_metadata) == 1
        mapping = rule.attack_metadata[0]
        assert mapping["technique_id"] == rule.mitre_attack[0]
        assert mapping["attack_version"] == "v20.1"
    legacy = yaml.safe_load((RULES / "det_003.yaml").read_text(encoding="utf-8"))
    del legacy["attack_metadata"]
    assert validate_rule(legacy).attack_metadata == ()
    old_threshold = {
        "rule_id": "DET-001", "enabled": True, "severity": "medium",
        "event_id": 4625, "threshold": 3, "window_minutes": 5,
        "group_by": ["host", "user"],
    }
    assert validate_rule(old_threshold).mitre_attack == ()


def test_five_rule_cli_mvp_and_reimport(tmp_path, monkeypatch, capsys):
    db = tmp_path / "mvp.db"
    for expected_inserted in (7, 0):
        lines, alerts = run_cli(
            monkeypatch, capsys, SAMPLES / "mvp_day8.xml", db
        )
        assert lines == [f"Inserted rows: {expected_inserted}", "Alerts: 5"]
        assert Counter(alert["rule_id"] for alert in alerts) == {
            "DET-001": 1, "DET-002": 1, "DET-003": 1,
            "DET-004": 1, "DET-005": 1,
        }
        assert Counter(alert["severity"] for alert in alerts) == {
            "medium": 2, "high": 3,
        }
        assert all(alert["attack_metadata"] for alert in alerts)
        assert all(alert.get("evidence") or alert.get("failed_events") for alert in alerts)
    assert len(fetch_events(db)) == 7

"""Account-management XML, single-event rules, and CLI integration."""

import csv
import json
import sys
from pathlib import Path

import pytest
import yaml

from minisoc.cli import main
from minisoc.detection import detect_events, detect_single_events
from minisoc.normalize import normalize_event
from minisoc.parsers import load_xml_events
from minisoc.rules import SingleEventRule, load_rule, validate_rule
from minisoc.storage import fetch_events


ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples" / "synthetic"
RULES = ROOT / "rules"
RULE_3 = RULES / "det_003.yaml"
RULE_4 = RULES / "det_004.yaml"


def account_events():
    return [normalize_event(row) for row in load_xml_events(
        SAMPLES / "account_management.xml"
    )]


def _run_cli(monkeypatch, capsys, input_path, db_path, *rule_paths):
    argv = ["minisoc", "--input", str(input_path), "--db", str(db_path)]
    for path in rule_paths:
        argv.extend(["--rule", str(path)])
    monkeypatch.setattr(sys, "argv", argv)
    main()
    lines = capsys.readouterr().out.splitlines()
    return lines[:2], json.loads("\n".join(lines[2:]))


def test_4720_actor_and_target_are_distinct():
    first, second = account_events()[:2]
    assert first["event_id"] == 4720
    assert first["user"] == "newhire"
    assert first["domain"] == "WIN-ACC01"
    assert first["actor_user"] == "operator"
    assert first["actor_domain"] == "WIN-ACC01"
    assert first["actor_logon_id"] == "0x123"
    assert first["actor_sid"] != first["target_sid"]
    assert second["user"] == "svc-build"
    assert second["actor_user"] is None
    assert "target_sid" not in second


def test_4732_group_and_member_are_distinct_even_with_localized_name():
    events = account_events()
    admin = events[2]
    assert admin["user"] == "Administrators"
    assert admin["domain"] == "Builtin"
    assert admin["target_sid"] == "S-1-5-32-544"
    assert admin["member_name"] is None
    assert admin["member_sid"] == "S-1-5-21-100-200-300-1001"
    assert admin["actor_user"] == "operator"
    assert events[4]["user"] == "Administrateurs"
    assert events[4]["target_sid"] == admin["target_sid"]
    assert events[5].get("target_sid") is None


def test_missing_target_name_and_member_identity_fail_before_storage(tmp_path):
    raw = load_xml_events(SAMPLES / "invalid_account_management.xml")[0]
    assert raw["user"] is None
    with pytest.raises(ValueError, match="user"):
        normalize_event(raw)
    xml = (SAMPLES / "account_management.xml").read_text(encoding="utf-8")
    xml = xml.replace(
        '<Data Name="MemberSid">S-1-5-21-100-200-300-1001</Data>',
        '<Data Name="MemberSid">-</Data>', 1,
    )
    path = tmp_path / "no-member.xml"
    path.write_text(xml, encoding="utf-8")
    with pytest.raises(ValueError, match="member_name or member_sid"):
        [normalize_event(row) for row in load_xml_events(path)]


def test_duplicate_account_field_is_rejected_by_parser(tmp_path):
    xml = (SAMPLES / "account_management.xml").read_text(encoding="utf-8")
    xml = xml.replace(
        '<Data Name="SubjectUserName">operator</Data>',
        '<Data Name="SubjectUserName">operator</Data>'
        '<Data Name="SubjectUserName">other</Data>', 1,
    )
    path = tmp_path / "duplicate.xml"
    path.write_text(xml, encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate EventData/SubjectUserName"):
        load_xml_events(path)


def test_default_rules_and_traceable_alerts():
    rule3, rule4 = load_rule(RULE_3), load_rule(RULE_4)
    assert isinstance(rule3, SingleEventRule)
    assert isinstance(rule4, SingleEventRule)
    alerts3 = detect_single_events(list(reversed(account_events())), rule3)
    alerts4 = detect_single_events(list(reversed(account_events())), rule4)
    assert len(alerts3) == 2
    assert len(alerts4) == 4
    first = alerts3[0]
    assert first["severity"] == "medium"
    assert first["new_account"] == {
        "user": "newhire", "domain": "WIN-ACC01",
        "sid": "S-1-5-21-100-200-300-1001",
    }
    assert first["actor"]["user"] == "operator"
    assert first["evidence"] == {
        "source": "windows:WIN-ACC01:Security",
        "event_identifier": "2001", "timestamp": "2026-01-15T13:00:00Z",
    }
    assert alerts3[1]["actor"]["user"] is None
    assert alerts4[0]["member"]["name"] is None
    assert alerts4[0]["member"]["sid"] == "S-1-5-21-100-200-300-1001"
    assert alerts4[0]["sensitive_group"] is True
    assert alerts4[0]["severity"] == "high"
    assert alerts4[1]["sensitive_group"] is False
    assert alerts4[1]["severity"] == "medium"
    assert alerts4[2]["target_group"]["name"] == "Administrateurs"
    assert alerts4[2]["configured_group_label"] == "Administrators"
    assert alerts4[2]["severity"] == "high"
    assert alerts4[3]["target_group"]["sid"] is None
    assert alerts4[3]["sensitive_group"] is False


def test_single_event_order_handles_fractional_timestamps():
    rows = account_events()[:2]
    rows[0]["timestamp"] = "2026-01-15T13:00:00.500000Z"
    rows[1]["timestamp"] = "2026-01-15T13:00:00Z"
    alerts = detect_single_events(rows, load_rule(RULE_3))
    assert [alert["evidence"]["event_identifier"] for alert in alerts] == [
        "2002", "2001"
    ]


@pytest.mark.parametrize("rule_path", [RULE_3, RULE_4])
def test_disabled_single_rule_yields_no_alerts(rule_path):
    rule = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
    rule["enabled"] = False
    assert detect_single_events(account_events(), validate_rule(rule)) == []


def test_custom_sensitive_sid_and_severity():
    config = yaml.safe_load(RULE_4.read_text(encoding="utf-8"))
    config["sensitive_groups"] = {"S-1-5-32-545": "Custom high-value group"}
    config["sensitive_severity"] = "critical"
    alerts = detect_single_events(account_events(), validate_rule(config))
    assert alerts[0]["severity"] == "medium"
    assert alerts[1]["severity"] == "critical"
    assert alerts[1]["configured_group_label"] == "Custom high-value group"


def test_classification_uses_target_group_sid_only():
    ordinary = dict(account_events()[3])
    ordinary["member_sid"] = "S-1-5-32-544"
    assert detect_single_events([ordinary], load_rule(RULE_4))[0]["sensitive_group"] is False
    unknown = dict(account_events()[5])
    unknown["user"] = "Administrators"
    assert detect_single_events([unknown], load_rule(RULE_4))[0]["sensitive_group"] is False


@pytest.mark.parametrize("rule_path,change,error", [
    (RULE_3, {"event_id": 4732}, "event_id"),
    (RULE_3, {"detection_type": "sequence"}, "detection_type"),
    (RULE_3, {"enabled": "true"}, "enabled"),
    (RULE_3, {"severity": "urgent"}, "severity"),
    (RULE_3, {"extra": 1}, "Unknown rule fields"),
    (RULE_4, {"event_id": True}, "event_id"),
    (RULE_4, {"sensitive_groups": ["S-1-5-32-544"]}, "sensitive_groups"),
    (RULE_4, {"sensitive_groups": {"invalid": "Admins"}}, "sensitive_groups"),
    (RULE_4, {"sensitive_groups": {"S-1-5-32-544": ""}}, "sensitive_groups"),
    (RULE_4, {"sensitive_severity": "urgent"}, "sensitive_severity"),
    (RULE_4, {"sensitive_severity": "low"}, "sensitive_severity"),
    (RULE_4, {"mitre_attack": ["nope"]}, "mitre_attack"),
])
def test_invalid_single_rule_is_rejected(rule_path, change, error):
    config = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
    with pytest.raises(ValueError, match=error):
        validate_rule({**config, **change})


def test_missing_single_rule_field_and_safe_yaml(tmp_path):
    config = yaml.safe_load(RULE_4.read_text(encoding="utf-8"))
    del config["sensitive_groups"]
    with pytest.raises(ValueError, match="sensitive_groups"):
        validate_rule(config)
    path = tmp_path / "unsafe.yaml"
    path.write_text("!!python/object/apply:builtins.str [bad]", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid YAML"):
        load_rule(path)


def test_all_four_rules_on_mixed_xml_and_reimport(tmp_path, monkeypatch, capsys):
    db = tmp_path / "mixed.db"
    paths = [RULES / f"det_{number:03}.yaml" for number in range(1, 5)]
    for inserted in (3, 0):
        counts, alerts = _run_cli(
            monkeypatch, capsys, SAMPLES / "mixed_day7.xml", db, *paths
        )
        assert counts == [f"Inserted rows: {inserted}", "Alerts: 2"]
        assert [a["rule_id"] for a in alerts] == ["DET-003", "DET-004"]
    assert len(fetch_events(db)) == 3


def test_account_fixture_all_rules_and_no_auth_alerts(tmp_path, monkeypatch, capsys):
    db = tmp_path / "accounts.db"
    paths = [RULES / f"det_{number:03}.yaml" for number in range(1, 5)]
    counts, alerts = _run_cli(
        monkeypatch, capsys, SAMPLES / "account_management.xml", db, *paths
    )
    assert counts == ["Inserted rows: 6", "Alerts: 6"]
    assert [a["rule_id"] for a in alerts] == [
        "DET-003", "DET-003", "DET-004", "DET-004", "DET-004", "DET-004"
    ]
    assert len(fetch_events(db)) == 6


@pytest.mark.parametrize("format_name", ["json", "csv"])
def test_account_events_json_csv_compatibility(
    tmp_path, monkeypatch, capsys, format_name
):
    events = account_events()
    path = tmp_path / f"accounts.{format_name}"
    if format_name == "json":
        path.write_text(json.dumps(events), encoding="utf-8")
    else:
        fields = list(dict.fromkeys(key for row in events for key in row))
        with path.open("w", encoding="utf-8", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=fields)
            writer.writeheader()
            writer.writerows(events)
    db = tmp_path / f"{format_name}.db"
    counts, alerts = _run_cli(
        monkeypatch, capsys, path, db, RULE_3, RULE_4
    )
    assert counts == ["Inserted rows: 6", "Alerts: 6"]
    assert alerts[2]["member"]["sid"] == "S-1-5-21-100-200-300-1001"
    assert len(fetch_events(db)) == 6


def test_invalid_xml_does_not_create_database(tmp_path, monkeypatch):
    db = tmp_path / "invalid.db"
    monkeypatch.setattr(sys, "argv", [
        "minisoc", "--input", str(SAMPLES / "invalid_account_management.xml"),
        "--db", str(db), "--rule", str(RULE_3),
    ])
    with pytest.raises(ValueError, match="user"):
        main()
    assert not db.exists()


def test_single_event_dispatch_skips_authentication_events():
    rows = [normalize_event(row) for row in load_xml_events(
        SAMPLES / "mixed_day7.xml"
    )]
    alerts = detect_events(rows, [load_rule(RULE_3), load_rule(RULE_4)])
    assert [alert["rule_id"] for alert in alerts] == ["DET-003", "DET-004"]

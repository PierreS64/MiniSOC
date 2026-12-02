"""DET-002 correlation behavior and strict rule validation."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from minisoc.detection import detect_events, detect_success_after_failures
from minisoc.normalize import normalize_event
from minisoc.rules import SequenceRule, load_rule, validate_rule


ROOT = Path(__file__).resolve().parents[1]
RULE_PATH = ROOT / "rules" / "det_002.yaml"
BASE_RULE = yaml.safe_load(RULE_PATH.read_text(encoding="utf-8"))
BASE_TIME = datetime(2026, 1, 15, 10, tzinfo=timezone.utc)


def event(seconds, event_id, identifier, **changes):
    raw = {
        "timestamp": (BASE_TIME + timedelta(seconds=seconds)).isoformat(),
        "event_id": event_id, "host": "PC-A", "user": "admin",
        "domain": "CONTOSO", "source_ip": "192.0.2.10",
        "logon_type": 3, "workstation_name": "WKS-1",
        "authentication_package": "NTLM", "source": "windows:PC-A:Security",
        "event_identifier": identifier,
    }
    raw.update(changes)
    return normalize_event(raw)


def sequence(success_seconds=240):
    return [
        event(0, 4625, "1"), event(60, 4625, "2"),
        event(120, 4625, "3"), event(success_seconds, 4624, "4"),
    ]


def test_default_rule_and_out_of_order_evidence():
    rule = load_rule(RULE_PATH)
    assert isinstance(rule, SequenceRule)
    alerts = detect_success_after_failures(list(reversed(sequence())), rule)
    assert len(alerts) == 1
    alert = alerts[0]
    assert (alert["rule_id"], alert["rule_name"], alert["severity"]) == (
        "DET-002", "Successful Login After Multiple Failures", "high"
    )
    assert (alert["host"], alert["user"], alert["domain"]) == (
        "PC-A", "admin", "CONTOSO"
    )
    assert alert["source_ip"] == "192.0.2.10"
    assert alert["failure_count"] == 3
    assert [ref["event_identifier"] for ref in alert["failed_events"]] == [
        "1", "2", "3"
    ]
    assert alert["success_event"]["event_identifier"] == "4"
    assert all(ref["source"] == "windows:PC-A:Security" for ref in (
        alert["failed_events"] + [alert["success_event"]]
    ))


@pytest.mark.parametrize("events", [
    sequence()[:3],
    sequence()[:2] + sequence()[3:],
    [event(-1, 4624, "s"), *sequence()[:3]],
    sequence(success_seconds=301),
    [*sequence()[:2], event(60, 4624, "s"), event(120, 4625, "3")],
])
def test_nonmatching_order_count_and_window(events):
    assert detect_success_after_failures(events, load_rule(RULE_PATH)) == []


def test_inclusive_window_and_exclusive_success_order():
    assert len(detect_success_after_failures(
        sequence(success_seconds=300), load_rule(RULE_PATH)
    )) == 1
    assert detect_success_after_failures(
        sequence(success_seconds=300.000001), load_rule(RULE_PATH)
    ) == []
    same_time = [
        event(0, 4625, "1"), event(60, 4625, "2"),
        event(240, 4625, "3"), event(240, 4624, "4"),
    ]
    assert detect_success_after_failures(same_time, load_rule(RULE_PATH)) == []


@pytest.mark.parametrize("field,value", [
    ("source", "other"), ("host", "PC-B"), ("user", "guest"),
    ("domain", "FABRIKAM"), ("source_ip", "192.0.2.11"),
    ("logon_type", 10), ("workstation_name", "WKS-2"),
    ("authentication_package", "Kerberos"),
    ("host", "pc-a"), ("user", "Admin"), ("domain", "contoso"),
])
def test_conflicting_identity_fields_do_not_correlate(field, value):
    events = sequence()
    events[-1] = event(240, 4624, "4", **{field: value})
    assert detect_success_after_failures(events, load_rule(RULE_PATH)) == []


@pytest.mark.parametrize("field", [
    "domain", "source_ip", "logon_type", "workstation_name",
    "authentication_package",
])
def test_missing_metadata_is_not_a_wildcard(field):
    events = sequence()
    events[-1] = event(240, 4624, "4", **{field: None})
    assert detect_success_after_failures(events, load_rule(RULE_PATH)) == []
    for item in events[:-1]:
        item[field] = None
    assert len(detect_success_after_failures(events, load_rule(RULE_PATH))) == 1


def test_machine_accounts_are_compared_literally():
    events = [dict(item, user="SERVER$") for item in sequence()]
    assert len(detect_success_after_failures(events, load_rule(RULE_PATH))) == 1
    events[-1]["user"] = "SERVER"
    assert detect_success_after_failures(events, load_rule(RULE_PATH)) == []


def test_first_qualifying_success_only_and_independent_groups():
    events = sequence() + [event(250, 4624, "5")]
    other = [dict(item, host="PC-B", source="windows:PC-B:Security",
                  event_identifier=f"b-{index}")
             for index, item in enumerate(sequence(), 1)]
    alerts = detect_success_after_failures(
        list(reversed(other + events)), load_rule(RULE_PATH)
    )
    assert len(alerts) == 2
    assert {alert["success_event"]["event_identifier"] for alert in alerts} == {
        "4", "b-4"
    }


def test_same_record_ids_from_two_sources_remain_unambiguous():
    first = sequence()
    second = [dict(item, source="other:Security") for item in sequence()]
    alerts = detect_success_after_failures(
        list(reversed(first + second)), load_rule(RULE_PATH)
    )
    assert len(alerts) == 2
    assert {alert["success_event"]["source"] for alert in alerts} == {
        "windows:PC-A:Security", "other:Security"
    }
    assert all(alert["success_event"]["event_identifier"] == "4"
               for alert in alerts)


def test_configurable_threshold_window_and_disabled_rule():
    rule = load_rule(RULE_PATH)
    events = sequence(success_seconds=360)
    assert detect_success_after_failures(events, rule) == []
    assert len(detect_success_after_failures(
        events, replace(rule, window_seconds=360)
    )) == 1
    assert len(detect_success_after_failures(
        events[1:], replace(rule, failure_threshold=2)
    )) == 1
    assert detect_success_after_failures(
        sequence(), replace(rule, enabled=False)
    ) == []


def test_rule_dispatch_and_duplicate_rejection():
    rule = load_rule(RULE_PATH)
    assert detect_events(sequence(), [rule])[0]["rule_id"] == "DET-002"
    with pytest.raises(ValueError, match="Duplicate rule ID"):
        detect_events(sequence(), [rule, rule])


@pytest.mark.parametrize("change,error", [
    ({"detection_type": "threshold"}, "detection_type"),
    ({"severity": "urgent"}, "severity"),
    ({"enabled": "yes"}, "enabled"),
    ({"failure_event_id": True}, "failure_event_id"),
    ({"success_event_id": 4625}, "must differ"),
    ({"failure_threshold": 0}, "failure_threshold"),
    ({"window_seconds": 0}, "window_seconds"),
    ({"window_seconds": 86401}, "window_seconds"),
    ({"correlate_by": ["host", "user"]}, "correlate_by"),
    ({"correlate_by": BASE_RULE["correlate_by"][:-1] + ["domain"]},
     "correlate_by"),
    ({"false_positives": [None]}, "false_positives"),
    ({"mitre_attack": "T1110"}, "mitre_attack"),
    ({"mitre_attack": ["not-an-id"]}, "mitre_attack"),
    ({"typo": 1}, "Unknown rule fields"),
])
def test_invalid_sequence_rule_is_rejected(change, error):
    with pytest.raises(ValueError, match=error):
        validate_rule({**BASE_RULE, **change})


def test_missing_sequence_field_and_unsafe_yaml(tmp_path):
    data = {k: v for k, v in BASE_RULE.items() if k != "window_seconds"}
    with pytest.raises(ValueError, match="window_seconds"):
        validate_rule(data)
    path = tmp_path / "unsafe.yaml"
    path.write_text("!!python/object/apply:builtins.str [bad]", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid YAML"):
        load_rule(path)

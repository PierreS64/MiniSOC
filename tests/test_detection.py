import json
from pathlib import Path

import pytest

from minisoc.detection import detect_multiple_failed_logins
from minisoc.rules import validate_rule


@pytest.fixture
def failed_logins():
    fixture_path = (
        Path(__file__).resolve().parents[1]
        / "samples"
        / "synthetic"
        / "failed_logins.json"
    )

    with fixture_path.open("r", encoding="utf-8") as file:
        return json.load(file)


def test_failed_logins_creates_alert(failed_logins):
    alerts = detect_multiple_failed_logins(failed_logins)

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert["rule_id"] == "DET-001"
    assert alert["host"] == "WIN-LAB01"
    assert alert["user"] == "admin"
    assert alert["start_time"] == "2026-01-15T10:00:00Z"
    assert alert["end_time"] == "2026-01-15T10:04:00Z"
    assert alert["event_identifiers"] == [
        "evt-001",
        "evt-002",
        "evt-003",
    ]


@pytest.mark.parametrize(
    "last_timestamp, expected_count",
    [
        ("2026-01-15T10:05:00Z", 1),
        ("2026-01-15T10:05:01Z", 0),
    ],
)
def test_five_minute_window(
    failed_logins, last_timestamp, expected_count
):
    events = failed_logins[:3]
    events[2]["timestamp"] = last_timestamp

    alerts = detect_multiple_failed_logins(events)

    assert len(alerts) == expected_count


@pytest.mark.parametrize(
    "field, different_value",
    [
        ("host", "WIN-LAB02"),
        ("user", "guest"),
    ],
)
def test_different_groups_are_not_combined(
    failed_logins, field, different_value
):
    events = failed_logins[:3]
    events[2][field] = different_value

    alerts = detect_multiple_failed_logins(events)

    assert alerts == []


def configured_rule(**changes):
    data = {
        "rule_id": "DET-001",
        "enabled": True,
        "severity": "medium",
        "event_id": 4625,
        "threshold": 3,
        "window_minutes": 5,
        "group_by": ["host", "user"],
    }
    return validate_rule({**data, **changes})


def test_config_changes_threshold_window_and_severity(failed_logins):
    events = failed_logins[:3]
    events[2]["timestamp"] = "2026-01-15T10:06:00Z"

    assert detect_multiple_failed_logins(events, configured_rule()) == []

    alerts = detect_multiple_failed_logins(
        events, configured_rule(window_minutes=6, severity="high")
    )
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "high"
    assert alerts[0]["event_identifiers"] == [
        "evt-001", "evt-002", "evt-003"
    ]

    assert detect_multiple_failed_logins(
        events[:2], configured_rule(threshold=3)
    ) == []
    assert len(detect_multiple_failed_logins(
        events[:2], configured_rule(threshold=2)
    )) == 1


def test_disabled_rule_and_changed_event_id(failed_logins):
    assert detect_multiple_failed_logins(
        failed_logins, configured_rule(enabled=False)
    ) == []
    assert detect_multiple_failed_logins(
        failed_logins, configured_rule(event_id=4624)
    ) == []

    success_events = failed_logins[:3]
    for event in success_events:
        event["event_id"] = 4624
    assert len(detect_multiple_failed_logins(
        success_events, configured_rule(event_id=4624)
    )) == 1


def test_grouping_by_host_can_combine_users(failed_logins):
    events = failed_logins[:3]
    events[2]["user"] = "guest"

    assert detect_multiple_failed_logins(events, configured_rule()) == []

    alerts = detect_multiple_failed_logins(
        events, configured_rule(group_by=["host"])
    )
    assert len(alerts) == 1
    assert alerts[0]["group_by"] == {"host": "WIN-LAB01"}
    assert alerts[0]["user"] is None


def test_missing_source_ip_does_not_form_a_source_ip_group(failed_logins):
    events = failed_logins[:3]
    for event in events:
        event["source_ip"] = None

    assert detect_multiple_failed_logins(
        events, configured_rule(group_by=["source_ip"])
    ) == []

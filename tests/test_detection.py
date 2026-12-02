import json
from pathlib import Path

import pytest

from minisoc.detection import detect_multiple_failed_logins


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
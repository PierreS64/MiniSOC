from copy import deepcopy

import pytest

from minisoc.normalize import normalize_event


@pytest.fixture
def raw_event():
    return {
        "timestamp": "2026-01-15T10:00:00Z",
        "event_id": 4625,
        "host": "WIN-LAB01",
        "user": "admin",
        "source_ip": None,
        "source": "synthetic-day1",
        "event_identifier": "evt-001",
    }


def test_strip_host_and_user_without_mutating_input(raw_event):
    raw_event["host"] = " WIN-LAB01 "
    raw_event["user"] = " admin "

    original = deepcopy(raw_event)

    result = normalize_event(raw_event)

    assert result["host"] == "WIN-LAB01"
    assert result["user"] == "admin"
    assert raw_event == original
    assert result is not raw_event


def test_missing_host_raises_value_error(raw_event):
    del raw_event["host"]

    with pytest.raises(ValueError, match=r"\bhost\b"):
        normalize_event(raw_event)


def test_timestamp_is_normalized_to_utc(raw_event):
    raw_event["timestamp"] = "2026-01-15T12:00:00+02:00"

    result = normalize_event(raw_event)

    assert result["timestamp"] == "2026-01-15T10:00:00Z"
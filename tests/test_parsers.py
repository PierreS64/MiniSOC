import json
from pathlib import Path

import pytest

from minisoc.parsers import load_json_events, load_csv_events
from minisoc.normalize import normalize_event


def test_empty_json_array(tmp_path):
    path = tmp_path / "empty.json"
    path.write_text("[]", encoding="utf-8")

    assert load_json_events(path) == []


def test_json_root_must_be_list(tmp_path):
    path = tmp_path / "invalid_root.json"
    path.write_text("{}", encoding="utf-8")

    with pytest.raises(ValueError, match="JSON root must be a list"):
        load_json_events(path)


def test_invalid_json_syntax(tmp_path):
    path = tmp_path / "invalid_syntax.json"
    path.write_text('[{"event_id": 4625}', encoding="utf-8")

    with pytest.raises(json.JSONDecodeError):
        load_json_events(path)


def test_event_must_be_dict(tmp_path):
    path = tmp_path / "invalid_event.json"
    path.write_text("[{}, 4625]", encoding="utf-8")

    with pytest.raises(
        ValueError, match="Event at index 1 must be an object"
    ):
        load_json_events(path)


def test_csv_rejects_extra_fields(tmp_path):
    path = tmp_path / "extra_fields.csv"

    path.write_text(
        "timestamp,event_id,host,user,source_ip,source,event_identifier\n"
        "2026-01-15T10:00:00Z,4625,WIN-LAB01,admin,"
        "192.0.2.10,synthetic-csv-day2,csv-001,UNEXPECTED\n",
        encoding="utf-8",
    )

    with pytest.raises(
        ValueError,
        match=r"Extra fields at CSV line 2",
    ):
        load_csv_events(path)


def test_csv_valid_fixture():
    path = (
        Path(__file__).resolve().parents[1]
        / "samples"
        / "synthetic"
        / "failed_logins.csv"
    )

    events = load_csv_events(path)

    assert len(events) == 4

    assert all(type(event["event_id"]) is int for event in events)

    assert [event["event_id"] for event in events] == [
        4625, 4625, 4625, 4624
    ]

    event_004 = next(
        event for event in events
        if event["event_identifier"] == "csv-004"
    )

    assert event_004["source_ip"] is None

    normalized_events = [
        normalize_event(event) for event in events
    ]

    assert normalized_events == events


def test_csv_missing_required_header(tmp_path):
    path = tmp_path / "missing_host.csv"

    path.write_text(
        "timestamp,event_id,user,source_ip,source,event_identifier\n"
        "2026-01-15T10:00:00Z,4625,admin,"
        "192.0.2.10,synthetic-csv-day2,csv-001\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match=r"\bhost\b"):
        load_csv_events(path)


def test_csv_invalid_event_id(tmp_path):
    path = tmp_path / "invalid_event_id.csv"

    path.write_text(
        "timestamp,event_id,host,user,source_ip,source,event_identifier\n"
        "2026-01-15T10:00:00Z,abc,WIN-LAB01,admin,"
        "192.0.2.10,synthetic-csv-day2,csv-001\n",
        encoding="utf-8",
    )

    with pytest.raises(
        ValueError,
        match=r"Invalid event_id at CSV line 2",
    ):
        load_csv_events(path)
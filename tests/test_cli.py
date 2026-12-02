import json
import sys
from pathlib import Path

import pytest

from minisoc.cli import main
from minisoc.storage import fetch_events


SAMPLES_DIR = (
    Path(__file__).resolve().parents[1]
    / "samples"
    / "synthetic"
)


def test_cli_reimport_does_not_duplicate_events(
    tmp_path, monkeypatch, capsys
):
    db_path = tmp_path / "minisoc.db"
    input_path = SAMPLES_DIR / "failed_logins.json"

    monkeypatch.setattr(sys, "argv", [
        "minisoc.cli",
        "--input", str(input_path),
        "--db", str(db_path),
    ])

    for expected_inserted in (4, 0):
        main()

        output = capsys.readouterr().out.splitlines()

        assert output[0] == f"Inserted rows: {expected_inserted}"
        assert output[1] == "Alerts: 1"

        alerts = json.loads("\n".join(output[2:]))

        assert len(alerts) == 1
        assert alerts[0]["rule_id"] == "DET-001"
        assert len(fetch_events(db_path)) == 4


def test_cli_missing_host_does_not_create_database(
    tmp_path, monkeypatch
):
    db_path = tmp_path / "minisoc.db"
    input_path = SAMPLES_DIR / "invalid_missing_host.json"

    monkeypatch.setattr(sys, "argv", [
        "minisoc.cli",
        "--input", str(input_path),
        "--db", str(db_path),
    ])

    assert not db_path.exists()

    with pytest.raises(ValueError, match=r"\bhost\b"):
        main()

    assert not db_path.exists()


def test_cli_csv_reimport_does_not_duplicate_events(
    tmp_path, monkeypatch, capsys
):
    db_path = tmp_path / "test_csv.db"
    input_path = SAMPLES_DIR / "failed_logins.csv"

    monkeypatch.setattr(sys, "argv", [
        "minisoc.cli",
        "--input", str(input_path),
        "--db", str(db_path),
    ])

    for expected_inserted in (4, 0):
        main()

        output = capsys.readouterr().out.splitlines()

        assert output[0] == f"Inserted rows: {expected_inserted}"
        assert output[1] == "Alerts: 1"

        alerts = json.loads("\n".join(output[2:]))

        assert len(alerts) == 1
        assert alerts[0]["rule_id"] == "DET-001"
        assert alerts[0]["event_identifiers"] == [
            "csv-001",
            "csv-002",
            "csv-003",
        ]

        assert len(fetch_events(db_path)) == 4


def test_cli_unsupported_format_does_not_create_database(
    tmp_path, monkeypatch
):
    db_path = tmp_path / "unsupported.db"
    input_path = tmp_path / "events.txt"

    input_path.write_text("Unsupported format", encoding="utf-8")

    monkeypatch.setattr(sys, "argv", [
        "minisoc.cli",
        "--input", str(input_path),
        "--db", str(db_path),
    ])

    assert not db_path.exists()

    with pytest.raises(
        ValueError,
        match=r"Unsupported input format",
    ):
        main()

    assert not db_path.exists()
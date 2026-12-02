import json
import sys
from pathlib import Path

import pytest
import yaml

from minisoc.cli import main
from minisoc.rules import DEFAULT_RULE_PATH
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


@pytest.mark.parametrize("format_name", ["json", "csv"])
def test_cli_uses_custom_rule_for_both_formats(
    tmp_path, monkeypatch, capsys, format_name
):
    db_path = tmp_path / "custom.db"
    rule_path = tmp_path / "custom.yaml"
    input_path = SAMPLES_DIR / f"failed_logins.{format_name}"

    rule = yaml.safe_load(DEFAULT_RULE_PATH.read_text(encoding="utf-8"))
    rule.update(threshold=2, severity="high")
    rule_path.write_text(yaml.safe_dump(rule), encoding="utf-8")

    monkeypatch.setattr(sys, "argv", [
        "minisoc.cli", "--input", str(input_path),
        "--db", str(db_path), "--rule", str(rule_path),
    ])

    main()
    output = capsys.readouterr().out.splitlines()
    alerts = json.loads("\n".join(output[2:]))

    assert output[:2] == ["Inserted rows: 4", "Alerts: 1"]
    assert alerts[0]["severity"] == "high"
    assert len(alerts[0]["event_identifiers"]) == 2
    assert len(fetch_events(db_path)) == 4


def test_cli_disabled_rule_still_ingests_events(
    tmp_path, monkeypatch, capsys
):
    db_path = tmp_path / "disabled.db"
    rule_path = tmp_path / "disabled.yaml"
    rule = yaml.safe_load(DEFAULT_RULE_PATH.read_text(encoding="utf-8"))
    rule["enabled"] = False
    rule_path.write_text(yaml.safe_dump(rule), encoding="utf-8")

    monkeypatch.setattr(sys, "argv", [
        "minisoc.cli", "--input", str(SAMPLES_DIR / "failed_logins.json"),
        "--db", str(db_path), "--rule", str(rule_path),
    ])

    main()
    output = capsys.readouterr().out.splitlines()

    assert output[:2] == ["Inserted rows: 4", "Alerts: 0"]
    assert json.loads("\n".join(output[2:])) == []
    assert len(fetch_events(db_path)) == 4


def test_cli_invalid_rule_does_not_create_database(tmp_path, monkeypatch):
    db_path = tmp_path / "invalid.db"
    rule_path = tmp_path / "invalid.yaml"
    rule_path.write_text("threshold: true\n", encoding="utf-8")

    monkeypatch.setattr(sys, "argv", [
        "minisoc.cli", "--input", str(SAMPLES_DIR / "failed_logins.json"),
        "--db", str(db_path), "--rule", str(rule_path),
    ])

    with pytest.raises(ValueError, match="Missing rule fields"):
        main()

    assert not db_path.exists()

import json
import sys
from pathlib import Path

import pytest

from minisoc.cli import main
from minisoc.normalize import normalize_event
from minisoc.parsers import load_xml_events
from minisoc.storage import fetch_events, init_db, insert_events


SAMPLES = Path(__file__).resolve().parents[1] / "samples" / "synthetic"


def test_xml_cli_reimport_preserves_detection_evidence(
    tmp_path, monkeypatch, capsys
):
    db_path = tmp_path / "xml.db"
    monkeypatch.setattr(sys, "argv", [
        "minisoc.cli", "--input", str(SAMPLES / "failed_logins.xml"),
        "--db", str(db_path),
    ])

    for inserted in (4, 0):
        main()
        lines = capsys.readouterr().out.splitlines()
        alerts = json.loads("\n".join(lines[2:]))

        assert lines[:2] == [f"Inserted rows: {inserted}", "Alerts: 1"]
        assert alerts[0]["rule_id"] == "DET-001"
        assert alerts[0]["severity"] == "medium"
        assert alerts[0]["event_identifiers"] == ["1001", "1002", "1003"]
        assert len(fetch_events(db_path)) == 4

    stored = fetch_events(db_path)
    assert stored[0]["timestamp"] == "2026-01-15T10:00:00.123456Z"
    assert stored[1]["source_ip"] is None


def test_mixed_valid_and_invalid_xml_import_is_atomic(
    tmp_path, monkeypatch
):
    db_path = tmp_path / "mixed.db"
    xml_path = tmp_path / "mixed.xml"
    xml = (SAMPLES / "failed_logins.xml").read_text(encoding="utf-8")
    xml_path.write_text(
        xml.replace(
            '<Data Name="TargetUserName">admin</Data>',
            '<Data Name="TargetUserName">-</Data>',
            1,
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(sys, "argv", [
        "minisoc.cli", "--input", str(xml_path), "--db", str(db_path),
    ])

    with pytest.raises(ValueError, match="Event at index 0: user"):
        main()
    assert not db_path.exists()


def test_malformed_xml_does_not_create_database(tmp_path, monkeypatch):
    db_path = tmp_path / "invalid.db"
    xml_path = tmp_path / "invalid.xml"
    xml_path.write_text("<Events><Event></Events>", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", [
        "minisoc.cli", "--input", str(xml_path), "--db", str(db_path),
    ])

    with pytest.raises(ValueError, match="Invalid or unsafe XML input"):
        main()
    assert not db_path.exists()


def test_record_id_is_scoped_by_host_and_channel(tmp_path):
    db_path = tmp_path / "identity.db"
    xml = (SAMPLES / "failed_login_single.xml").read_text(encoding="utf-8")
    init_db(db_path)

    for index, (content, inserted) in enumerate([
        (xml, 1),
        (xml, 0),
        (xml.replace("WIN-LAB01", "WIN-LAB02"), 1),
        (xml.replace("<Channel>Security</Channel>",
                     "<Channel>System</Channel>"), 1),
    ]):
        path = tmp_path / f"case-{index}.xml"
        path.write_text(content, encoding="utf-8")
        events = [normalize_event(event) for event in load_xml_events(path)]
        assert insert_events(db_path, events) == inserted

    stored = fetch_events(db_path)
    assert len(stored) == 3
    assert len({(event["source"], event["event_identifier"])
                for event in stored}) == 3

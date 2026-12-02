"""Schema evolution, metadata, and identity integrity regression tests."""

import sqlite3
from pathlib import Path

import pytest

import minisoc.storage as storage
from minisoc.normalize import normalize_event
from minisoc.parsers import load_csv_events, load_json_events, load_xml_events


SAMPLES = Path(__file__).resolve().parents[1] / "samples" / "synthetic"


def _event(**overrides):
    raw = {
        "timestamp": "2026-01-15T10:00:00Z", "event_id": 4625,
        "host": "PC-A", "user": "admin", "source_ip": None,
        "source": "synthetic", "event_identifier": "evt-001",
    }
    raw.update(overrides)
    return normalize_event(raw)


def _legacy_db(path, version=0):
    with sqlite3.connect(path) as conn:
        conn.execute("""CREATE TABLE events (
            timestamp TEXT NOT NULL, event_id INTEGER NOT NULL,
            host TEXT NOT NULL, user TEXT NOT NULL, source_ip TEXT,
            source TEXT NOT NULL, event_identifier TEXT NOT NULL,
            UNIQUE (source, event_identifier))""")
        conn.execute(
            "INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?)",
            tuple(_event().values()),
        )
        conn.execute(f"PRAGMA user_version = {version}")


def test_new_schema_metadata_and_integrity(tmp_path):
    path = tmp_path / "v2.db"
    storage.init_db(path)
    storage.init_db(path)
    event = _event(
        provider="Microsoft-Windows-Security-Auditing", channel="Security",
        domain="CONTOSO", logon_type="3", status="0xC000006D",
        sub_status="0xC000006A", workstation_name="PC-B",
        authentication_package="Negotiate",
    )
    assert storage.insert_events(path, [event]) == 1
    stored = storage.fetch_events(path)[0]
    assert stored["logon_type"] == 3
    assert stored["domain"] == "CONTOSO"
    assert stored["status"] == "0xC000006D"
    assert stored["ingested_at"].endswith("Z")
    with sqlite3.connect(path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 2
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert {row[1] for row in conn.execute("PRAGMA index_list(events)")} >= {
            "idx_events_fetch", "idx_events_type_time"
        }


@pytest.mark.parametrize("version", [0, 1])
def test_explicit_migration_preserves_legacy_rows(tmp_path, version):
    path = tmp_path / "legacy.db"
    _legacy_db(path, version)
    with pytest.raises(ValueError, match="explicit migration"):
        storage.init_db(path)
    assert storage.migrate_db(path) is True
    assert storage.migrate_db(path) is False
    row = storage.fetch_events(path)[0]
    assert row["event_identifier"] == "evt-001"
    assert row["provider"] is None
    assert row["ingested_at"] is None
    assert storage.insert_events(path, [_event()]) == 0
    with sqlite3.connect(path) as conn:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


def test_failed_migration_rolls_back_schema_and_version(tmp_path, monkeypatch):
    path = tmp_path / "legacy.db"
    _legacy_db(path)

    def fail_indexes(_conn):
        raise RuntimeError("simulated index failure")

    monkeypatch.setattr(storage, "_create_indexes", fail_indexes)
    with pytest.raises(RuntimeError, match="simulated"):
        storage.migrate_db(path)
    with sqlite3.connect(path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 0
        assert storage._columns(conn) == storage.LEGACY_COLUMNS
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1


def test_future_and_unknown_schemas_are_rejected(tmp_path):
    path = tmp_path / "future.db"
    storage.init_db(path)
    with sqlite3.connect(path) as conn:
        conn.execute("PRAGMA user_version = 3")
    with pytest.raises(ValueError, match="future"):
        storage.init_db(path)
    with pytest.raises(ValueError, match="Unsupported database schema version"):
        storage.migrate_db(path)


def test_conflict_aborts_entire_batch_but_exact_reimport_is_skipped(tmp_path):
    path = tmp_path / "events.db"
    storage.init_db(path)
    original = _event()
    assert storage.insert_events(path, [original]) == 1
    first_ingestion = storage.fetch_events(path)[0]["ingested_at"]
    assert storage.insert_events(path, [original]) == 0
    assert storage.fetch_events(path)[0]["ingested_at"] == first_ingestion
    new = _event(event_identifier="evt-002")
    conflict = _event(domain="CONTOSO")
    with pytest.raises(ValueError, match="Conflicting event identity"):
        storage.insert_events(path, [new, conflict])
    assert [row["event_identifier"] for row in storage.fetch_events(path)] == [
        "evt-001"
    ]


@pytest.mark.parametrize("bad", [True, -1, "abc", "3.5", "-2", 2.5, 2**32])
def test_invalid_logon_type_is_rejected(bad):
    with pytest.raises(ValueError, match="logon_type"):
        _event(logon_type=bad)


def test_optional_placeholders_and_account_case():
    event = _event(
        user=" Admin ", domain=" CONTOSO ", source_ip=" - ",
        provider=" - ", status="0xc000006d", logon_type=" 3 ",
    )
    assert event["user"] == "Admin"
    assert event["domain"] == "CONTOSO"
    assert event["source_ip"] is None
    assert event["provider"] is None
    assert event["status"] == "0xc000006d"
    assert event["logon_type"] == 3
    with pytest.raises(ValueError, match="user"):
        _event(user="-")


def test_json_csv_legacy_inputs_still_normalize():
    assert len([normalize_event(row) for row in load_json_events(
        SAMPLES / "failed_logins.json"
    )]) == 4
    assert len([normalize_event(row) for row in load_csv_events(
        SAMPLES / "failed_logins.csv"
    )]) == 4


def test_xml_named_metadata_and_missing_values(tmp_path):
    source = (SAMPLES / "failed_login_single.xml").read_text(encoding="utf-8")
    source = source.replace(
        '<Data Name="TargetUserName">admin</Data>',
        '<Data Name="TargetUserName">admin</Data>'
        '<Data Name="TargetDomainName">CONTOSO</Data>'
        '<Data Name="LogonType">3</Data>'
        '<Data Name="Status">0xC000006D</Data>'
        '<Data Name="SubStatus">-</Data>'
        '<Data Name="WorkstationName">PC-B</Data>'
        '<Data Name="AuthenticationPackageName">Negotiate</Data>',
    )
    path = tmp_path / "metadata.xml"
    path.write_text(source, encoding="utf-8")
    event = normalize_event(load_xml_events(path)[0])
    assert event["provider"] == "Microsoft-Windows-Security-Auditing"
    assert event["channel"] == "Security"
    assert event["domain"] == "CONTOSO"
    assert event["logon_type"] == 3
    assert event["status"] == "0xC000006D"
    assert event["sub_status"] is None
    assert event["workstation_name"] == "PC-B"
    assert event["authentication_package"] == "Negotiate"

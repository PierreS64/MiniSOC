"""V3 account identity storage and explicit migration from V2."""

import sqlite3

import pytest

import minisoc.storage as storage
from minisoc.normalize import normalize_event


def _v2_database(path):
    columns = [
        "timestamp TEXT NOT NULL", "event_id INTEGER NOT NULL",
        "host TEXT NOT NULL", "user TEXT NOT NULL", "source_ip TEXT",
        "source TEXT NOT NULL", "event_identifier TEXT NOT NULL",
    ] + [
        f"{name} {kind}" for name, kind in storage.EXTRA_COLUMN_TYPES.items()
    ]
    with sqlite3.connect(path) as conn:
        conn.execute(
            "CREATE TABLE events (" + ", ".join(columns)
            + ", UNIQUE (source, event_identifier))"
        )
        conn.execute("""INSERT INTO events (
            timestamp, event_id, host, user, source, event_identifier,
            domain, ingested_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""", (
            "2026-01-15T10:00:00Z", 4625, "PC-A", "admin", "legacy-v2",
            "evt-001", "CONTOSO", "2026-01-15T10:01:00Z",
        ))
        conn.execute("PRAGMA user_version = 2")


def test_v2_requires_explicit_migration_and_preserves_all_values(tmp_path):
    path = tmp_path / "legacy-v2.db"
    _v2_database(path)
    with pytest.raises(ValueError, match="explicit migration"):
        storage.init_db(path)
    assert storage.migrate_db(path) is True
    assert storage.migrate_db(path) is False
    row = storage.fetch_events(path)[0]
    assert row["source"] == "legacy-v2"
    assert row["event_identifier"] == "evt-001"
    assert row["domain"] == "CONTOSO"
    assert row["ingested_at"] == "2026-01-15T10:01:00Z"
    assert all(row[name] is None for name in storage.ACCOUNT_COLUMNS)
    with sqlite3.connect(path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 3
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


def test_failed_v2_migration_rolls_back(tmp_path, monkeypatch):
    path = tmp_path / "legacy-v2.db"
    _v2_database(path)

    def fail_indexes(_conn):
        raise RuntimeError("simulated migration failure")

    monkeypatch.setattr(storage, "_create_indexes", fail_indexes)
    with pytest.raises(RuntimeError, match="simulated"):
        storage.migrate_db(path)
    with sqlite3.connect(path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 2
        assert storage._columns(conn) == storage.V2_COLUMNS
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1


def test_v3_account_fields_and_identity_conflict(tmp_path):
    path = tmp_path / "v3.db"
    storage.init_db(path)
    raw = {
        "timestamp": "2026-01-15T13:00:00Z", "event_id": 4732,
        "host": "PC-A", "user": "Administrators", "source_ip": None,
        "source": "windows:PC-A:Security", "event_identifier": "2001",
        "actor_user": "operator", "actor_sid": "S-1-5-21-1-2-3-500",
        "actor_domain": "PC-A", "actor_logon_id": "0x123",
        "target_sid": "S-1-5-32-544", "domain": "Builtin",
        "member_name": "-", "member_sid": "S-1-5-21-1-2-3-1001",
    }
    event = normalize_event(raw)
    assert event["member_name"] is None
    assert storage.insert_events(path, [event]) == 1
    assert storage.insert_events(path, [event]) == 0
    row = storage.fetch_events(path)[0]
    assert row["actor_user"] == "operator"
    assert row["actor_logon_id"] == "0x123"
    assert row["target_sid"] == "S-1-5-32-544"
    assert row["member_sid"] == "S-1-5-21-1-2-3-1001"
    conflicting = normalize_event({**raw, "member_sid": "S-1-5-21-1-2-3-1002"})
    with pytest.raises(ValueError, match="Conflicting event identity"):
        storage.insert_events(path, [conflicting])
    assert storage.fetch_events(path)[0]["member_sid"] == row["member_sid"]


def test_4732_requires_member_identity():
    base = {
        "timestamp": "2026-01-15T13:00:00Z", "event_id": 4732,
        "host": "PC-A", "user": "Administrators", "source": "synthetic",
        "event_identifier": "1", "member_name": "-", "member_sid": None,
    }
    with pytest.raises(ValueError, match="member_name or member_sid"):
        normalize_event(base)

"""Versioned SQLite storage for normalized MiniSOC events."""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path


SCHEMA_VERSION = 4
LEGACY_COLUMNS = (
    "timestamp", "event_id", "host", "user", "source_ip", "source",
    "event_identifier",
)
METADATA_COLUMNS = (
    "provider", "channel", "domain", "logon_type", "status", "sub_status",
    "workstation_name", "authentication_package",
)
ACCOUNT_COLUMNS = (
    "actor_user", "actor_sid", "actor_domain", "actor_logon_id",
    "target_sid", "member_name", "member_sid",
)
V2_COLUMNS = LEGACY_COLUMNS + METADATA_COLUMNS + ("ingested_at",)
STORED_COLUMNS = V2_COLUMNS + ACCOUNT_COLUMNS
EVENT_COLUMNS = tuple(name for name in STORED_COLUMNS if name != "ingested_at")
LEGACY_SPEC = (
    ("timestamp", "TEXT", 1), ("event_id", "INTEGER", 1),
    ("host", "TEXT", 1), ("user", "TEXT", 1),
    ("source_ip", "TEXT", 0), ("source", "TEXT", 1),
    ("event_identifier", "TEXT", 1),
)

CREATE_EVENTS = """
CREATE TABLE events (
    timestamp TEXT NOT NULL,
    event_id INTEGER NOT NULL,
    host TEXT NOT NULL,
    user TEXT NOT NULL,
    source_ip TEXT,
    source TEXT NOT NULL,
    event_identifier TEXT NOT NULL,
    provider TEXT,
    channel TEXT,
    domain TEXT,
    logon_type INTEGER,
    status TEXT,
    sub_status TEXT,
    workstation_name TEXT,
    authentication_package TEXT,
    ingested_at TEXT,
    actor_user TEXT,
    actor_sid TEXT,
    actor_domain TEXT,
    actor_logon_id TEXT,
    target_sid TEXT,
    member_name TEXT,
    member_sid TEXT,
    UNIQUE (source, event_identifier)
)"""

EXTRA_COLUMN_TYPES = {
    "provider": "TEXT", "channel": "TEXT", "domain": "TEXT",
    "logon_type": "INTEGER", "status": "TEXT", "sub_status": "TEXT",
    "workstation_name": "TEXT", "authentication_package": "TEXT",
    "ingested_at": "TEXT",
}
ACCOUNT_COLUMN_TYPES = {name: "TEXT" for name in ACCOUNT_COLUMNS}
V3_SPEC = LEGACY_SPEC + tuple(
    (name, column_type, 0)
    for name, column_type in (
        list(EXTRA_COLUMN_TYPES.items()) + list(ACCOUNT_COLUMN_TYPES.items())
    )
)

CREATE_ALERTS = """
CREATE TABLE alerts (
    alert_id TEXT PRIMARY KEY,
    alert_fingerprint TEXT NOT NULL UNIQUE,
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    rule_config_fingerprint TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('low','medium','high','critical')),
    status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new','in_progress','escalated','closed')),
    disposition TEXT NOT NULL DEFAULT 'undetermined' CHECK (disposition IN ('undetermined','true_positive','false_positive','benign_positive')),
    host TEXT,
    account TEXT,
    event_time_start TEXT NOT NULL,
    event_time_end TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    detection_context_json TEXT NOT NULL,
    mitre_attack_json TEXT NOT NULL
)"""
CREATE_ALERT_EVIDENCE = """
CREATE TABLE alert_evidence (
    alert_id TEXT NOT NULL REFERENCES alerts(alert_id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL,
    source TEXT NOT NULL,
    event_identifier TEXT NOT NULL,
    event_time TEXT NOT NULL,
    PRIMARY KEY (alert_id, source, event_identifier),
    FOREIGN KEY (source, event_identifier)
        REFERENCES events(source, event_identifier) ON DELETE RESTRICT
)"""
CREATE_ALERT_ACTIVITY = """
CREATE TABLE alert_activity (
    activity_id INTEGER PRIMARY KEY,
    alert_id TEXT NOT NULL REFERENCES alerts(alert_id) ON DELETE CASCADE,
    action TEXT NOT NULL CHECK (action IN ('status','disposition','note')),
    previous_value TEXT,
    new_value TEXT,
    note TEXT,
    created_at TEXT NOT NULL
)"""


def _create_alert_tables(conn):
    conn.execute(CREATE_ALERTS)
    conn.execute(CREATE_ALERT_EVIDENCE)
    conn.execute(CREATE_ALERT_ACTIVITY)
    conn.execute("CREATE INDEX idx_alerts_status_severity ON alerts(status, severity)")
    conn.execute("CREATE INDEX idx_alert_activity_alert ON alert_activity(alert_id, activity_id)")


def _columns(conn):
    return tuple(row[1] for row in conn.execute("PRAGMA table_info(events)"))


def _schema_matches(conn, spec):
    actual = tuple(
        (row[1], row[2].upper(), row[3])
        for row in conn.execute("PRAGMA table_info(events)")
    )
    return actual == spec


def _index_columns(conn, index_name):
    quoted = index_name.replace('"', '""')
    return tuple(row[2] for row in conn.execute(f'PRAGMA index_info("{quoted}")'))


def _has_identity_constraint(conn):
    for index in conn.execute("PRAGMA index_list(events)"):
        if not index[2] or index[3] != "u" or index[4]:
            continue
        columns = _index_columns(conn, index[1])
        if columns == ("source", "event_identifier"):
            return True
    return False


def _version(conn):
    return conn.execute("PRAGMA user_version").fetchone()[0]


def _check_supported_version(conn):
    version = _version(conn)
    if version > SCHEMA_VERSION:
        raise ValueError(f"Unsupported future database schema version: {version}.")
    if version < SCHEMA_VERSION:
        raise ValueError(
            f"Database schema version {version} requires explicit migration; "
            "use migrate_db() on a backed-up copy."
        )
    if not _schema_matches(conn, V3_SPEC) or not _has_identity_constraint(conn):
        raise ValueError("Database event schema does not match MiniSOC V4.")
    expected = {
        "alerts": {"alert_id", "alert_fingerprint", "rule_id", "rule_name",
                   "rule_config_fingerprint", "severity", "status", "disposition",
                   "host", "account", "event_time_start", "event_time_end",
                   "created_at", "updated_at", "detection_context_json", "mitre_attack_json"},
        "alert_evidence": {"alert_id", "ordinal", "source", "event_identifier", "event_time"},
        "alert_activity": {"activity_id", "alert_id", "action", "previous_value",
                           "new_value", "note", "created_at"},
    }
    for table, columns in expected.items():
        actual = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        if actual != columns:
            raise ValueError(f"Database {table} schema does not match MiniSOC V4.")
    alert_info = list(conn.execute("PRAGMA table_info(alerts)"))
    if next(row[5] for row in alert_info if row[1] == "alert_id") != 1:
        raise ValueError("Database alert_id primary key is missing.")
    fingerprint_unique = any(
        index[2] and _index_columns(conn, index[1]) == ("alert_fingerprint",)
        for index in conn.execute("PRAGMA index_list(alerts)")
    )
    if not fingerprint_unique:
        raise ValueError("Database alert_fingerprint uniqueness is missing.")
    evidence_links = {
        (row[2], row[3], row[4])
        for row in conn.execute("PRAGMA foreign_key_list(alert_evidence)")
    }
    activity_links = {
        (row[2], row[3], row[4])
        for row in conn.execute("PRAGMA foreign_key_list(alert_activity)")
    }
    if not {
        ("alerts", "alert_id", "alert_id"),
        ("events", "source", "source"),
        ("events", "event_identifier", "event_identifier"),
    } <= evidence_links or ("alerts", "alert_id", "alert_id") not in activity_links:
        raise ValueError("Database alert foreign keys do not match MiniSOC V4.")


def _create_indexes(conn):
    # Used by fetch_events and future authentication filtering, respectively.
    conn.execute("""CREATE INDEX IF NOT EXISTS idx_events_fetch
        ON events (RTRIM(timestamp, 'Z'), source, event_identifier)""")
    conn.execute("""CREATE INDEX IF NOT EXISTS idx_events_type_time
        ON events (event_id, timestamp)""")


def _check_integrity(conn):
    result = conn.execute("PRAGMA integrity_check").fetchone()[0]
    if result != "ok":
        raise ValueError(f"Database integrity check failed: {result}")
    if conn.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise ValueError("Database foreign key check failed.")


def init_db(db_path):
    """Create V4, or validate V4; never upgrade an existing database."""
    conn = sqlite3.connect(db_path)
    try:
        version = _version(conn)
        columns = _columns(conn)
        object_count = conn.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"
        ).fetchone()[0]
        if not columns and version == 0 and object_count == 0:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(CREATE_EVENTS)
                _create_indexes(conn)
                _create_alert_tables(conn)
                conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
                _check_integrity(conn)
                conn.commit()
            except Exception:
                conn.rollback()
                raise
        else:
            _check_supported_version(conn)
    finally:
        conn.close()


def migrate_db(db_path):
    """Explicitly upgrade a recognizable V1, V2, or V3 database in one transaction.

    The caller owns backup and target selection. This function is never invoked
    by the CLI or init_db.
    """
    conn = sqlite3.connect(Path(db_path).resolve().as_uri() + "?mode=rw", uri=True)
    try:
        version = _version(conn)
        if version == SCHEMA_VERSION:
            _check_supported_version(conn)
            _check_integrity(conn)
            return False
        if version not in (0, 1, 2, 3):
            raise ValueError(f"Unsupported database schema version: {version}.")
        v2_spec = LEGACY_SPEC + tuple(
            (name, column_type, 0)
            for name, column_type in EXTRA_COLUMN_TYPES.items()
        )
        expected = V3_SPEC if version == 3 else v2_spec if version == 2 else LEGACY_SPEC
        if not _schema_matches(conn, expected) or not _has_identity_constraint(conn):
            raise ValueError(f"Legacy database schema does not match MiniSOC V{version or 1}.")
        conn.execute("BEGIN IMMEDIATE")
        try:
            additions = [] if version == 3 else list(ACCOUNT_COLUMN_TYPES.items())
            if version < 2:
                additions = list(EXTRA_COLUMN_TYPES.items()) + additions
            for name, column_type in additions:
                conn.execute(f"ALTER TABLE events ADD COLUMN {name} {column_type}")
            _create_indexes(conn)
            _create_alert_tables(conn)
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            _check_integrity(conn)
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return True
    finally:
        conn.close()


def insert_events(db_path, events):
    """Insert events atomically, skip exact reimports, reject identity conflicts."""
    conn = sqlite3.connect(db_path)
    try:
        _check_supported_version(conn)
        conn.execute("BEGIN IMMEDIATE")
        inserted_count = 0
        try:
            fields = ", ".join(STORED_COLUMNS)
            placeholders = ", ".join("?" for _ in STORED_COLUMNS)
            for event in events:
                values = tuple(event.get(name) for name in EVENT_COLUMNS)
                ingested_at = datetime.now(timezone.utc).isoformat().replace(
                    "+00:00", "Z"
                )
                cursor = conn.execute(
                    f"INSERT INTO events ({fields}) VALUES ({placeholders}) "
                    "ON CONFLICT (source, event_identifier) DO NOTHING",
                    tuple(
                        ingested_at if name == "ingested_at" else event.get(name)
                        for name in STORED_COLUMNS
                    ),
                )
                if cursor.rowcount:
                    inserted_count += 1
                    continue
                existing = conn.execute(
                    f"SELECT {', '.join(EVENT_COLUMNS)} FROM events "
                    "WHERE source = ? AND event_identifier = ?",
                    (event["source"], event["event_identifier"]),
                ).fetchone()
                if existing != values:
                    raise ValueError(
                        "Conflicting event identity: "
                        f"({event['source']!r}, {event['event_identifier']!r})."
                    )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return inserted_count
    finally:
        conn.close()


def fetch_events(db_path):
    """Fetch stored events, including metadata and ingestion time."""
    conn = sqlite3.connect(db_path)
    try:
        _check_supported_version(conn)
        conn.row_factory = sqlite3.Row
        cursor = conn.execute(f"""
            SELECT {', '.join(STORED_COLUMNS)} FROM events
            ORDER BY RTRIM(timestamp, 'Z') ASC, source ASC,
                     event_identifier ASC
        """)
        return [dict(row) for row in cursor.fetchall()]
    finally:
        conn.close()

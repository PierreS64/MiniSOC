import sqlite3


def init_db(db_path):
    """Initialize the events table in the SQLite database."""
    conn = sqlite3.connect(db_path)

    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS events (
                timestamp TEXT NOT NULL,
                event_id INTEGER NOT NULL,
                host TEXT NOT NULL,
                user TEXT NOT NULL,
                source_ip TEXT,
                source TEXT NOT NULL,
                event_identifier TEXT NOT NULL,

                UNIQUE (source, event_identifier)
            );
        """)
        conn.commit()
    finally:
        conn.close()


def insert_events(db_path, events):
    """Insert normalized events and return the number of new rows."""
    conn = sqlite3.connect(db_path)

    try:
        cursor = conn.executemany(
            """
            INSERT INTO events (
                timestamp,
                event_id,
                host,
                user,
                source_ip,
                source,
                event_identifier
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (source, event_identifier) DO NOTHING;
            """,
            [
                (
                    event["timestamp"],
                    event["event_id"],
                    event["host"],
                    event["user"],
                    event["source_ip"],
                    event["source"],
                    event["event_identifier"],
                )
                for event in events
            ],
        )

        inserted_count = cursor.rowcount
        conn.commit()

        return inserted_count

    finally:
        conn.close()


def fetch_events(db_path):
    """Fetch all stored events in chronological order."""
    conn = sqlite3.connect(db_path)

    try:
        conn.row_factory = sqlite3.Row

        cursor = conn.execute("""
            SELECT
                timestamp,
                event_id,
                host,
                user,
                source_ip,
                source,
                event_identifier
            FROM events
            ORDER BY RTRIM(timestamp, 'Z') ASC,
                     source ASC,
                     event_identifier ASC;
        """)

        return [dict(row) for row in cursor.fetchall()]

    finally:
        conn.close()
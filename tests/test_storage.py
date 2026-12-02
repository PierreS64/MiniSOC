from minisoc.storage import init_db, insert_events, fetch_events


def test_event_identifier_is_unique_per_source(tmp_path):
    db_path = tmp_path / "test_storage.db"

    init_db(db_path)

    event_a = {
        "timestamp": "2026-01-15T10:00:00Z",
        "event_id": 4625,
        "host": "WIN-LAB01",
        "user": "admin",
        "source_ip": None,
        "source": "A",
        "event_identifier": "evt-001",
    }

    # Same identifier, different source
    event_b = {**event_a, "source": "B"}

    # Insert event A
    assert insert_events(db_path, [event_a]) == 1

    # Reinsert event A
    assert insert_events(db_path, [event_a]) == 0

    # Insert event B
    assert insert_events(db_path, [event_b]) == 1

    # Verify stored events
    stored_events = fetch_events(db_path)

    assert len(stored_events) == 2

    assert {
        (event["source"], event["event_identifier"])
        for event in stored_events
    } == {
        ("A", "evt-001"),
        ("B", "evt-001"),
    }
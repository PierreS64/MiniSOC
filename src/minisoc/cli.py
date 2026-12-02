import argparse
import json

from minisoc.parsers import load_json_events
from minisoc.normalize import normalize_event
from minisoc.storage import init_db, insert_events, fetch_events
from minisoc.detection import detect_multiple_failed_logins


def main():
    """Run the MiniSOC ingestion and detection pipeline."""
    parser = argparse.ArgumentParser(description="MiniSOC Day 1")

    parser.add_argument(
        "--input",
        required=True,
        help="Path to the JSON event file"
    )

    parser.add_argument(
        "--db",
        required=True,
        help="Path to the SQLite database"
    )

    args = parser.parse_args()

    raw_events = load_json_events(args.input)
    events = [normalize_event(event) for event in raw_events]

    init_db(args.db)
    inserted_count = insert_events(args.db, events)

    stored_events = fetch_events(args.db)
    alerts = detect_multiple_failed_logins(stored_events)

    print(f"Inserted rows: {inserted_count}")
    print(f"Alerts: {len(alerts)}")
    print(json.dumps(alerts, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
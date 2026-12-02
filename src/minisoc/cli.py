import argparse
import json
from pathlib import Path

from minisoc.parsers import load_json_events, load_csv_events, load_xml_events
from minisoc.normalize import normalize_event
from minisoc.storage import init_db, insert_events, fetch_events
from minisoc.detection import detect_multiple_failed_logins
from minisoc.rules import DEFAULT_RULE_PATH, load_rule


def main():
    """Run the MiniSOC ingestion and detection pipeline."""
    parser = argparse.ArgumentParser(description="MiniSOC")

    parser.add_argument(
        "--input",
        required=True,
        help="Path to a JSON, CSV, or Windows Event XML file"
    )

    parser.add_argument(
        "--db",
        required=True,
        help="Path to the SQLite database"
    )

    parser.add_argument(
        "--rule",
        default=str(DEFAULT_RULE_PATH),
        help="Path to a MiniSOC YAML detection rule"
    )

    args = parser.parse_args()
    rule = load_rule(args.rule)

    # Select parser based on file extension
    suffix = Path(args.input).suffix.lower()

    if suffix == ".json":
        raw_events = load_json_events(args.input)
    elif suffix == ".csv":
        raw_events = load_csv_events(args.input)
    elif suffix == ".xml":
        raw_events = load_xml_events(args.input)
    else:
        raise ValueError(
            f"Unsupported input format: {suffix!r}. "
            "Supported formats: .json, .csv, .xml"
        )

    # Shared ingestion and detection pipeline
    events = []
    for index, event in enumerate(raw_events):
        try:
            events.append(normalize_event(event))
        except ValueError as exc:
            raise ValueError(f"Event at index {index}: {exc}") from exc

    init_db(args.db)
    inserted_count = insert_events(args.db, events)

    stored_events = fetch_events(args.db)
    alerts = detect_multiple_failed_logins(stored_events, rule)

    print(f"Inserted rows: {inserted_count}")
    print(f"Alerts: {len(alerts)}")
    print(json.dumps(alerts, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()

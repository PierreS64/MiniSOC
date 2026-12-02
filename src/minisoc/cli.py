import argparse
import json
from pathlib import Path

from minisoc.parsers import load_json_events, load_csv_events, load_xml_events
from minisoc.normalize import normalize_event
from minisoc.storage import init_db, insert_events, fetch_events
from minisoc.detection import detect_events
from minisoc.rules import DEFAULT_RULE_PATH, load_rule
from minisoc.alerts import (
    add_note, change_status, export_alerts, get_alert, get_timeline,
    list_alerts, persist_alerts, set_disposition,
)


def main():
    """Run the MiniSOC ingestion and detection pipeline."""
    parser = argparse.ArgumentParser(description="MiniSOC")

    parser.add_argument(
        "--action", default="ingest",
        choices=("ingest", "list", "show", "status", "disposition", "note",
                 "activity", "timeline", "export"),
        help="Operation to perform (default: ingest)",
    )

    parser.add_argument(
        "--input",
        help="Path to a JSON, CSV, or Windows Event XML file"
    )

    parser.add_argument(
        "--db",
        required=True,
        help="Path to the SQLite database"
    )

    parser.add_argument(
        "--rule",
        action="append",
        help="Bundled DET-001..DET-005 or path to a YAML rule; repeat as needed"
    )
    parser.add_argument("--persist-alerts", action="store_true",
                        help="Persist matched alerts; requires a V4 database")
    parser.add_argument("--alert-id", help="Stored alert ID for detail or triage actions")
    parser.add_argument("--set-status", choices=("new", "in_progress", "escalated", "closed"))
    parser.add_argument("--set-disposition", choices=(
        "undetermined", "true_positive", "false_positive", "benign_positive",
    ))
    parser.add_argument("--note", help="Investigation note or status justification")
    parser.add_argument("--severity", choices=("low", "medium", "high", "critical"))
    parser.add_argument("--rule-id", help="Filter stored alerts by rule ID")
    parser.add_argument("--filter-status", choices=("new", "in_progress", "escalated", "closed"))
    parser.add_argument("--filter-disposition", choices=(
        "undetermined", "true_positive", "false_positive", "benign_positive",
    ))
    parser.add_argument("--context-minutes", type=int, default=0,
                        help="Nearby same-host timeline window (default: evidence only)")
    parser.add_argument("--format", choices=("json", "csv"), help="Export format")
    parser.add_argument("--output", help="New export path; existing files are not overwritten")

    args = parser.parse_args()
    filters = {
        "severity": args.severity, "rule_id": args.rule_id,
        "status": args.filter_status, "disposition": args.filter_disposition,
    }
    if args.action != "ingest":
        if args.action in ("show", "status", "disposition", "note", "activity", "timeline") and not args.alert_id:
            parser.error(f"--alert-id is required for {args.action}.")
        if args.action == "status" and not args.set_status:
            parser.error("--set-status is required for status.")
        if args.action == "disposition" and not args.set_disposition:
            parser.error("--set-disposition is required for disposition.")
        if args.action == "note" and not args.note:
            parser.error("--note is required for note.")
        if args.action == "export" and (not args.output or not args.format):
            parser.error("--output and --format are required for export.")
        if args.action == "list":
            result = list_alerts(args.db, **filters)
        elif args.action == "show":
            result = get_alert(args.db, args.alert_id)
        elif args.action == "status":
            result = change_status(args.db, args.alert_id, args.set_status, note=args.note)
        elif args.action == "disposition":
            result = set_disposition(args.db, args.alert_id, args.set_disposition,
                                     note=args.note)
        elif args.action == "note":
            result = add_note(args.db, args.alert_id, args.note)
        elif args.action == "activity":
            result = get_alert(args.db, args.alert_id)["activity"]
        elif args.action == "timeline":
            result = get_timeline(args.db, args.alert_id,
                                  context_minutes=args.context_minutes)
        else:
            result = {"exported": export_alerts(
                args.db, args.output, args.format, **filters
            ), "path": args.output}
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return

    if args.input is None:
        parser.error("--input is required for ingest.")
    rules = [load_rule(path) for path in (args.rule or [DEFAULT_RULE_PATH])]
    rule_ids = [rule.rule_id for rule in rules]
    if len(rule_ids) != len(set(rule_ids)):
        raise ValueError("Duplicate rule IDs are not allowed.")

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
    alerts = detect_events(stored_events, rules)

    persistence = persist_alerts(args.db, alerts, rules) if args.persist_alerts else None

    print(f"Inserted rows: {inserted_count}")
    print(f"Alerts: {len(alerts)}")
    if persistence is not None:
        print(f"Matched alerts: {persistence['matched']}")
        print(f"Newly persisted alerts: {persistence['new']}")
        print(f"Already existing alerts: {persistence['existing']}")
    print(json.dumps(alerts, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()

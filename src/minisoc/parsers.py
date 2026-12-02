import csv
import json
from pathlib import Path


def load_json_events(path):
    """Load raw events from a JSON file and validate their structure."""
    path = Path(path)

    with path.open("r", encoding="utf-8") as file:
        events = json.load(file)

    if not isinstance(events, list):
        raise ValueError("JSON root must be a list.")

    for index, event in enumerate(events):
        if not isinstance(event, dict):
            raise ValueError(f"Event at index {index} must be an object.")

    return events


def load_csv_events(path):
    """Load CSV events and convert format-specific field types."""
    path = Path(path)
    events = []

    required_headers = {
        "timestamp",
        "event_id",
        "host",
        "user",
        "source",
        "event_identifier",
    }

    with path.open("r", encoding="utf-8", newline="") as file:
        reader = csv.DictReader(file)

        # Validate required headers
        headers = set(reader.fieldnames or [])
        missing_headers = required_headers - headers

        if missing_headers:
            raise ValueError(
                f"Missing required CSV headers: "
                f"{', '.join(sorted(missing_headers))}"
            )

        for row in reader:
            # Reject rows containing more fields than the header
            if None in row:
                raise ValueError(
                    f"Extra fields at CSV line {reader.line_num}: "
                    f"{row[None]!r}"
                )

            # Convert event_id from string to integer
            try:
                row["event_id"] = int(row["event_id"])
            except (ValueError, TypeError) as exc:
                raise ValueError(
                    f"Invalid event_id at CSV line {reader.line_num}: "
                    f"{row['event_id']!r}"
                ) from exc

            # Convert empty or missing source_ip to None
            row["source_ip"] = row.get("source_ip") or None

            events.append(row)

    return events
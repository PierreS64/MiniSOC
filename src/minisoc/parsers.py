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
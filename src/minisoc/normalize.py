from datetime import datetime, timezone


def normalize_event(raw_event):
    """Validate and normalize a single raw event."""

    required_fields = (
        "timestamp",
        "event_id",
        "host",
        "user",
        "source",
        "event_identifier",
    )

    for field in required_fields:
        if field not in raw_event:
            raise ValueError(f"Missing required field: {field}")

    # Validate and normalize timestamp
    timestamp = raw_event["timestamp"]

    if not isinstance(timestamp, str):
        raise ValueError("timestamp must be a string.")

    try:
        dt = datetime.fromisoformat(timestamp)
    except ValueError as exc:
        raise ValueError(
            "timestamp must be a valid ISO 8601 datetime."
        ) from exc

    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("timestamp must include a timezone.")

    timestamp_utc = dt.astimezone(timezone.utc)

    # Validate event_id
    event_id = raw_event["event_id"]

    if type(event_id) is not int:
        raise ValueError("event_id must be an integer.")

    # Validate required string fields
    for field in ("host", "user", "source", "event_identifier"):
        value = raw_event[field]

        if not isinstance(value, str) or not value.strip():
            raise ValueError(
                f"{field} must be a non-empty string."
            )

    # Validate optional source_ip
    source_ip = raw_event.get("source_ip")

    if source_ip is not None and not isinstance(source_ip, str):
        raise ValueError("source_ip must be a string or None.")

    # Return a new dictionary without modifying raw_event
    return {
        "timestamp": timestamp_utc.isoformat().replace("+00:00", "Z"),
        "event_id": event_id,
        "host": raw_event["host"].strip(),
        "user": raw_event["user"].strip(),
        "source_ip": source_ip,
        "source": raw_event["source"],
        "event_identifier": raw_event["event_identifier"],
    }
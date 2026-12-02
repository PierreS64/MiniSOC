from datetime import datetime, timezone


OPTIONAL_TEXT_FIELDS = (
    "provider", "channel", "domain", "status", "sub_status",
    "workstation_name", "authentication_package",
    "actor_user", "actor_sid", "actor_domain", "actor_logon_id",
    "target_sid", "member_name", "member_sid",
)


def _optional_text(value, field):
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a string or None.")
    stripped = value.strip()
    return None if stripped in ("", "-") else stripped


def _logon_type(value):
    if value is None or (isinstance(value, str) and value.strip() in ("", "-")):
        return None
    if type(value) is int:
        number = value
    elif (
        isinstance(value, str)
        and value.strip().isascii()
        and value.strip().isdecimal()
    ):
        number = int(value.strip())
    else:
        raise ValueError("logon_type must be a non-negative integer or None.")
    if not 0 <= number <= 4_294_967_295:
        raise ValueError("logon_type must be a 32-bit unsigned integer or None.")
    return number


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

        if not isinstance(value, str) or value.strip() in ("", "-"):
            raise ValueError(
                f"{field} must be a non-empty string."
            )

    # Validate optional source_ip
    source_ip = raw_event.get("source_ip")

    source_ip = _optional_text(source_ip, "source_ip")

    # Return a new dictionary without modifying raw_event
    result = {
        "timestamp": timestamp_utc.isoformat().replace("+00:00", "Z"),
        "event_id": event_id,
        "host": raw_event["host"].strip(),
        "user": raw_event["user"].strip(),
        "source_ip": source_ip,
        "source": raw_event["source"],
        "event_identifier": raw_event["event_identifier"],
    }
    for field in OPTIONAL_TEXT_FIELDS:
        if field in raw_event:
            result[field] = _optional_text(raw_event[field], field)
    if "logon_type" in raw_event:
        result["logon_type"] = _logon_type(raw_event["logon_type"])
    if event_id == 4732 and not (
        result.get("member_name") or result.get("member_sid")
    ):
        raise ValueError("4732 requires member_name or member_sid.")
    return result

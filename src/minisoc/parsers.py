import csv
import json
from pathlib import Path
import re
from xml.etree.ElementTree import ParseError

from defusedxml.ElementTree import fromstring
from defusedxml.common import DefusedXmlException


WINDOWS_EVENT_NAMESPACE = "http://schemas.microsoft.com/win/2004/08/events/event"
LOG_CLEARED_NAMESPACE = "http://manifests.microsoft.com/win/2004/08/windows/eventlog"
MAX_XML_BYTES = 5_000_000
MAX_XML_EVENTS = 10_000
AUTHENTICATION_EVENT_IDS = frozenset({4624, 4625})
ACCOUNT_EVENT_IDS = frozenset({4720, 4732})
SUPPORTED_EVENT_IDS = AUTHENTICATION_EVENT_IDS | ACCOUNT_EVENT_IDS | {1102}
MAX_TEXT_BYTES = 5_000_000
MAX_TEXT_EVENTS = 10_000
AUTH_DATA_FIELDS = {
    "TargetUserName": "user",
    "IpAddress": "source_ip",
    "TargetDomainName": "domain",
    "LogonType": "logon_type",
    "Status": "status",
    "SubStatus": "sub_status",
    "WorkstationName": "workstation_name",
    "AuthenticationPackageName": "authentication_package",
}
ACCOUNT_DATA_FIELDS = {
    "TargetUserName": "user",
    "TargetDomainName": "domain",
    "TargetSid": "target_sid",
    "SubjectUserName": "actor_user",
    "SubjectUserSid": "actor_sid",
    "SubjectDomainName": "actor_domain",
    "SubjectLogonId": "actor_logon_id",
    "MemberName": "member_name",
    "MemberSid": "member_sid",
}


def _unique_json_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON field: {key!r}.")
        result[key] = value
    return result


def load_json_events(path):
    """Load raw events from a JSON file and validate their structure."""
    path = Path(path)
    if path.stat().st_size > MAX_TEXT_BYTES:
        raise ValueError("JSON input exceeds 5,000,000 bytes.")

    with path.open("r", encoding="utf-8") as file:
        events = json.load(file, object_pairs_hook=_unique_json_pairs)

    if not isinstance(events, list):
        raise ValueError("JSON root must be a list.")
    if len(events) > MAX_TEXT_EVENTS:
        raise ValueError("JSON input exceeds 10,000 events.")

    for index, event in enumerate(events):
        if not isinstance(event, dict):
            raise ValueError(f"Event at index {index} must be an object.")

    return events


def load_csv_events(path):
    """Load CSV events and convert format-specific field types."""
    path = Path(path)
    if path.stat().st_size > MAX_TEXT_BYTES:
        raise ValueError("CSV input exceeds 5,000,000 bytes.")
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
        fieldnames = reader.fieldnames or []
        if len(fieldnames) != len(set(fieldnames)):
            raise ValueError("Duplicate CSV headers are not allowed.")
        headers = set(fieldnames)
        missing_headers = required_headers - headers

        if missing_headers:
            raise ValueError(
                f"Missing required CSV headers: "
                f"{', '.join(sorted(missing_headers))}"
            )

        for row in reader:
            if len(events) >= MAX_TEXT_EVENTS:
                raise ValueError("CSV input exceeds 10,000 events.")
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


def _xml_name(namespace, local_name):
    return f"{{{namespace}}}{local_name}" if namespace else local_name


def _xml_parts(tag):
    if tag.startswith("{"):
        namespace, local_name = tag[1:].split("}", 1)
        return namespace, local_name
    return "", tag


def _required_xml_text(event, namespace, path, label, index):
    element = event.find("/".join(
        _xml_name(namespace, part) for part in path
    ))
    value = element.text.strip() if element is not None and element.text else ""
    if not value:
        raise ValueError(f"XML event at index {index}: missing {label}.")
    return value


def _windows_timestamp(value):
    """Truncate Windows sub-microsecond digits before UTC normalization."""
    match = re.fullmatch(
        r"(?P<base>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
        r"(?:\.(?P<fraction>\d+))?(?P<zone>Z|[+-]\d{2}:\d{2})",
        value,
    )
    if match is None or match["fraction"] is None:
        return value
    fraction = match["fraction"][:6]
    return f"{match['base']}.{fraction}{match['zone']}"


def _log_cleared_data(event, namespace, index):
    """Read the documented 1102 UserData payload, regardless of XML prefix."""
    user_data = event.find(_xml_name(namespace, "UserData"))
    if user_data is None:
        raise ValueError(f"XML event at index {index}: missing UserData/LogFileCleared.")
    payloads = [child for child in user_data if _xml_parts(child.tag)[1] == "LogFileCleared"]
    if len(payloads) != 1 or len(user_data) != 1:
        raise ValueError(f"XML event at index {index}: expected one UserData/LogFileCleared.")
    payload = payloads[0]
    payload_namespace, _ = _xml_parts(payload.tag)
    if payload_namespace not in ("", LOG_CLEARED_NAMESPACE):
        raise ValueError(f"XML event at index {index}: unsupported LogFileCleared namespace.")
    allowed = {
        "SubjectUserSid": "actor_sid", "SubjectUserName": "actor_user",
        "SubjectDomainName": "actor_domain", "SubjectLogonId": "actor_logon_id",
    }
    data = {}
    for child in payload:
        child_namespace, name = _xml_parts(child.tag)
        if child_namespace != payload_namespace or name not in allowed or name in data or len(child):
            raise ValueError(f"XML event at index {index}: invalid LogFileCleared field.")
        data[name] = child.text
    return {field: data.get(name) for name, field in allowed.items()}


def _parse_windows_event(event, index):
    namespace, local_name = _xml_parts(event.tag)
    if local_name != "Event" or namespace not in ("", WINDOWS_EVENT_NAMESPACE):
        raise ValueError(f"XML event at index {index}: unsupported Event element.")

    event_id_text = _required_xml_text(
        event, namespace, ("System", "EventID"), "System/EventID", index
    )
    try:
        event_id = int(event_id_text)
    except ValueError as exc:
        raise ValueError(
            f"XML event at index {index}: invalid System/EventID."
        ) from exc
    if event_id not in SUPPORTED_EVENT_IDS:
        raise ValueError(
            f"XML event at index {index}: unsupported EventID {event_id}; "
            "only 1102, 4624, 4625, 4720 and 4732 are supported."
        )
    field_map = (
        AUTH_DATA_FIELDS if event_id in AUTHENTICATION_EVENT_IDS
        else ACCOUNT_DATA_FIELDS
    )

    time_created = event.find("/".join(
        _xml_name(namespace, part) for part in ("System", "TimeCreated")
    ))
    timestamp = (
        time_created.get("SystemTime", "").strip()
        if time_created is not None else ""
    )
    if not timestamp:
        raise ValueError(
            f"XML event at index {index}: missing System/TimeCreated/@SystemTime."
        )

    host = _required_xml_text(
        event, namespace, ("System", "Computer"), "System/Computer", index
    )
    channel = _required_xml_text(
        event, namespace, ("System", "Channel"), "System/Channel", index
    )
    record_id = _required_xml_text(
        event, namespace, ("System", "EventRecordID"),
        "System/EventRecordID", index,
    )
    if (not record_id.isascii() or not record_id.isdecimal()
            or len(record_id) > 20 or int(record_id) <= 0):
        raise ValueError(
            f"XML event at index {index}: invalid System/EventRecordID."
        )

    data = {}
    data_path = "/".join(
        _xml_name(namespace, part) for part in ("EventData", "Data")
    )
    for field in (() if event_id == 1102 else event.findall(data_path)):
        name = field.get("Name")
        if name in field_map:
            if name in data:
                raise ValueError(
                    f"XML event at index {index}: duplicate EventData/{name}."
                )
            data[name] = field.text

    actor_data = _log_cleared_data(event, namespace, index) if event_id == 1102 else {}
    if event_id == 1102:
        actor_name = (actor_data.get("actor_user") or "").strip()
        actor_sid = (actor_data.get("actor_sid") or "").strip()
        user = actor_name if actor_name != "-" else ""
        if not user and actor_sid != "-":
            user = actor_sid
    else:
        user = (data.get("TargetUserName") or "").strip()
    source_ip = (data.get("IpAddress") or "").strip()

    raw_event = {
        "timestamp": _windows_timestamp(timestamp),
        "event_id": event_id,
        "host": host,
        "user": user if user and user != "-" else None,
        "source_ip": source_ip if source_ip and source_ip != "-" else None,
        "source": f"windows:{host}:{channel}",
        "event_identifier": str(int(record_id)),
    }
    provider_element = event.find("/".join(
        _xml_name(namespace, part) for part in ("System", "Provider")
    ))
    if provider_element is not None:
        raw_event["provider"] = provider_element.get("Name")
    raw_event["channel"] = channel
    if event_id == 1102:
        raw_event.update(actor_data)
        return raw_event
    for xml_name, field_name in field_map.items():
        if field_name in ("user", "source_ip"):
            continue
        if xml_name in data:
            raw_event[field_name] = data[xml_name]
    return raw_event


def load_xml_events(path):
    """Load one Windows Event or a document of direct Event children."""
    path = Path(path)
    with path.open("rb") as file:
        content = file.read(MAX_XML_BYTES + 1)
    if len(content) > MAX_XML_BYTES:
        raise ValueError(f"XML input exceeds {MAX_XML_BYTES} bytes.")

    try:
        root = fromstring(
            content, forbid_dtd=True, forbid_entities=True,
            forbid_external=True,
        )
    except (ParseError, DefusedXmlException) as exc:
        raise ValueError(f"Invalid or unsafe XML input: {exc}") from exc

    namespace, local_name = _xml_parts(root.tag)
    if local_name == "Event":
        nodes = [root]
    elif local_name == "Events" and namespace in ("", WINDOWS_EVENT_NAMESPACE):
        nodes = list(root)
    else:
        raise ValueError("XML root must be Event or Events.")

    if len(nodes) > MAX_XML_EVENTS:
        raise ValueError(f"XML input exceeds {MAX_XML_EVENTS} events.")

    return [_parse_windows_event(event, index) for index, event in enumerate(nodes)]

"""Load and validate MiniSOC's project-specific detection rule format."""

from dataclasses import dataclass
from datetime import date
from pathlib import Path
import re

import yaml


RULE_DATA_DIR = Path(__file__).resolve().parent / "rule_data"
DEFAULT_RULE_PATH = RULE_DATA_DIR / "det_001.yaml"
ALLOWED_SEVERITIES = frozenset({"low", "medium", "high", "critical"})
ALLOWED_GROUP_FIELDS = frozenset({"host", "user", "source_ip"})
MAX_WINDOW_MINUTES = 1440
MAX_RULE_BYTES = 100_000
CORRELATION_FIELDS = (
    "source", "host", "user", "domain", "source_ip", "logon_type",
    "workstation_name", "authentication_package",
)
SEQUENCE_FIELDS = frozenset({
    "rule_id", "name", "description", "enabled", "severity",
    "detection_type", "failure_event_id", "success_event_id",
    "failure_threshold", "window_seconds", "correlate_by",
    "false_positives", "mitre_attack", "attack_metadata",
})
SINGLE_FIELDS = frozenset({
    "rule_id", "name", "description", "enabled", "severity",
    "detection_type", "event_id", "false_positives", "mitre_attack",
    "attack_metadata",
})
REQUIRED_FIELDS = frozenset({
    "rule_id", "enabled", "severity", "event_id", "threshold",
    "window_minutes", "group_by",
})


@dataclass(frozen=True, slots=True)
class DetectionRule:
    """A validated DET-001 configuration."""

    rule_id: str
    enabled: bool
    severity: str
    event_id: int
    threshold: int
    window_minutes: int
    group_by: tuple[str, ...]
    mitre_attack: tuple[str, ...] = ()
    attack_metadata: tuple[dict, ...] = ()


@dataclass(frozen=True, slots=True)
class SequenceRule:
    """A validated DET-002 authentication sequence configuration."""

    rule_id: str
    name: str
    description: str
    enabled: bool
    severity: str
    detection_type: str
    failure_event_id: int
    success_event_id: int
    failure_threshold: int
    window_seconds: int
    correlate_by: tuple[str, ...]
    false_positives: tuple[str, ...]
    mitre_attack: tuple[str, ...]
    attack_metadata: tuple[dict, ...] = ()


@dataclass(frozen=True, slots=True)
class SingleEventRule:
    """A validated account-management event rule."""

    rule_id: str
    name: str
    description: str
    enabled: bool
    severity: str
    detection_type: str
    event_id: int
    false_positives: tuple[str, ...]
    mitre_attack: tuple[str, ...]
    sensitive_groups: tuple[tuple[str, str], ...] = ()
    sensitive_severity: str | None = None
    attack_metadata: tuple[dict, ...] = ()
    required_provider: str | None = None
    required_channel: str | None = None


def _attack_fields(data):
    """Validate optional, locally pinned ATT&CK descriptors against ID list."""
    ids = data.get("mitre_attack", [])
    if not isinstance(ids, list) or any(
        type(value) is not str or re.fullmatch(r"T[0-9]{4}(?:\.[0-9]{3})?", value) is None
        for value in ids
    ) or len(ids) != len(set(ids)):
        raise ValueError("mitre_attack must contain unique ATT&CK technique IDs.")
    mappings = data.get("attack_metadata", [])
    if not isinstance(mappings, list):
        raise ValueError("attack_metadata must be a list.")
    required = {"technique_id", "technique_name", "tactic", "reference_url", "verified_date", "attack_version"}
    for mapping in mappings:
        if not isinstance(mapping, dict) or set(mapping) != required:
            raise ValueError("attack_metadata entries must contain technique_id, technique_name, tactic, reference_url, verified_date and attack_version.")
        if any(type(mapping[key]) is not str or not mapping[key].strip() for key in required):
            raise ValueError("attack_metadata fields must be non-empty strings.")
        technique_id = mapping["technique_id"]
        if technique_id not in ids:
            raise ValueError("attack_metadata technique_id must appear in mitre_attack.")
        if mapping["reference_url"] != "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/":
            raise ValueError("attack_metadata reference_url must be the matching official technique URL.")
        if re.fullmatch(r"v[0-9]+\.[0-9]+", mapping["attack_version"]) is None:
            raise ValueError("attack_metadata attack_version must be vMAJOR.MINOR.")
        if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", mapping["verified_date"]) is None:
            raise ValueError("attack_metadata verified_date must be ISO YYYY-MM-DD.")
        try:
            date.fromisoformat(mapping["verified_date"])
        except ValueError as exc:
            raise ValueError("attack_metadata verified_date must be ISO YYYY-MM-DD.") from exc
    if len(mappings) != len(set(mapping["technique_id"] for mapping in mappings)):
        raise ValueError("attack_metadata contains duplicate technique_id.")
    if mappings and set(ids) != {mapping["technique_id"] for mapping in mappings}:
        raise ValueError("attack_metadata must describe every mitre_attack ID.")
    return tuple(ids), tuple(dict(mapping) for mapping in mappings)


def _validate_severity_and_enabled(data):
    if type(data["enabled"]) is not bool:
        raise ValueError("enabled must be a Boolean.")
    severity = data["severity"]
    if not isinstance(severity, str) or severity not in ALLOWED_SEVERITIES:
        raise ValueError(
            "severity must be one of: " + ", ".join(sorted(ALLOWED_SEVERITIES))
        )


def _validate_threshold_rule(data):
    missing = REQUIRED_FIELDS - data.keys()
    extra = data.keys() - (REQUIRED_FIELDS | {"detection_type", "mitre_attack", "attack_metadata"})
    if missing:
        raise ValueError(f"Missing rule fields: {', '.join(sorted(missing))}")
    if extra:
        raise ValueError(f"Unknown rule fields: {', '.join(sorted(map(str, extra)))}")
    if data.get("detection_type", "threshold") != "threshold":
        raise ValueError("DET-001 detection_type must be threshold.")

    rule_id = data["rule_id"]
    if rule_id != "DET-001":
        raise ValueError("rule_id must be DET-001 for this detector.")

    _validate_severity_and_enabled(data)
    severity = data["severity"]

    for field in ("event_id", "threshold", "window_minutes"):
        value = data[field]
        if type(value) is not int or value <= 0:
            raise ValueError(f"{field} must be a positive integer.")
    if data["window_minutes"] > MAX_WINDOW_MINUTES:
        raise ValueError("window_minutes must not exceed 1440 (24 hours).")

    group_by = data["group_by"]
    if not isinstance(group_by, list) or not group_by:
        raise ValueError("group_by must be a non-empty list.")
    if any(type(field) is not str or field not in ALLOWED_GROUP_FIELDS
           for field in group_by):
        raise ValueError(
            "group_by supports only: " + ", ".join(sorted(ALLOWED_GROUP_FIELDS))
        )
    if len(group_by) != len(set(group_by)):
        raise ValueError("group_by must not contain duplicate fields.")

    attack_ids, attack_metadata = _attack_fields(data)

    return DetectionRule(
        rule_id=rule_id,
        enabled=data["enabled"],
        severity=severity,
        event_id=data["event_id"],
        threshold=data["threshold"],
        window_minutes=data["window_minutes"],
        group_by=tuple(group_by),
        mitre_attack=attack_ids,
        attack_metadata=attack_metadata,
    )


def _validate_sequence_rule(data):
    missing = (SEQUENCE_FIELDS - {"attack_metadata"}) - data.keys()
    extra = data.keys() - SEQUENCE_FIELDS
    if missing:
        raise ValueError(f"Missing rule fields: {', '.join(sorted(missing))}")
    if extra:
        raise ValueError(f"Unknown rule fields: {', '.join(sorted(map(str, extra)))}")
    if data["detection_type"] != "sequence":
        raise ValueError("DET-002 detection_type must be sequence.")
    _validate_severity_and_enabled(data)
    for field in ("name", "description"):
        if not isinstance(data[field], str) or not data[field].strip():
            raise ValueError(f"{field} must be a non-empty string.")
    for field in (
        "failure_event_id", "success_event_id", "failure_threshold",
        "window_seconds",
    ):
        if type(data[field]) is not int or data[field] <= 0:
            raise ValueError(f"{field} must be a positive integer.")
    if data["failure_event_id"] == data["success_event_id"]:
        raise ValueError("failure_event_id and success_event_id must differ.")
    if data["window_seconds"] > 86_400:
        raise ValueError("window_seconds must not exceed 86400.")
    correlate_by = data["correlate_by"]
    if (
        not isinstance(correlate_by, list)
        or len(correlate_by) != len(CORRELATION_FIELDS)
        or any(type(field) is not str for field in correlate_by)
        or len(set(correlate_by)) != len(correlate_by)
        or set(correlate_by) != set(CORRELATION_FIELDS)
    ):
        raise ValueError(
            "correlate_by must contain exactly: "
            + ", ".join(CORRELATION_FIELDS)
        )
    for field in ("false_positives",):
        value = data[field]
        if not isinstance(value, list) or any(
            not isinstance(item, str) or not item.strip() for item in value
        ):
            raise ValueError(f"{field} must be a list of non-empty strings.")
    attack_ids, attack_metadata = _attack_fields(data)
    if not attack_ids:
        raise ValueError("mitre_attack must contain ATT&CK technique IDs.")
    return SequenceRule(
        rule_id="DET-002", name=data["name"],
        description=data["description"], enabled=data["enabled"],
        severity=data["severity"], detection_type="sequence",
        failure_event_id=data["failure_event_id"],
        success_event_id=data["success_event_id"],
        failure_threshold=data["failure_threshold"],
        window_seconds=data["window_seconds"],
        correlate_by=tuple(correlate_by),
        false_positives=tuple(data["false_positives"]),
        mitre_attack=attack_ids,
        attack_metadata=attack_metadata,
    )


def _validate_single_rule(data):
    rule_id = data["rule_id"]
    required = (SINGLE_FIELDS - {"attack_metadata"}) | (
        {"sensitive_groups", "sensitive_severity"}
        if rule_id == "DET-004" else set()
    )
    if rule_id == "DET-005":
        required |= {"required_provider", "required_channel"}
    missing = required - data.keys()
    extra = data.keys() - (required | {"attack_metadata"})
    if missing:
        raise ValueError(f"Missing rule fields: {', '.join(sorted(missing))}")
    if extra:
        raise ValueError(f"Unknown rule fields: {', '.join(sorted(map(str, extra)))}")
    if data["detection_type"] != "single_event":
        raise ValueError("detection_type must be single_event.")
    _validate_severity_and_enabled(data)
    for field in ("name", "description"):
        if not isinstance(data[field], str) or not data[field].strip():
            raise ValueError(f"{field} must be a non-empty string.")
    expected_id = {"DET-003": 4720, "DET-004": 4732, "DET-005": 1102}[rule_id]
    if type(data["event_id"]) is not int or data["event_id"] != expected_id:
        raise ValueError(f"{rule_id} event_id must be {expected_id}.")
    for field in ("false_positives",):
        value = data[field]
        if not isinstance(value, list) or any(
            not isinstance(item, str) or not item.strip() for item in value
        ):
            raise ValueError(f"{field} must be a list of non-empty strings.")
    attack_ids, attack_metadata = _attack_fields(data)
    if not attack_ids:
        raise ValueError("mitre_attack must contain ATT&CK technique IDs.")
    sensitive_groups = ()
    sensitive_severity = None
    if rule_id == "DET-004":
        groups = data["sensitive_groups"]
        if not isinstance(groups, dict) or any(
            not isinstance(sid, str)
            or re.fullmatch(r"S-1-[0-9]+(?:-[0-9]+)+", sid) is None
            or not isinstance(label, str) or not label.strip()
            for sid, label in groups.items()
        ):
            raise ValueError("sensitive_groups must map valid SIDs to labels.")
        sensitive_groups = tuple(sorted(groups.items()))
        sensitive_severity = data["sensitive_severity"]
        if (not isinstance(sensitive_severity, str)
                or sensitive_severity not in ALLOWED_SEVERITIES):
            raise ValueError("sensitive_severity must be a valid severity.")
        severity_order = ("low", "medium", "high", "critical")
        if severity_order.index(sensitive_severity) < severity_order.index(data["severity"]):
            raise ValueError("sensitive_severity must not be lower than severity.")
    if rule_id == "DET-005" and (
        data["required_provider"] != "Microsoft-Windows-Eventlog"
        or data["required_channel"] != "Security"
    ):
        raise ValueError("DET-005 requires Microsoft-Windows-Eventlog provider and Security channel.")
    return SingleEventRule(
        rule_id=rule_id, name=data["name"],
        description=data["description"], enabled=data["enabled"],
        severity=data["severity"], detection_type="single_event",
        event_id=data["event_id"],
        false_positives=tuple(data["false_positives"]),
        mitre_attack=attack_ids,
        sensitive_groups=sensitive_groups,
        sensitive_severity=sensitive_severity,
        attack_metadata=attack_metadata,
        required_provider=data.get("required_provider"),
        required_channel=data.get("required_channel"),
    )


def validate_rule(data: object) -> DetectionRule | SequenceRule | SingleEventRule:
    """Validate a project-specific threshold, sequence, or single-event rule."""
    if not isinstance(data, dict):
        raise ValueError("Rule configuration must be a YAML mapping.")
    rule_id = data.get("rule_id")
    if rule_id == "DET-002":
        if "detection_type" not in data:
            raise ValueError("rule_id DET-002 requires detection_type: sequence.")
        return _validate_sequence_rule(data)
    if rule_id in ("DET-003", "DET-004", "DET-005"):
        return _validate_single_rule(data)
    if rule_id == "DET-001" or rule_id is None:
        return _validate_threshold_rule(data)
    raise ValueError("rule_id must be DET-001 through DET-005.")


class _UniqueKeySafeLoader(yaml.SafeLoader):
    """Use safe YAML tags and reject ambiguous duplicate mapping keys."""

    def construct_mapping(self, node, deep=False):
        self.flatten_mapping(node)
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            try:
                duplicate = key in result
            except TypeError as exc:
                raise yaml.constructor.ConstructorError(
                    "while reading a rule mapping", node.start_mark,
                    "unhashable mapping key", key_node.start_mark,
                ) from exc
            if duplicate:
                raise yaml.constructor.ConstructorError(
                    "while reading a rule mapping", node.start_mark,
                    f"duplicate YAML key: {key!r}", key_node.start_mark,
                )
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def load_rule(
    path: str | Path = DEFAULT_RULE_PATH,
) -> DetectionRule | SequenceRule | SingleEventRule:
    """Parse one YAML rule safely and validate its complete schema."""
    if isinstance(path, str) and re.fullmatch(r"DET-00[1-5]", path):
        path = RULE_DATA_DIR / f"det_{path[-3:]}.yaml"
    path = Path(path)
    try:
        if path.stat().st_size > MAX_RULE_BYTES:
            raise ValueError("YAML rule exceeds 100,000 bytes.")
        with path.open("r", encoding="utf-8") as file:
            data = yaml.load(file, Loader=_UniqueKeySafeLoader)
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML rule at {path}: {exc}") from exc
    except UnicodeError as exc:
        raise ValueError(f"Invalid rule encoding at {path}: {exc}") from exc
    except OSError as exc:
        raise ValueError(f"Cannot read rule at {path}: {exc}") from exc

    return validate_rule(data)

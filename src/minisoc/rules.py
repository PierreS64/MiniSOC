"""Load and validate MiniSOC's project-specific detection rule format."""

from dataclasses import dataclass
from pathlib import Path

import yaml


DEFAULT_RULE_PATH = Path(__file__).resolve().parents[2] / "rules" / "det_001.yaml"
ALLOWED_SEVERITIES = frozenset({"low", "medium", "high", "critical"})
ALLOWED_GROUP_FIELDS = frozenset({"host", "user", "source_ip"})
MAX_WINDOW_MINUTES = 1440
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


def validate_rule(data: object) -> DetectionRule:
    """Reject incomplete or unsupported rule configuration."""
    if not isinstance(data, dict):
        raise ValueError("Rule configuration must be a YAML mapping.")

    missing = REQUIRED_FIELDS - data.keys()
    extra = data.keys() - REQUIRED_FIELDS
    if missing:
        raise ValueError(f"Missing rule fields: {', '.join(sorted(missing))}")
    if extra:
        raise ValueError(f"Unknown rule fields: {', '.join(sorted(map(str, extra)))}")

    rule_id = data["rule_id"]
    if rule_id != "DET-001":
        raise ValueError("rule_id must be DET-001 for this detector.")

    if type(data["enabled"]) is not bool:
        raise ValueError("enabled must be a Boolean.")

    severity = data["severity"]
    if not isinstance(severity, str) or severity not in ALLOWED_SEVERITIES:
        raise ValueError(
            "severity must be one of: " + ", ".join(sorted(ALLOWED_SEVERITIES))
        )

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

    return DetectionRule(
        rule_id=rule_id,
        enabled=data["enabled"],
        severity=severity,
        event_id=data["event_id"],
        threshold=data["threshold"],
        window_minutes=data["window_minutes"],
        group_by=tuple(group_by),
    )


def load_rule(path: str | Path = DEFAULT_RULE_PATH) -> DetectionRule:
    """Parse one YAML rule safely and validate its complete schema."""
    path = Path(path)
    try:
        with path.open("r", encoding="utf-8") as file:
            data = yaml.safe_load(file)
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML rule at {path}: {exc}") from exc
    except UnicodeError as exc:
        raise ValueError(f"Invalid rule encoding at {path}: {exc}") from exc
    except OSError as exc:
        raise ValueError(f"Cannot read rule at {path}: {exc}") from exc

    return validate_rule(data)

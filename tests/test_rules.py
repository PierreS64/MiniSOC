import pytest

from minisoc.rules import DetectionRule, load_rule, validate_rule


BASE_RULE = {
    "rule_id": "DET-001",
    "enabled": True,
    "severity": "medium",
    "event_id": 4625,
    "threshold": 3,
    "window_minutes": 5,
    "group_by": ["host", "user"],
}


def test_default_rule_is_loaded_and_validated():
    rule = load_rule()

    assert isinstance(rule, DetectionRule)
    assert (rule.rule_id, rule.event_id, rule.threshold) == (
        "DET-001", 4625, 3
    )
    assert rule.window_minutes == 5
    assert rule.group_by == ("host", "user")


@pytest.mark.parametrize(
    "change, error",
    [
        ({"rule_id": "DET-002"}, "rule_id"),
        ({"enabled": "yes"}, "enabled"),
        ({"severity": "urgent"}, "severity"),
        ({"event_id": True}, "event_id"),
        ({"event_id": 0}, "event_id"),
        ({"threshold": True}, "threshold"),
        ({"threshold": 0}, "threshold"),
        ({"window_minutes": False}, "window_minutes"),
        ({"window_minutes": -1}, "window_minutes"),
        ({"window_minutes": 1441}, "window_minutes"),
        ({"group_by": []}, "group_by"),
        ({"group_by": ["host", "host"]}, "duplicate"),
        ({"group_by": ["timestamp"]}, "group_by"),
    ],
)
def test_invalid_rule_fields_are_rejected(change, error):
    with pytest.raises(ValueError, match=error):
        validate_rule({**BASE_RULE, **change})


def test_missing_and_unknown_fields_are_rejected():
    without_threshold = {
        key: value for key, value in BASE_RULE.items()
        if key != "threshold"
    }
    with pytest.raises(ValueError, match="Missing rule fields: threshold"):
        validate_rule(without_threshold)

    with pytest.raises(ValueError, match="Unknown rule fields: typo"):
        validate_rule({**BASE_RULE, "typo": 1})


@pytest.mark.parametrize("content", ["", "- one\n- two\n"])
def test_non_mapping_yaml_is_rejected(tmp_path, content):
    path = tmp_path / "rule.yaml"
    path.write_text(content, encoding="utf-8")

    with pytest.raises(ValueError, match="YAML mapping"):
        load_rule(path)


def test_malformed_yaml_is_rejected(tmp_path):
    path = tmp_path / "rule.yaml"
    path.write_text("group_by: [host\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid YAML rule"):
        load_rule(path)


def test_python_object_yaml_tag_is_rejected(tmp_path):
    path = tmp_path / "rule.yaml"
    path.write_text(
        "!!python/object/apply:builtins.str [hello]", encoding="utf-8"
    )

    with pytest.raises(ValueError, match="Invalid YAML rule"):
        load_rule(path)


def test_missing_rule_file_reports_path(tmp_path):
    path = tmp_path / "missing.yaml"

    with pytest.raises(ValueError, match="Cannot read rule"):
        load_rule(path)

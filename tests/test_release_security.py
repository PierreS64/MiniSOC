"""Release-critical packaged rules and bounded input validation."""

from pathlib import Path

import pytest

from minisoc.parsers import (
    MAX_TEXT_BYTES, MAX_TEXT_EVENTS, load_csv_events, load_json_events,
)
from minisoc.rules import DEFAULT_RULE_PATH, MAX_RULE_BYTES, RULE_DATA_DIR, load_rule


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("number", range(1, 6))
def test_bundled_rule_matches_repository_rule(number):
    filename = f"det_{number:03d}.yaml"
    assert (RULE_DATA_DIR / filename).read_bytes() == (ROOT / "rules" / filename).read_bytes()
    assert load_rule(f"DET-{number:03d}").rule_id == f"DET-{number:03d}"
    if number == 1:
        assert DEFAULT_RULE_PATH == RULE_DATA_DIR / filename


def test_duplicate_yaml_keys_are_rejected_at_top_level_and_nested(tmp_path):
    top = tmp_path / "top.yaml"
    top.write_text(DEFAULT_RULE_PATH.read_text(encoding="utf-8")
                   + "\nseverity: critical\n", encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate YAML key"):
        load_rule(top)

    nested = tmp_path / "nested.yaml"
    content = (ROOT / "rules" / "det_004.yaml").read_text(encoding="utf-8")
    content = content.replace(
        "  S-1-5-32-544: Administrators",
        "  S-1-5-32-544: Administrators\n  S-1-5-32-544: Duplicate",
    )
    nested.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate YAML key"):
        load_rule(nested)


def test_oversized_yaml_rule_is_rejected_before_parsing(tmp_path):
    path = tmp_path / "large.yaml"
    path.write_bytes(b"#" * (MAX_RULE_BYTES + 1))
    with pytest.raises(ValueError, match="exceeds"):
        load_rule(path)


@pytest.mark.parametrize("loader, suffix", [
    (load_json_events, ".json"), (load_csv_events, ".csv"),
])
def test_oversized_text_log_is_rejected_before_parsing(tmp_path, loader, suffix):
    path = tmp_path / ("large" + suffix)
    path.write_bytes(b" " * (MAX_TEXT_BYTES + 1))
    with pytest.raises(ValueError, match="exceeds"):
        loader(path)


def test_json_event_count_limit(tmp_path):
    path = tmp_path / "many.json"
    path.write_text("[" + ",".join("{}" for _ in range(MAX_TEXT_EVENTS + 1))
                    + "]", encoding="utf-8")
    with pytest.raises(ValueError, match="10,000 events"):
        load_json_events(path)


def test_csv_event_count_limit(tmp_path):
    path = tmp_path / "many.csv"
    path.write_text(
        "timestamp,event_id,host,user,source,event_identifier\n"
        + "2026-01-15T10:00:00Z,4625,PC-A,admin,synthetic,x\n" * (MAX_TEXT_EVENTS + 1),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="10,000 events"):
        load_csv_events(path)


def test_duplicate_json_field_is_rejected_before_normalization(tmp_path):
    path = tmp_path / "duplicate.json"
    path.write_text('[{"event_id":4625,"event_id":4624}]', encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate JSON field: 'event_id'"):
        load_json_events(path)


def test_duplicate_csv_header_is_rejected_before_row_mapping(tmp_path):
    path = tmp_path / "duplicate.csv"
    path.write_text(
        "timestamp,event_id,host,user,source,event_identifier,source\n"
        "2026-01-15T10:00:00Z,4625,PC-A,admin,A,x,B\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Duplicate CSV headers"):
        load_csv_events(path)

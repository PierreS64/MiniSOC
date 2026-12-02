import runpy
from pathlib import Path

import pytest

from minisoc.parsers import load_xml_events


ROOT = Path(__file__).resolve().parents[1]
PREPARE = runpy.run_path(str(ROOT / "scripts" / "prepare_splunk_xml.py"))[
    "prepare_auth_xml"
]
SINGLE_XML = (
    ROOT / "samples" / "synthetic" / "failed_login_single.xml"
).read_text(encoding="utf-8").split("?>", 1)[1].strip()


def test_conversion_wraps_fragments_and_filters_non_auth_events(tmp_path):
    source = tmp_path / "fragments.log"
    destination = tmp_path / "auth.xml"
    source.write_text(
        SINGLE_XML + "\n" + SINGLE_XML.replace(
            "<EventID>4625</EventID>", "<EventID>4688</EventID>"
        ),
        encoding="utf-8",
    )

    counts = PREPARE(source, destination)

    assert counts == {"4625": 1, "4688": 1}
    events = load_xml_events(destination)
    assert len(events) == 1
    assert events[0]["event_id"] == 4625

    with pytest.raises(FileExistsError):
        PREPARE(source, destination)


def test_conversion_rejects_unsafe_fragments(tmp_path):
    source = tmp_path / "unsafe.log"
    destination = tmp_path / "auth.xml"
    source.write_text(
        '<!DOCTYPE Event [<!ENTITY x "expanded">]>' + SINGLE_XML,
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Invalid or unsafe XML fragments"):
        PREPARE(source, destination)
    assert not destination.exists()

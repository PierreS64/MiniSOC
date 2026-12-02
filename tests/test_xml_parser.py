from pathlib import Path

import pytest
from defusedxml.common import DTDForbidden

from minisoc.normalize import normalize_event
from minisoc.parsers import MAX_XML_BYTES, MAX_XML_EVENTS, load_xml_events


SAMPLES = Path(__file__).resolve().parents[1] / "samples" / "synthetic"
SINGLE_XML = (SAMPLES / "failed_login_single.xml").read_text(encoding="utf-8")


def test_single_namespaced_event_maps_named_fields_and_precision():
    events = load_xml_events(SAMPLES / "failed_login_single.xml")

    assert len(events) == 1
    event = events[0]
    assert event["event_id"] == 4625
    assert event["timestamp"] == "2026-01-15T10:00:00.123456Z"
    assert event["host"] == "WIN-LAB01"
    assert event["user"] == "admin"
    assert event["source_ip"] == "192.0.2.10"
    assert event["source"] == "windows:WIN-LAB01:Security"
    assert event["event_identifier"] == "1001"
    assert normalize_event(event)["timestamp"] == event["timestamp"]


def test_multiple_events_include_4624_and_nullable_ips():
    events = load_xml_events(SAMPLES / "failed_logins.xml")

    assert [event["event_id"] for event in events] == [4625, 4625, 4625, 4624]
    assert [event["source_ip"] for event in events] == [
        "192.0.2.10", None, None, None
    ]
    assert all(normalize_event(event) for event in events)


def test_unnamespaced_event_is_supported(tmp_path):
    path = tmp_path / "plain.xml"
    path.write_text(
        SINGLE_XML.replace(
            ' xmlns="http://schemas.microsoft.com/win/2004/08/events/event"',
            "",
        ),
        encoding="utf-8",
    )

    assert load_xml_events(path)[0]["event_identifier"] == "1001"


@pytest.mark.parametrize("user_text", [None, "", "-", "   "])
def test_missing_or_placeholder_user_is_not_fabricated(tmp_path, user_text):
    xml = SINGLE_XML
    if user_text is None:
        xml = xml.replace('<Data Name="TargetUserName">admin</Data>', "")
    else:
        xml = xml.replace(
            '<Data Name="TargetUserName">admin</Data>',
            f'<Data Name="TargetUserName">{user_text}</Data>',
        )
    path = tmp_path / "missing_user.xml"
    path.write_text(xml, encoding="utf-8")

    event = load_xml_events(path)[0]
    assert event["user"] is None
    with pytest.raises(ValueError, match="user"):
        normalize_event(event)


@pytest.mark.parametrize("ip_text", [None, "", "-", "   "])
def test_missing_or_placeholder_ip_becomes_none(tmp_path, ip_text):
    xml = SINGLE_XML
    if ip_text is None:
        xml = xml.replace('<Data Name="IpAddress">192.0.2.10</Data>', "")
    else:
        xml = xml.replace(
            '<Data Name="IpAddress">192.0.2.10</Data>',
            f'<Data Name="IpAddress">{ip_text}</Data>',
        )
    path = tmp_path / "missing_ip.xml"
    path.write_text(xml, encoding="utf-8")

    assert load_xml_events(path)[0]["source_ip"] is None


@pytest.mark.parametrize(
    "old, label",
    [
        ("<EventID>4625</EventID>", "System/EventID"),
        ('<TimeCreated SystemTime="2026-01-15T10:00:00.123456789Z" />',
         "TimeCreated"),
        ("<Computer>WIN-LAB01</Computer>", "System/Computer"),
        ("<Channel>Security</Channel>", "System/Channel"),
        ("<EventRecordID>1001</EventRecordID>", "System/EventRecordID"),
    ],
)
def test_missing_required_system_field_is_rejected(tmp_path, old, label):
    path = tmp_path / "missing_field.xml"
    path.write_text(SINGLE_XML.replace(old, ""), encoding="utf-8")

    with pytest.raises(ValueError, match=label):
        load_xml_events(path)


def test_unsupported_event_id_is_rejected(tmp_path):
    path = tmp_path / "other_event.xml"
    path.write_text(
        SINGLE_XML.replace("<EventID>4625</EventID>", "<EventID>4688</EventID>"),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="unsupported EventID 4688"):
        load_xml_events(path)


@pytest.mark.parametrize(
    "xml",
    [
        "<Events><Event></Events>",
        SINGLE_XML.replace(
            '?>', '?>\n<!DOCTYPE Event [<!ENTITY x "expanded">]>', 1
        ),
        SINGLE_XML.replace(
            '?>',
            '?>\n<!DOCTYPE Event SYSTEM "file:///C:/Windows/win.ini">',
            1,
        ),
    ],
)
def test_malformed_or_unsafe_xml_is_rejected(tmp_path, xml):
    path = tmp_path / "unsafe.xml"
    path.write_text(xml, encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid or unsafe XML input"):
        load_xml_events(path)


def test_oversized_xml_is_rejected_before_parsing(tmp_path):
    path = tmp_path / "oversized.xml"
    path.write_bytes(b"x" * (MAX_XML_BYTES + 1))

    with pytest.raises(ValueError, match="exceeds"):
        load_xml_events(path)


def test_too_many_events_are_rejected(tmp_path):
    path = tmp_path / "too_many.xml"
    path.write_text(
        "<Events>" + "<Event />" * (MAX_XML_EVENTS + 1) + "</Events>",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="exceeds 10000 events"):
        load_xml_events(path)


def test_dtd_is_explicitly_forbidden(tmp_path):
    path = tmp_path / "dtd.xml"
    path.write_text(
        SINGLE_XML.replace(
            '?>', '?>\n<!DOCTYPE Event [<!ENTITY x "expanded">]>', 1
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Invalid or unsafe XML input") as exc:
        load_xml_events(path)
    assert isinstance(exc.value.__cause__, DTDForbidden)


def test_concatenated_documents_are_not_accepted(tmp_path):
    path = tmp_path / "fragments.xml"
    event_fragment = SINGLE_XML.split("?>", 1)[1]
    path.write_text(event_fragment + event_fragment, encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid or unsafe XML input"):
        load_xml_events(path)


def test_xml_wrapper_rejects_other_children(tmp_path):
    path = tmp_path / "other_child.xml"
    path.write_text("<Events><Metadata /></Events>", encoding="utf-8")

    with pytest.raises(ValueError, match="unsupported Event element"):
        load_xml_events(path)


def test_duplicate_target_username_is_rejected(tmp_path):
    path = tmp_path / "duplicate_user.xml"
    path.write_text(
        SINGLE_XML.replace(
            '<Data Name="TargetUserName">admin</Data>',
            '<Data Name="TargetUserName">admin</Data>'
            '<Data Name="TargetUserName">guest</Data>',
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="duplicate EventData/TargetUserName"):
        load_xml_events(path)

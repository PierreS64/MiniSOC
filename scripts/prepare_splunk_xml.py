"""Convert the documented Splunk XML-fragment log to one auth-event XML file."""

import argparse
from collections import Counter
from pathlib import Path
from xml.etree import ElementTree
from xml.etree.ElementTree import ParseError

from defusedxml.ElementTree import fromstring
from defusedxml.common import DefusedXmlException


NAMESPACE = "http://schemas.microsoft.com/win/2004/08/events/event"
EVENT_TAG = f"{{{NAMESPACE}}}Event"
EVENT_ID_TAG = f"{{{NAMESPACE}}}System/{{{NAMESPACE}}}EventID"
MAX_SOURCE_BYTES = 5_000_000
AUTH_EVENT_IDS = frozenset({"4624", "4625"})


def prepare_auth_xml(source: Path, destination: Path) -> Counter:
    """Wrap Splunk XML fragments and retain authentication events only."""
    with source.open("rb") as file:
        content = file.read(MAX_SOURCE_BYTES + 1)
    if len(content) > MAX_SOURCE_BYTES:
        raise ValueError(f"Source log exceeds {MAX_SOURCE_BYTES} bytes.")

    try:
        root = fromstring(
            b"<Events>" + content + b"</Events>",
            forbid_dtd=True, forbid_entities=True, forbid_external=True,
        )
    except (ParseError, DefusedXmlException) as exc:
        raise ValueError(f"Invalid or unsafe XML fragments: {exc}") from exc

    counts = Counter()
    output = ElementTree.Element("Events")
    for index, event in enumerate(root):
        if event.tag != EVENT_TAG:
            raise ValueError(f"Unexpected element at index {index}.")
        event_id = event.findtext(EVENT_ID_TAG)
        counts[event_id] += 1
        if event_id in AUTH_EVENT_IDS:
            output.append(event)

    if len(output) == 0:
        raise ValueError("Source log contains no Event ID 4624 or 4625 records.")

    with destination.open("xb") as file:
        ElementTree.ElementTree(output).write(
            file, encoding="utf-8", xml_declaration=True
        )
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()

    counts = prepare_auth_xml(args.input, args.output)
    print(f"Source events: {sum(counts.values())}")
    print(f"Event ID 4624: {counts['4624']}")
    print(f"Event ID 4625: {counts['4625']}")
    print(f"Converted XML: {args.output}")


if __name__ == "__main__":
    main()

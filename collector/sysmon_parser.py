import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath

from normalization.schemas import CanonicalEvent


INPUT_FILE = Path("data/raw/sysmon/events.xml")
OUTPUT_FILE = Path("data/normalized/sysmon_events.jsonl")

NS = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}

EVENT_TYPES = {
    1: "PROCESS_CREATE",
    3: "NETWORK_CONNECT",
    11: "FILE_CREATE",
    12: "REGISTRY_CREATE",
    13: "REGISTRY_VALUE_SET",
    14: "REGISTRY_RENAME",
    22: "DNS_QUERY",
}


def parse_timestamp(value: str) -> datetime:
    return datetime.fromisoformat(
        value.replace("Z", "+00:00")
    ).astimezone(timezone.utc)


def to_int(value):
    if value is None:
        return None

    try:
        return int(value)
    except (ValueError, TypeError):
        return None


def process_name_from_path(value):
    if not value:
        return None

    return PureWindowsPath(value).name


def split_events(raw_text: str):
    return re.findall(
        r"<Event\b[\s\S]*?</Event>",
        raw_text
    )


def extract_event(xml_text: str):

    root = ET.fromstring(xml_text)

    system = root.find("e:System", NS)

    if system is None:
        return None

    event_id_element = system.find("e:EventID", NS)

    if event_id_element is None:
        return None

    source_event_id = to_int(event_id_element.text)

    if source_event_id not in EVENT_TYPES:
        return None

    event_record_element = system.find(
        "e:EventRecordID",
        NS
    )

    event_record_id = to_int(
        event_record_element.text
        if event_record_element is not None
        else None
    )

    time_created = system.find(
        "e:TimeCreated",
        NS
    )

    timestamp = None

    if time_created is not None:
        timestamp = time_created.attrib.get("SystemTime")

    if not timestamp:
        return None

    computer = system.find(
        "e:Computer",
        NS
    )

    host = (
        computer.text
        if computer is not None
        else "UNKNOWN"
    )

    data = {}

    for item in root.findall(
        "e:EventData/e:Data",
        NS
    ):
        name = item.attrib.get("Name")

        if name:
            data[name] = item.text

    return {
        "source_event_id": source_event_id,
        "event_record_id": event_record_id,
        "timestamp": timestamp,
        "host": host,
        "data": data,
    }


def convert_to_canonical(parsed):

    source_id = parsed["source_event_id"]
    data = parsed["data"]

    event_record_id = parsed["event_record_id"]

    event_id = (
        f"sysmon-{event_record_id}"
        if event_record_id is not None
        else f"sysmon-{source_id}-{parsed['timestamp']}"
    )

    destination_port = to_int(
        data.get("DestinationPort")
    )

    source_port = to_int(
        data.get("SourcePort")
    )

    process_guid = data.get("ProcessGuid")

    parent_process_guid = data.get(
        "ParentProcessGuid"
    )

    process_id = to_int(
        data.get("ProcessId")
    )

    parent_pid = to_int(
        data.get("ParentProcessId")
    )

    image = data.get("Image")

    parent_image = data.get(
        "ParentImage"
    )

    return CanonicalEvent(

        event_id=event_id,

        source_event_record_id=event_record_id,

        timestamp=parse_timestamp(
            parsed["timestamp"]
        ),

        event_type=EVENT_TYPES[source_id],

        host=parsed["host"],

        user=data.get("User"),

        process_guid=process_guid,

        parent_process_guid=parent_process_guid,

        process_name=process_name_from_path(
            image
        ),

        process_id=process_id,

        parent_process=process_name_from_path(
            parent_image
        ),

        parent_pid=parent_pid,

        command_line=data.get(
            "CommandLine"
        ),

        parent_command_line=data.get(
            "ParentCommandLine"
        ),

        image_path=image,

        hash=data.get("Hashes"),

        source="Sysmon",

        event_id_source=source_id,

        destination_ip=data.get(
            "DestinationIp"
        ),

        destination_port=destination_port,

        source_ip=data.get(
            "SourceIp"
        ),

        source_port=source_port,

        file_path=data.get(
            "TargetFilename"
        ),

        registry_object=data.get(
            "TargetObject"
        ),

        registry_details=data.get(
            "Details"
        ),

        dns_query=data.get(
            "QueryName"
        ),

        dns_results=data.get(
            "QueryResults"
        ),

        raw_fields=data
    )


def main():

    if not INPUT_FILE.exists():

        raise FileNotFoundError(
            f"Input file not found: {INPUT_FILE}"
        )

    raw_text = INPUT_FILE.read_text(
        encoding="utf-8",
        errors="ignore"
    )

    xml_events = split_events(
        raw_text
    )

    print(
        f"Raw XML events found: {len(xml_events)}"
    )

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    counts = {}

    total = 0

    with OUTPUT_FILE.open(
        "w",
        encoding="utf-8"
    ) as output:

        for xml_event in xml_events:

            try:

                parsed = extract_event(
                    xml_event
                )

                if parsed is None:
                    continue

                canonical = convert_to_canonical(
                    parsed
                )

                output.write(
                    canonical.model_dump_json()
                    + "\n"
                )

                total += 1

                event_type = canonical.event_type

                counts[event_type] = (
                    counts.get(event_type, 0)
                    + 1
                )

            except Exception as error:

                print(
                    f"Skipping event: {error}"
                )

    print()
    print("========== ForensiGraph Parser ==========")
    print(f"Canonical events written: {total}")
    print()

    for event_type, count in sorted(
        counts.items()
    ):
        print(
            f"{event_type}: {count}"
        )

    print()
    print(
        f"Output: {OUTPUT_FILE}"
    )


if __name__ == "__main__":
    main()
"""Read a narrow set of attributable records from Windows Security XML exports."""
from __future__ import annotations

from datetime import datetime
import re
import xml.etree.ElementTree as ET
from xml.parsers import expat

from .model import Document, observation, redact
from .scope import normalize_host


_NS = "http://schemas.microsoft.com/win/2004/08/events/event"
_PREFIX = "{" + _NS + "}"
_PROVIDER = "Microsoft-Windows-Security-Auditing"
_TYPES = {"4624": ("user", "Successful logon"), "4697": ("application", "Service installed"),
          "6416": ("device", "External device recognized")}
_SYSTEM_TIME = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})"
                          r"(?:\.[0-9]{1,9})?(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])")


class _RootFound(Exception):
    pass


class _UnsafeXML(Exception):
    pass


def is_event_xml(text: str) -> bool:
    """Inspect only the root name or DOCTYPE, before processing its contents."""
    def found(name: str, *args) -> None:
        raise _RootFound(name)

    parser = expat.ParserCreate()
    parser.StartElementHandler = found
    parser.StartDoctypeDeclHandler = found
    try:
        parser.Parse(text, True)
    except _RootFound as root:
        return root.args[0].split(":")[-1] in {"Events", "Event"}
    except (expat.ExpatError, ValueError, LookupError):
        pass
    return False


def _one(parent: ET.Element, tag: str) -> ET.Element:
    matches = parent.findall(_PREFIX + tag)
    if len(matches) != 1:
        raise ValueError(f"Expected one {tag} element.")
    return matches[0]


def _field(parent: ET.Element, tag: str) -> str:
    return (_one(parent, tag).text or "").strip()


def _timestamp(value: str) -> str:
    match = _SYSTEM_TIME.fullmatch(value)
    try:
        if match is None:
            raise ValueError
        # Preserve event subsecond precision independently of Python's datetime
        # resolution and version-specific fromisoformat fractional parsing.
        datetime.fromisoformat(match[1] + match[2].replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("TimeCreated requires a valid SystemTime and UTC offset.") from None
    return value


def _event_value(event: ET.Element, event_id: str) -> str:
    wanted_fields = {"4624": ("TargetDomainName", "TargetUserName"), "4697": ("ServiceName",),
                     "6416": ("DeviceDescription", "DeviceId")}[event_id]
    fields = {}
    for field in _one(event, "EventData").iterfind(_PREFIX + "Data"):
        key = field.get("Name")
        if key in wanted_fields:
            if key in fields or len(field) or len(field.text or "") > 2000:
                raise ValueError(f"Malformed or repeated EventData field {key}.")
            value = (field.text or "").strip()
            fields[key] = "" if value == "-" else value
    if event_id == "4624":
        value = fields.get("TargetUserName", "")
        if value and fields.get("TargetDomainName"):
            value = fields["TargetDomainName"] + "\\" + value
    else:
        value = next((fields[key] for key in wanted_fields if fields.get(key)), "")
    if not value or len(value) > 2000:
        raise ValueError("Missing or oversized account, service, or device value.")
    return redact(value)


def _record(event: ET.Element, doc: Document, line: int) -> dict | None:
    system = _one(event, "System")
    provider = _one(system, "Provider").get("Name", "")
    channel = _field(system, "Channel")
    event_id = _field(system, "EventID")
    if not provider or not channel or not event_id.isdecimal():
        raise ValueError("Provider, channel and numeric event ID are required.")
    if provider != _PROVIDER or channel != "Security" or event_id not in _TYPES:
        return None
    computer = _field(system, "Computer")
    try:
        if "/" in computer or "%" in computer:
            raise ValueError
        host = normalize_host(computer)
    except ValueError:
        raise ValueError("Computer must identify one literal host.") from None
    record_id = _field(system, "EventRecordID")
    if not re.fullmatch(r"[0-9]{1,20}", record_id) or int(record_id) >= 2**64:
        raise ValueError("EventRecordID must be an unsigned 64-bit integer.")
    stamp = _timestamp(_one(system, "TimeCreated").get("SystemTime", ""))
    category, detail = _TYPES[event_id]
    data = {"category": category, "value": _event_value(event, event_id), "detail": detail,
            "observed_at": stamp, "event_id": int(event_id), "record_id": record_id}
    return observation("event", host, data, doc, line, f"Windows Security record {record_id} (event {event_id})",
                       include_excerpt=False)


def parse_events(doc: Document, out: list, warnings: list) -> None:
    """Build one direct child record at a time, retaining its original line."""
    parser = expat.ParserCreate(namespace_separator="}")
    depth = event_depth = start_line = skipped = first_skipped_line = 0
    wrapper = False
    builder = None

    def warn(code: str, line: int, reason: str) -> None:
        warnings.append({"code": code, "path": doc.path, "message": f"Line {line}: {reason}"})

    def skip(line: int) -> None:
        nonlocal skipped, first_skipped_line
        if skipped == 0:
            first_skipped_line = line
        skipped += 1

    def expanded(tag: str) -> str:
        return "{" + tag if "}" in tag else tag

    def start(tag: str, attrs: dict) -> None:
        nonlocal depth, event_depth, start_line, wrapper, builder
        depth += 1
        name = expanded(tag)
        if depth == 1 and name in {"Events", _PREFIX + "Events"}:
            wrapper = True
        elif builder is None and (depth == 1 or (wrapper and depth == 2)):
            if name != _PREFIX + "Event":
                skip(parser.CurrentLineNumber)
                return
            start_line, event_depth = parser.CurrentLineNumber, depth
            builder = ET.TreeBuilder()
        if builder is not None:
            builder.start(name, attrs)

    def end(tag: str) -> None:
        nonlocal depth, builder
        if builder is not None:
            builder.end(expanded(tag))
            if depth == event_depth:
                event = builder.close()
                builder = None
                try:
                    item = _record(event, doc, start_line)
                except ValueError as exc:
                    warn("invalid-windows-event", start_line, str(exc))
                else:
                    if item is None:
                        skip(start_line)
                    else:
                        out.append(item)
        depth -= 1

    def characters(data: str) -> None:
        if builder is not None:
            builder.data(data)

    def reject_doctype(*args) -> None:
        raise _UnsafeXML

    parser.StartDoctypeDeclHandler = reject_doctype
    parser.StartElementHandler, parser.EndElementHandler = start, end
    parser.CharacterDataHandler = characters
    try:
        parser.Parse(doc.text, True)
    except _UnsafeXML:
        warn("unsafe-xml", parser.CurrentLineNumber, "Windows event exports cannot contain DTD or entity declarations.")
    except (expat.ExpatError, LookupError, ValueError):
        warn("malformed-xml", parser.CurrentLineNumber, "Invalid XML. Only preceding complete event records were retained.")
    if skipped:
        warn("unsupported-windows-event", first_skipped_line,
             f"Skipped {skipped} unsupported records or elements (namespace, provider, channel, or event ID).")

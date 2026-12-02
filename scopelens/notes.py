"""Import analyst-cited inventory observations from offline CSV records."""
from __future__ import annotations

import csv
from datetime import datetime
from io import StringIO
import ipaddress
import re

from .model import Document, observation, redact
from .scope import normalize_host


NOTES_FILENAME = "scopelens-notes.csv"
NOTE_CATEGORIES = {"os", "user", "application", "configuration", "device", "network"}
_REQUIRED = {"host", "kind", "value", "source"}
_OPTIONAL = {"detail", "observed_at"}
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt ][0-9]{2}:[0-9]{2}"
                        r"(?::[0-9]{2}(?:\.[0-9]{1,9})?)?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])")


def _note(doc: Document, row: dict[str, str], line: int) -> dict:
    if "/" in row["host"] or "%" in row["host"]:
        raise ValueError("Host must be a literal IP address or DNS name.")
    try:
        host = normalize_host(row["host"])
    except ValueError:
        raise ValueError("Host must be a literal IP address or DNS name.") from None
    category = row["kind"].lower()
    if category not in NOTE_CATEGORIES:
        raise ValueError("Kind must be os, user, application, configuration, device, or network.")
    data = {"category": category}
    for key in ("value", "source", "detail"):
        value = row.get(key, "")
        if len(value) > 2000:
            raise ValueError(f"{key} exceeds 2000 characters.")
        data[key] = redact(value).strip()
        if key != "detail" and not data[key]:
            raise ValueError(f"{key} is required.")
    if category == "network":
        cidr = data["value"]
        try:
            if "/" not in cidr or not cidr.rsplit("/", 1)[1].isdecimal() or "%" in cidr:
                raise ValueError
            network = ipaddress.ip_network(cidr)
        except ValueError:
            raise ValueError("Network value must be a CIDR network address with its prefix length.") from None
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None  # DNS host membership comes from the analyst's source.
        if address is not None and address not in network:
            raise ValueError("Host address falls outside the cited network.")
        data["value"] = str(network)
    stamp = row.get("observed_at", "")
    if stamp:
        try:
            if not _TIMESTAMP.fullmatch(stamp):
                raise ValueError
            # Validate the calendar independently of fractional precision on
            # Python 3.10, whose fromisoformat accepts only 3 or 6 digits.
            datetime.fromisoformat(re.sub(r"\.[0-9]+", "", stamp).replace("Z", "+00:00"))
        except ValueError:
            raise ValueError("observed_at must be an ISO 8601 date and time with a UTC offset or Z.") from None
    data["observed_at"] = stamp
    return observation("note", host, data, doc, line, "analyst note", confidence="analyst-reported",
                       include_excerpt=False)


def parse_notes(doc: Document, out: list, warnings: list) -> None:
    def warn(line: int, reason: str) -> None:
        warnings.append({"code": "invalid-note", "path": doc.path, "message": f"Line {line}: {reason}"})

    reader = csv.reader(StringIO(doc.text.lstrip("\ufeff"), newline=""), strict=True)
    line = 1
    try:
        headers = [field.strip().lower() for field in next(reader, [])]
        fields = set(headers)
        if len(fields) != len(headers) or not _REQUIRED <= fields or fields - (_REQUIRED | _OPTIONAL):
            warn(line, "Use a unique column for host, kind, value, and source. Optional columns are detail and observed_at.")
            return
        while True:
            line = reader.line_num + 1
            values = next(reader, None)
            if values is None:
                return
            if not values:
                continue
            if len(values) != len(headers):
                warn(line, "Column count differs from the header.")
                continue
            row = {key: value.strip() for key, value in zip(headers, values)}
            try:
                item = _note(doc, row, line)
            except ValueError as exc:
                warn(line, str(exc))
                continue
            out.append(item)
    except csv.Error:
        warn(line, "Malformed or oversized CSV record. Import stopped at this record.")

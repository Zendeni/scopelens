"""Verify Windows event attribution, source locations and bounded XML input."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from scopelens.engine import analyze
from scopelens.model import Document
from scopelens.parsers import parse_documents


NS = "http://schemas.microsoft.com/win/2004/08/events/event"
STAMP = "2026-10-04T08:24:52.1060007Z"


def event(event_id="4624", payload=None, record="42"):
    if payload is None:
        payload = ('<Data Name="TargetUserName">avery</Data><Data Name="TargetDomainName">EXAMPLE</Data>'
                   '<Data Name="SubjectUserName">uncited-account</Data><Data Name="IpAddress">198.51.100.99</Data>')
    return (f'<Event xmlns="{NS}"><System><Provider Name="Microsoft-Windows-Security-Auditing"/>'
            f'<EventID>{event_id}</EventID><EventRecordID>{record}</EventRecordID>'
            f'<TimeCreated SystemTime="{STAMP}"/><Channel>Security</Channel>'
            f'<Computer>Files.Example.Test</Computer></System><EventData>{payload}</EventData></Event>')


def parse(text):
    return parse_documents([Document("case.xml", text, "digest", len(text.encode("utf-8")))])


class EventTests(unittest.TestCase):
    def test_records_in_single_and_wrapped_exports(self):
        examples = [
            (event(), "user", "EXAMPLE\\avery"),
            (event(payload='<Data Name="TargetUserName">svc</Data>'), "user", "svc"),
            (event("4697", '<Data Name="ServiceName">Archive Indexer</Data>'), "application", "Archive Indexer"),
            (event("6416", '<Data Name="DeviceDescription">-</Data><Data Name="DeviceId">TEST01</Data>'), "device", "TEST01"),
        ]
        for sample, category, value in examples:
            for text in (sample, "<Events>\n\n" + sample + "\n</Events>"):
                with self.subTest(category=category, wrapped=text.startswith("<Events>")):
                    items, warnings = parse(text)
                    self.assertFalse(warnings)
                    row, = items
                    self.assertEqual(row["asset"], "files.example.test")
                    self.assertEqual(row["data"]["category"], category)
                    self.assertEqual(row["data"]["value"], value)
                    self.assertEqual(row["data"]["observed_at"], STAMP)
                    self.assertEqual(row["data"]["record_id"], "42")
                    self.assertEqual(row["evidence"][0]["line"], 3 if text.startswith("<Events>") else 1)
                    self.assertEqual(row["evidence"][0]["excerpt"], "")
                    self.assertIn("Security record 42", row["evidence"][0]["locator"])
                    self.assertNotIn("uncited-account", json.dumps(row))
                    self.assertNotIn("198.51.100.99", json.dumps(row))

    def test_exported_utf16_and_utf8_in_archive_deduplicate_with_original_hashes(self):
        body = event(record="18446744073709551615")
        plain = ('<?xml version="1.0" encoding="UTF-8"?>\r\n' + body).encode("utf-8-sig")
        xml = '<?xml version="1.0" encoding="utf-16"?>\r\n' + body
        little = b"\xff\xfe" + xml.encode("utf-16-le")
        big = b"\xfe\xff" + xml.encode("utf-16-be")
        files = {"first.xml": plain, "second.xml": little, "third.xml": big}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "evidence.zip"
            with zipfile.ZipFile(path, "w") as archive:
                for name, raw in files.items():
                    archive.writestr(name, raw)
            report = analyze(path, scope={"include": ["files.example.test"]})
            excluded = analyze(path, scope={"include": ["other.example.test"]})
        self.assertEqual(report["warnings"], [])
        row, = report["observations"]
        self.assertEqual(row["data"]["record_id"], "18446744073709551615")
        for evidence in row["evidence"]:
            self.assertEqual(evidence["line"], 2)
            self.assertEqual(evidence["sha256"], hashlib.sha256(files[evidence["path"]]).hexdigest())
        self.assertEqual(len(row["evidence"]), 3)
        self.assertEqual({c["parser"] for c in report["coverage"]}, {"windows-security-xml"})
        self.assertFalse(excluded["observations"])

    def test_only_direct_windows_records_with_matching_provider_and_channel_count(self):
        other = [event().replace(NS, "urn:other"),
                 event().replace("Microsoft-Windows-Security-Auditing", "other"),
                 event().replace("<Channel>Security", "<Channel>System"),
                 event("6000"), "<wrapper>" + event() + "</wrapper>"]
        samples = "\n".join(other + [event()])
        rows, warnings = parse(f"<Events>\n{samples}\n</Events>")
        self.assertEqual(len(rows), 1)
        self.assertEqual(len(warnings), 1)
        self.assertIn("Line 2: Skipped 5", warnings[0]["message"])
        rows, warnings = parse(event().replace(NS, "urn:other"))
        self.assertEqual(rows, [])
        self.assertEqual(warnings[0]["code"], "unsupported-windows-event")

    def test_ambiguous_or_malformed_fields_get_line_specific_diagnostics(self):
        records = [event().replace("<Computer>Files.Example.Test</Computer>", ""),
                   event().replace("Files.Example.Test", "192.0.2.0/24"),
                   event().replace(STAMP, "2026-99-99T11:23:41Z"), event(record="18446744073709551616"),
                   event(payload='<Data Name="TargetUserName">-</Data>'),
                   event("4697", '<Data Name="ServiceName">one</Data><Data Name="ServiceName">two</Data>')]
        samples = "\n".join(records + [event()])
        rows, warnings = parse(f"<Events>\n{samples}</Events>")
        self.assertEqual(len(rows), 1)
        self.assertEqual(len(warnings), len(records))
        for line, warning in enumerate(warnings, 2):
            self.assertEqual(warning["code"], "invalid-windows-event")
            self.assertIn(f"Line {line}: ", warning["message"])

    def test_dtd_and_incomplete_document(self):
        for declaration in ('<!DOCTYPE Event>', '<!DOCTYPE Event [<!ENTITY x "abc">]>'):
            rows, warnings = parse(declaration + event())
            self.assertFalse(rows)
            self.assertEqual(warnings[0]["code"], "unsafe-xml")
        rows, warnings = parse("<Events>\n" + event() + "\n<Event>")
        self.assertEqual(len(rows), 1)
        self.assertEqual(warnings[0]["code"], "malformed-xml")
        with patch("scopelens.parsers.MAX_OBSERVATIONS_PER_DOCUMENT", 1):
            rows, warnings = parse("<Events>" + event() * 2 + "</Events>")
        self.assertEqual(len(rows), 1)
        self.assertEqual(warnings[0]["code"], "observation-limit")

    def test_fractional_precision_is_retained(self):
        for stamp in ("2015-11-12T00:24:35.079785200Z", "2015-11-12T00:24:35.1+02:00"):
            items, warnings = parse(event().replace(STAMP, stamp))
            self.assertFalse(warnings)
            self.assertEqual(items[0]["data"]["observed_at"], stamp)

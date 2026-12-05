"""Verify offline analyst-note import and the provenance shown in reports."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from scopelens.engine import analyze
from scopelens.inputs import supported
from scopelens.model import Document
from scopelens.parsers import parse_documents


HEADER = "host,kind,value,source,detail,observed_at\n"


def parse(text):
    raw = text.encode("utf-8")
    doc = Document("scopelens-notes.csv", text, hashlib.sha256(raw).hexdigest(), len(raw))
    return parse_documents([doc])


class NoteTests(unittest.TestCase):
    def test_pivot_checks_both_hosts_and_preserves_its_evidence(self):
        body = "host,kind,value,source,via\nRelay.Example.,pivot,2001:0db8::1,log row 5,Chisel\n"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scopelens-notes.csv"
            path.write_text(body, encoding="utf-8")
            both = {"include": ["relay.example", "2001:db8::/32"]}
            report = analyze(path, scope=both)
            self.assertEqual(report["summary"]["assets"], 2)
            self.assertEqual(len(report["observations"]), 1)
            pivot = report["observations"][0]
            self.assertEqual(pivot["asset"], "relay.example")
            self.assertEqual(pivot["data"]["value"], "2001:db8::1")
            self.assertEqual(pivot["data"]["via"], "Chisel")
            self.assertEqual(pivot["data"]["source"], "log row 5")
            self.assertEqual(pivot["evidence"][0]["line"], 2)
            for scope in ({"include": ["relay.example"]}, {"include": ["2001:db8::/32"]},
                          {**both, "exclude": ["2001:db8::1"]}, {**both, "exclude": ["relay.example"]}):
                with self.subTest(scope=scope):
                    report = analyze(path, scope=scope)
                    self.assertFalse(report["observations"])
                    self.assertEqual(report["summary"]["assets"], 0)
                    self.assertIn("outside_scope", {d["code"] for d in report["warnings"]})

    def test_pivot_destination_must_be_a_distinct_literal_host(self):
        for value in ["relay.example.", "host:80", "192.0.2.0/24", "https://example.test", "fe80::1%1", ""]:
            with self.subTest(value=value):
                items, warnings = parse(HEADER + f"Relay.Example,pivot,{value},log,,\n")
                self.assertFalse(items)
                self.assertEqual(len(warnings), 1)
        items, warnings = parse(HEADER + "relay.example,pivot,dest.example,log,,\n")
        self.assertFalse(warnings)
        self.assertEqual(items[0]["data"]["via"], "")
        items, warnings = parse("host,kind,value,source,via\nrelay.example,user,test,log,Chisel\n")
        self.assertFalse(items)
        self.assertEqual(len(warnings), 1)

    def test_recorded_foothold_and_tool_keep_host_time_and_source(self):
        body = (HEADER + "Desk.Example.,foothold,User shell,transcript line 3,,2026-03-03T07:03Z\n"
                "Desk.Example.,tool,Chisel,process log line 2,,\n"
                "Desk.Example.,tool,Unsupported claim,,,\n")
        notes, warnings = parse(body)
        self.assertEqual([(n["asset"], n["data"]["category"], n["data"]["source"], n["data"]["observed_at"])
                          for n in notes], [("desk.example", "foothold", "transcript line 3", "2026-03-03T07:03Z"),
                                            ("desk.example", "tool", "process log line 2", "")])
        self.assertTrue(all(n["confidence"] == "analyst-reported" for n in notes))
        self.assertEqual(len(warnings), 1)
        self.assertIn("source is required", warnings[0]["message"])

    def test_scoped_archive_keeps_source_lines_and_redacted_notes(self):
        body = ('source,VALUE,detail,host,KIND\r\n'
                '"case, p. 6",Reader,"First line\r\nsecond line token=private-key",Desk.Example.,User\r\n'
                '\r\n'
                'device inventory,USB keyboard,,desk.example,device\r\n'
                'test,Outside,,192.0.2.99,os\r\n')
        raw = body.encode("utf-8-sig")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "case.zip"
            with zipfile.ZipFile(path, "w") as archive:
                for directory in ("day-1", "copy"):
                    archive.writestr(directory + "/ScopeLens-Notes.csv", raw)
                archive.writestr("unrelated.csv", body)
            report = analyze(path, scope={"include": ["desk.example"]})
        notes = {note["data"]["category"]: note for note in report["observations"]}
        self.assertEqual(set(notes), {"user", "device"})
        self.assertEqual(notes["user"]["asset"], "desk.example")
        self.assertEqual(notes["user"]["confidence"], "analyst-reported")
        self.assertEqual(notes["user"]["data"]["source"], "case, p. 6")
        self.assertEqual(notes["user"]["data"]["observed_at"], "")
        self.assertIn("second line", notes["user"]["data"]["detail"])
        self.assertNotIn("private-key", json.dumps(report))
        for kind, line in (("user", 2), ("device", 5)):
            evidence = notes[kind]["evidence"]
            self.assertEqual(len(evidence), 2)
            for entry in evidence:
                self.assertEqual(entry["line"], line)
                self.assertEqual(entry["locator"], "analyst note")
                self.assertEqual(entry["sha256"], hashlib.sha256(raw).hexdigest())
                self.assertEqual(entry["excerpt"], "")
        self.assertEqual(report["summary"]["assets"], 1)
        self.assertEqual(report["summary"]["files_parsed"], 2)
        self.assertEqual(report["findings"], [])
        self.assertIn("analyst-notes-csv", {r.get("parser") for r in report["coverage"]})
        self.assertFalse(supported("some-other-notes.csv"))

    def test_network_and_timestamp_validation(self):
        rows = [
            "192.0.2.1,network,192.0.2.0/24,diagram,,",
            "desk.example,network,2001:0db8::/64,diagram,,2026-03-03T08:03:00+01:00",
            "2001:db8::1,network,2001:db8::/64,diagram,,2026-03-03T07:03Z",
            "192.0.2.1,network,198.51.100.0/24,diagram,,",
            "192.0.2.1,network,192.0.2.17/24,diagram,,",
            "192.0.2.1,network,192.0.2.1,diagram,,",
            "192.0.2.0/24,user,reader,notes,,",
            "http://host,user,reader,notes,,",
            "desk.example,unknown,thing,notes,,",
            "desk.example,os,Ubuntu,,,",
            "desk.example,os,Ubuntu,notes,,2026-02-31T12:00Z",
            "desk.example,os,Ubuntu,notes,,2026-02-10T12:00",
            "desk.example,user,,notes,,",
            "desk.example,user," + "x" * 2001 + ",notes,,",
            "desk.example,os,Ubuntu,notes,",
        ]
        observations, warnings = parse(HEADER + "\n".join(rows))
        self.assertEqual(len(observations), 3)
        self.assertEqual(observations[1]["data"]["value"], "2001:db8::/64")
        self.assertEqual(observations[1]["data"]["observed_at"], "2026-03-03T08:03:00+01:00")
        self.assertEqual(len(warnings), len(rows) - 3)
        for index, warning in enumerate(warnings, 5):
            self.assertTrue(warning["message"].startswith(f"Line {index}:"))

    def test_incomplete_csv_keeps_prior_rows_and_reports_record_start(self):
        items, warnings = parse(HEADER + 'node,os,Linux,screen,,\nnode,user,"incomplete\nline')
        self.assertEqual(len(items), 1)
        self.assertEqual(len(warnings), 1)
        self.assertIn("Line 3:", warnings[0]["message"])
        for heading in ("host,kind,kind,source", "host,kind,value,citation", "host,kind,value,source,typo"):
            with self.subTest(heading=heading):
                items, warnings = parse(heading + "\nnode,os,Linux,screen\n")
                self.assertFalse(items)
                self.assertIn("Line 1:", warnings[0]["message"])

    def test_rows_share_the_normal_parser_budgets(self):
        with patch("scopelens.parsers.MAX_OBSERVATIONS_PER_DOCUMENT", 1):
            items, warnings = parse(HEADER + "host,os,Linux,note,,\n" * 3)
        self.assertEqual(len(items), 1)
        self.assertEqual(warnings[-1]["code"], "observation-limit")
        with patch("scopelens.parsers.MAX_WARNINGS_PER_DOCUMENT", 1):
            items, warnings = parse(HEADER + "host,os,Linux\n" * 3)
        self.assertEqual(len(items), 0)
        self.assertEqual(warnings[-1]["code"], "warning-limit")

    def test_fractional_precision_is_retained(self):
        for stamp in ("2015-11-12T00:24:35.079785200Z", "2015-11-12T00:24:35.1+02:00"):
            items, warnings = parse(HEADER + f"host,os,Linux,note,,{stamp}\n")
            self.assertFalse(warnings)
            self.assertEqual(items[0]["data"]["observed_at"], stamp)

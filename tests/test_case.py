"""Local cases preserve evidence, preview integrity, and concurrent notebook edits."""
from __future__ import annotations

from http.client import HTTPConnection
import json
from pathlib import Path
import tempfile
import threading
import unittest

from scopelens.case import CaseConflict, LocalCase
from scopelens.case_server import CaseServer
from scopelens.inputs import Limits


class CaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.source = base / "lab"
        self.source.mkdir()
        self.state_dir = base / "case"
        self.scan = b"Nmap scan report for 192.0.2.7\n22/tcp open ssh OpenSSH 9.0\n"
        (self.source / "first.nmap").write_bytes(self.scan)
        (self.source / "scope.json").write_text('{"include":["192.0.2.0/24"]}')
        self.case = LocalCase(self.source, self.state_dir)

    def reopen(self):
        return LocalCase(self.source, self.state_dir)

    def test_preview_commit_retry_restart_and_distinct_sources(self):
        before = self.case.snapshot()
        second = self.scan + b"80/tcp open http nginx\n"
        preview = self.case.preview("second.nmap", second, 0)
        self.assertGreater(preview["added"], 0)
        self.assertGreater(preview["reinforced"], 0)
        self.assertEqual(self.case.snapshot()["case_import_revision"], 0)
        self.assertEqual(self.reopen().snapshot()["observations"], before["observations"])
        self.assertEqual(self.case.accept(preview["ticket"]), {"revision": 1})
        reopened = self.reopen()
        self.assertEqual(reopened.accept(preview["ticket"]), {"revision": 1})
        report = reopened.snapshot()
        self.assertEqual(report["case_import_revision"], 1)
        self.assertEqual(len(report["case_changed_observations"]), preview["added"] + preview["reinforced"])
        row = next(o for o in report["observations"] if o["data"].get("port") == 22)
        self.assertEqual(len(row["evidence"]), 2)
        self.assertTrue(any(ref["path"].endswith("/second.nmap") for ref in row["evidence"]))
        self.assertEqual(sorted(p.name for p in self.source.iterdir()), ["first.nmap", "scope.json"])
        self.assertEqual((self.source / "first.nmap").read_bytes(), self.scan)

    def test_coverage_only_imports_preserve_graph_across_retry_and_restart(self):
        observations = self.case.snapshot()["observations"]
        artifacts = [("page.html", b"<title>Saved page</title>", "indexed"),
                     ("page.body", b"Response body", "indexed"),
                     ("response.headers", b"HTTP/1.1 200 OK\r\nServer: example\r\n", "unattributed")]
        for revision, (name, raw, status) in enumerate(artifacts):
            with self.subTest(name=name):
                preview = self.case.preview(name, raw, revision)
                self.assertEqual((preview["added"], preview["reinforced"]), (0, 0))
                self.assertEqual(self.case.snapshot()["case_import_revision"], revision)
                self.case.accept(preview["ticket"])
                self.case = self.reopen()
                self.assertEqual(self.case.accept(preview["ticket"]), {"revision": revision + 1})
                report = self.case.snapshot()
                row = next(r for r in report["coverage"] if r["path"].endswith("/" + name))
                self.assertEqual(row["status"], status)
                self.assertTrue(row["reason"])
                self.assertEqual(preview["coverage_reason"], row["reason"])
                self.assertEqual(report["observations"], observations)
                self.assertEqual(report["case_changed_observations"], [])
                with self.assertRaisesRegex(ValueError, "already exist"):
                    self.case.preview(name, raw, revision + 1)

    def test_workspace_coverage_only_and_binary_files_count_towards_case_budget(self):
        (self.source / "page.html").write_bytes(b"<p>test</p>")
        (self.source / "binary.txt").write_bytes(b"\x00" * 10)
        self.case = self.reopen()
        used = len(self.scan) + len(b"<p>test</p>") + 10
        self.case.limits = Limits(max_total_bytes=used + len(b"abcd"))
        self.case.accept(self.case.preview("first.body", b"abcd", 0)["ticket"])
        with self.assertRaisesRegex(ValueError, "input limits"):
            self.case.preview("extra.body", b"e", 1)

    def test_out_of_scope_unrecognized_and_unsafe_names_leave_case_unchanged(self):
        for name, raw in (("../second.nmap", self.scan), ("other.txt", b"unrecognized"),
                          ("bad.xml", b"\x00bad"), ("first.nmap", self.scan),
                          ("empty.html", b""), ("unknown.dat", b"data"),
                          ("second.nmap", self.scan.replace(b"192.0.2.7", b"198.51.100.7"))):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.case.preview(name, raw, 0)
        self.assertEqual(self.case.snapshot()["case_import_revision"], 0)
        with self.assertRaises(ValueError):
            LocalCase(self.source, self.source / "case")
        self.assertFalse((self.source / "case").exists())

    def test_competing_previews_require_a_current_revision(self):
        first = self.case.preview("a.nmap", self.scan, 0)
        other = self.reopen()
        second = other.preview("b.nmap", self.scan, 0)
        self.case.accept(first["ticket"])
        with self.assertRaises(CaseConflict):
            other.accept(second["ticket"])
        with self.assertRaises(CaseConflict):
            other.preview("b.nmap", self.scan, 0)
        other.accept(other.preview("b.nmap", self.scan, 1)["ticket"])
        self.assertEqual(self.case.snapshot()["case_import_revision"], 2)

    def test_workspace_growth_keeps_existing_case_readable(self):
        self.case.accept(self.case.preview("second.nmap", self.scan, 0)["ticket"])
        reopened = self.reopen()
        reopened.limits = Limits(max_total_bytes=len(self.scan))
        report = reopened.snapshot()
        self.assertIn("case_input_limit", {w["code"] for w in report["warnings"]})
        self.assertEqual(report["case_import_revision"], 1)
        with self.assertRaisesRegex(ValueError, "previously saved evidence"):
            reopened.preview("third.nmap", self.scan, 1)
        self.assertEqual(len(self.reopen().snapshot()["observations"][0]["evidence"]), 2)

    def test_notebook_revision_blocks_lost_updates_and_binds_workspace(self):
        state = {"pins": [{"question": "When was the device attached?", "status": "open"}]}
        self.assertEqual(self.case.state(), {"revision": 0, "state": {}})
        self.assertEqual(self.case.save_state(0, state), {"revision": 1, "state": state})
        other = self.reopen()
        with self.assertRaises(CaseConflict):
            other.save_state(0, {"pins": []})
        self.assertEqual(other.state()["state"], state)
        alternative = self.source.parent / "other"
        alternative.mkdir()
        with self.assertRaisesRegex(ValueError, "another evidence path"):
            LocalCase(alternative, self.state_dir)

    def test_local_session_verifies_origin_host_token_and_body(self):
        server = CaseServer(self.case)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        def request(method="GET", path="/api/state", headers=None, body=None):
            http = HTTPConnection("127.0.0.1", server.server_port, timeout=5)
            try:
                http.request(method, path, body=body, headers=headers or {})
                response = http.getresponse()
                return response.status, response.read()
            finally:
                http.close()

        auth = {"X-ScopeLens-Token": server.token}
        self.assertEqual(request()[0], 403)
        self.assertEqual(request(headers={**auth, "Host": "other.example"})[0], 403)
        self.assertEqual(request(headers={**auth, "Origin": "https://other.example"})[0], 403)
        self.assertEqual(json.loads(request(headers=auth)[1])["revision"], 0)
        status, page = request(path="/")
        self.assertEqual(status, 200)
        self.assertIn(server.token.encode(), page)
        self.assertIn(b"connect-src 'self'", page)
        body = {"revision": 0, "state": {"questions": []}}
        self.assertEqual(request("POST", headers={**auth, "Content-Type": "application/json"},
                                 body=json.dumps(body))[0], 200)
        self.assertEqual(request("POST", headers={**auth, "Content-Type": "application/json"},
                                 body=json.dumps(body))[0], 409)

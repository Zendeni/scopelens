"""Verify that the installed CLI serves a case from outside the checkout."""
from __future__ import annotations

from html.parser import HTMLParser
from http.client import HTTPConnection
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time


class ReportPage(HTMLParser):
    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if attributes.get("id") == "lens-map":
            self.observations = json.loads(attributes["data-observations"])


def printed_port(server: subprocess.Popen, log: Path) -> int:
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        output = log.read_text(encoding="utf-8", errors="replace")
        match = re.search(r"^Open http://127\.0\.0\.1:(\d+)/$", output, re.MULTILINE)
        if match:
            return int(match[1])
        if server.poll() is not None:
            raise RuntimeError(f"Case exited before printing its URL:\n{output}")
        time.sleep(0.1)
    raise TimeoutError("Installed CLI did not print its case URL within 20 seconds")


def main() -> None:
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        workspace = root / "lab evidence"
        workspace.mkdir()
        (workspace / "services.nmap").write_text(
            "Nmap scan report for 192.0.2.7\n22/tcp open ssh OpenSSH 9.0\n", encoding="utf-8")
        log = root / "server.log"
        with log.open("wb") as stream:
            server = subprocess.Popen(
                [sys.executable, "-I", "-m", "scopelens", "case", str(workspace),
                 "--case-dir", str(root / "case state")],
                cwd=root, stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT)
            try:
                http = HTTPConnection("127.0.0.1", printed_port(server, log), timeout=5)
                try:
                    http.request("GET", "/")
                    response = http.getresponse()
                    if response.status != 200:
                        raise RuntimeError(f"Case page returned HTTP {response.status}")
                    page = ReportPage()
                    page.feed(response.read().decode("utf-8"))
                    if not any(o["kind"] == "service" and o["asset"] == "192.0.2.7"
                               and o["data"]["port"] == 22 for o in page.observations):
                        raise AssertionError("The case graph is missing the synthetic SSH service")
                finally:
                    http.close()
            finally:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=5)
    print("Installed case CLI served the synthetic host and service.")


if __name__ == "__main__":
    main()

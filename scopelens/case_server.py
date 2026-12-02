"""Loopback HTTP interface to one local ScopeLens case."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import sqlite3
from urllib.parse import unquote

from .case import CaseConflict, LocalCase
from .reporting.html import render_html


class CaseServer(ThreadingHTTPServer):
    def __init__(self, case: LocalCase, port: int = 0):
        if not 0 <= port <= 65535:
            raise ValueError("Port must be from 0 to 65535.")
        self.case = case
        self.token = secrets.token_urlsafe(32)
        super().__init__(("127.0.0.1", port), CaseHandler)
        self.authority = f"127.0.0.1:{self.server_port}"


class CaseHandler(BaseHTTPRequestHandler):
    server: CaseServer
    server_version = "ScopeLens"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def reply(self, status: int, payload, mime="application/json"):
        raw = (json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
               if mime == "application/json" else payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.end_headers()
        self.wfile.write(raw)

    def request_body(self, limit, content_type):
        if self.headers.get_content_type() != content_type:
            raise ValueError(f"Expected {content_type}.")
        if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length", [])) != 1:
            raise ValueError("The request requires one explicit content length.")
        length = int(self.headers["Content-Length"])
        if length < 0 or length > limit:
            raise ValueError("The request exceeds the supported size.")
        data = self.rfile.read(length)
        if len(data) != length:
            raise ValueError("Incomplete request.")
        if content_type != "application/json":
            return data
        result = json.loads(data)
        if not isinstance(result, dict):
            raise ValueError("Expected a JSON object.")
        return result

    def dispatch(self, method):
        authority = self.server.authority
        if self.headers.get("Host") != authority or self.headers.get("Origin", f"http://{authority}") != f"http://{authority}":
            self.reply(403, {"error": "Use the case's printed loopback address."})
            return
        case = self.server.case
        if self.path == "/" and method == "GET":
            self.reply(200, render_html(case.snapshot(), case_token=self.server.token), "text/html")
            return
        if self.path == "/favicon.ico" and method == "GET":
            self.reply(204, "", "text/plain")
            return
        token = self.headers.get("X-ScopeLens-Token", "")
        if not token.isascii() or not secrets.compare_digest(token, self.server.token):
            self.reply(403, {"error": "Reopen the case to obtain a current session."})
            return
        if self.path == "/api/state" and method == "GET":
            payload = case.state()
        elif self.path == "/api/state" and method == "POST":
            body = self.request_body(1024 * 1024 + 128, "application/json")
            payload = case.save_state(body.get("revision"), body.get("state"))
        elif self.path == "/api/preview" and method == "POST":
            body = self.request_body(case.limits.max_file_bytes, "application/octet-stream")
            payload = case.preview(unquote(self.headers.get("X-ScopeLens-Filename", ""), errors="strict"),
                                   body, int(self.headers.get("X-ScopeLens-Revision", "-1")))
        elif self.path == "/api/accept" and method == "POST":
            payload = case.accept(self.request_body(256, "application/json").get("ticket"))
        else:
            self.reply(404, {"error": "Unknown case action."})
            return
        self.reply(200, payload)

    def handle_action(self, method):
        try:
            self.dispatch(method)
        except CaseConflict as exc:
            self.reply(409, {"error": str(exc)})
        except (ValueError, RecursionError, OverflowError) as exc:
            self.reply(400, {"error": str(exc)})
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True
        except (sqlite3.Error, OSError):
            self.reply(503, {"error": "The local case could not be read or saved. Check its directory and retry."})

    def do_GET(self):
        self.handle_action("GET")

    def do_POST(self):
        self.handle_action("POST")


def serve_case(source: Path, directory: Path | None, scope: Path | None, name: str, port: int) -> int:
    case = LocalCase(source, directory, scope, name)
    case.snapshot()
    with CaseServer(case, port) as server:
        print(f"Case directory: {case.directory}\nOpen http://{server.authority}/\nCtrl+C stops the local case.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0

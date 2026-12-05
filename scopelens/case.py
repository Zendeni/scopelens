"""Persistent local cases. Original evidence is opened read-only."""
from __future__ import annotations

from collections import OrderedDict
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import threading

from .engine import analyze_documents
from .inputs import Limits, decode_artifact, load_input, supported
from .scope import validate_scope
from .storage import MAX_SCOPE_BYTES, no_links, read_json


class CaseConflict(ValueError):
    """The user's page or pending preview no longer matches the saved case."""


def default_case_dir(source: Path) -> Path:
    state_home = os.environ.get("XDG_STATE_HOME")
    root = Path(state_home) if state_home and Path(state_home).is_absolute() else Path.home() / ".local" / "state"
    key = hashlib.sha256(os.fsencode(os.path.normcase(str(source.resolve())))).hexdigest()[:20]
    return root / "scopelens" / "cases" / key


def artifact_name(name: str) -> str:
    if (not name or len(name.encode("utf-8")) > 240 or any(c in name for c in "/\\:") or
            name in {".", ".."} or any(ord(c) < 32 or ord(c) == 127 for c in name) or not supported(name)):
        raise ValueError("Choose one supported evidence file, such as a saved XML, text export, or scopelens-notes.csv.")
    return name


class LocalCase:
    def __init__(self, source: Path, directory: Path | None = None,
                 scope_file: Path | None = None, name: str = ""):
        self.source = source.expanduser().absolute()
        no_links(self.source)
        if not self.source.exists():
            raise ValueError(f"Evidence path does not exist: {self.source}")
        directory = (directory or default_case_dir(self.source)).expanduser().absolute()
        no_links(directory)
        if directory.resolve().is_relative_to(self.source.resolve()):
            raise ValueError("Choose a case directory outside the evidence folder.")
        self.directory = directory
        self.db = directory / "scopelens-case.sqlite3"
        self.name = name or self.source.stem
        if scope_file is None and self.source.is_dir() and os.path.lexists(self.source / "scope.json"):
            scope_file = self.source / "scope.json"
        self.scope = validate_scope(read_json(scope_file, MAX_SCOPE_BYTES) if scope_file else None)
        self.limits = Limits()
        self.documents, self.coverage, self.warnings = load_input(self.source)
        self.lock = threading.RLock()
        self.pending = OrderedDict()
        self.report = None
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        for suffix in ("", "-journal", "-wal", "-shm"):
            no_links(Path(str(self.db) + suffix))
        fd = os.open(self.db, os.O_CREAT | os.O_RDWR, 0o600)
        os.close(fd)
        with self.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if tables and not {"notebook", "artifacts"} <= tables:
                raise ValueError("The case database contains an unrecognized schema.")
            if not tables:
                conn.execute("CREATE TABLE notebook (id INTEGER PRIMARY KEY CHECK(id=1), "
                             "workspace TEXT NOT NULL, revision INTEGER NOT NULL, state TEXT NOT NULL)")
                conn.execute("CREATE TABLE artifacts (id INTEGER PRIMARY KEY, name TEXT NOT NULL, "
                             "digest TEXT NOT NULL, raw BLOB NOT NULL, changed TEXT NOT NULL, "
                             "ticket TEXT NOT NULL UNIQUE, UNIQUE(name, digest))")
                conn.execute("INSERT INTO notebook VALUES(1, ?, 0, '{}')", (str(self.source.resolve()),))
            stored = conn.execute("SELECT workspace FROM notebook WHERE id=1").fetchone()
            if not stored or Path(stored[0]) != self.source.resolve():
                raise ValueError("This case directory belongs to another evidence path.")

    @contextmanager
    def connection(self):
        conn = sqlite3.connect(self.db, timeout=5)
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def state(self) -> dict:
        with self.connection() as conn:
            rev, data = conn.execute("SELECT revision,state FROM notebook WHERE id=1").fetchone()
        return {"revision": rev, "state": json.loads(data)}

    def save_state(self, revision: int, state: dict) -> dict:
        if type(revision) is not int or revision < 0 or not isinstance(state, dict):
            raise ValueError("Expected a notebook revision and a state object.")
        serialized = json.dumps(state, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        if len(serialized.encode("utf-8")) > 1024 * 1024:
            raise ValueError("The case notebook exceeds the 1 MiB limit.")
        with self.connection() as conn:
            updated = conn.execute("UPDATE notebook SET state=?,revision=revision+1 WHERE id=1 AND revision=?",
                                   (serialized, revision))
            if not updated.rowcount:
                raise CaseConflict("The notebook changed in another tab. Reload its current revision.")
        return {"revision": revision + 1, "state": state}

    @staticmethod
    def revision(conn) -> int:
        return conn.execute("SELECT coalesce(max(id),0) FROM artifacts").fetchone()[0]

    def _build(self, conn, extra=None) -> dict:
        docs, rows, warnings = list(self.documents), list(self.coverage), list(self.warnings)
        used = sum(row["bytes"] for row in rows if row.get("sha256"))
        changed, revision = [], 0

        def append(name, digest, raw, *, stored=False):
            nonlocal used
            virtual_path = f"case-imports/{digest[:16]}/{name}"
            if (len(rows) >= self.limits.max_files or len(raw) > self.limits.max_file_bytes or
                    used + len(raw) > self.limits.max_total_bytes):
                if stored:
                    reason = "The current workspace leaves insufficient import budget for this saved artifact."
                    rows.append({"path": virtual_path, "bytes": len(raw), "sha256": digest,
                                 "status": "skipped", "reason": reason})
                    warnings.append({"code": "case_input_limit", "path": virtual_path, "message": reason})
                    return
                raise ValueError("Combined workspace and imported evidence exceed the case input limits.")
            if any(row["path"] == virtual_path for row in rows):
                raise ValueError("An input artifact already uses the import's evidence path.")
            doc, row, messages = decode_artifact(virtual_path, raw)
            if doc is not None:
                docs.append(doc)
            elif row["status"] != "indexed":
                raise ValueError(row.get("reason", "The selected artifact is empty."))
            rows.append(row)
            warnings.extend(messages)
            used += len(raw)

        for revision, name, digest, raw, additions in conn.execute(
                "SELECT id,name,digest,raw,changed FROM artifacts ORDER BY id"):
            append(name, digest, raw, stored=True)
            changed = json.loads(additions)
        if extra:
            append(*extra)
        report = analyze_documents(self.source, docs, rows, warnings, self.name, self.scope)
        report["case_import_revision"] = revision
        report["case_changed_observations"] = changed
        return report

    def snapshot(self) -> dict:
        with self.lock, self.connection() as conn:
            conn.execute("BEGIN")
            if self.report is None or self.report["case_import_revision"] != self.revision(conn):
                self.report = self._build(conn)
            return self.report

    def preview(self, name: str, raw: bytes, revision: int) -> dict:
        name = artifact_name(name)
        if len(raw) > self.limits.max_file_bytes:
            raise ValueError("Artifacts are limited to 4 MiB each.")
        with self.lock, self.connection() as conn:
            conn.execute("BEGIN")
            if revision != self.revision(conn):
                raise CaseConflict("The evidence changed in another tab. Reload this case and preview the file again.")
            before = self.snapshot()
            if any(w.get("code") == "case_input_limit" for w in before["warnings"]):
                raise ValueError("Reduce workspace input size to load the case's previously saved evidence before adding more.")
            digest = hashlib.sha256(raw).hexdigest()
            if any(Path(row["path"]).name == name and row.get("sha256") == digest for row in before["coverage"]):
                raise ValueError("This filename and content already exist in the case.")
            after = self._build(conn, (name, digest, raw))
            original = {o["id"]: o for o in before["observations"]}
            current = {o["id"]: o for o in after["observations"]}
            if original.keys() - current.keys():
                raise ValueError("This import would displace existing observations. Review the file in a separate case.")
            added = [i for i in current if i not in original]
            reinforced = [i for i in current if i in original and current[i]["evidence"] != original[i]["evidence"]]
            row = after["coverage"][-1]
            messages = [w["message"] for w in after["warnings"] if w.get("path") == row["path"]]
            coverage_only = row["status"] in {"indexed", "unattributed"}
            if not added and not reinforced and not coverage_only:
                raise ValueError("No additional in-scope evidence was recognized. " + " ".join(messages[:3]))
            ticket = secrets.token_urlsafe(24)
            self.pending[ticket] = (revision, name, digest, raw, added + reinforced)
            if len(self.pending) > 4:
                self.pending.popitem(last=False)
            return {"ticket": ticket, "added": len(added), "reinforced": len(reinforced),
                    "coverage_reason": row["reason"] if coverage_only else "",
                    "warnings": messages[:4], "observations": [o for o in current.values() if o["kind"] != "package"]}

    def accept(self, ticket: str) -> dict:
        if not isinstance(ticket, str):
            raise ValueError("Expected an import preview ticket.")
        with self.lock, self.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute("SELECT id FROM artifacts WHERE ticket=?", (ticket,)).fetchone()
            if existing:
                return {"revision": existing[0]}
            if ticket not in self.pending:
                raise CaseConflict("This preview expired. Preview the file again.")
            rev, name, digest, raw, changed = self.pending[ticket]
            if rev != self.revision(conn):
                raise CaseConflict("The case changed. Reload and preview the file again.")
            cursor = conn.execute("INSERT INTO artifacts(name,digest,raw,changed,ticket) VALUES(?,?,?,?,?)",
                                  (name, digest, raw, json.dumps(changed), ticket))
            conn.commit()
            self.pending.pop(ticket)
            self.report = None
            return {"revision": cursor.lastrowid}

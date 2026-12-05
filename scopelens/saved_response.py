"""Describe saved responses without turning their contents into observations."""
from __future__ import annotations

from html.parser import HTMLParser
import re

from .model import redact


SAVED_RESPONSE_SUFFIXES = {".html", ".htm", ".body"}
_HEAD_BYTES = 64 * 1024


class _HeadComplete(Exception):
    pass


class _PageTitle(HTMLParser):
    def __init__(self, declared_html: bool):
        super().__init__()
        self.html = declared_html
        self.parts: list[str] | None = None
        self.title = ""
        self.ignored: list[str] = []

    def handle_decl(self, decl):
        if re.fullmatch(r"doctype\s+html(?:\s+.*)?", decl, re.I | re.S):
            self.html = True

    def handle_starttag(self, tag, attrs):
        if not self.html:
            if tag not in {"html", "head", "title", "body"}:
                raise _HeadComplete
            self.html = True
        if tag in {"template", "svg", "noscript"}:
            self.ignored.append(tag)
        if self.ignored:
            return
        if tag == "body" or self.parts is not None:
            raise _HeadComplete
        if tag == "title":
            self.parts = []

    def handle_endtag(self, tag):
        if self.ignored:
            if self.ignored[-1] == tag:
                self.ignored.pop()
        elif tag == "title" and self.parts is not None:
            title = " ".join("".join(self.parts).split())
            self.title = redact(re.sub(r"(?i)\b(?:HTB|flag)\{[^}]*\}?", "[redacted]", title))[:320]
            raise _HeadComplete
        elif tag == "head":
            raise _HeadComplete

    def handle_data(self, data):
        if self.parts is not None and not self.ignored:
            self.parts.append(data)
        elif not self.html and data.strip():
            raise _HeadComplete


def saved_response_reason(suffix: str, raw: bytes) -> str:
    """Only inspect the bounded head for a complete HTML title."""
    head = raw[:_HEAD_BYTES]
    encoding = "utf-16" if head.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    text = head.decode(encoding, errors="replace")
    parser = _PageTitle(declared_html=suffix != ".body")
    if "\x00" not in text and text.lstrip().startswith("<"):
        try:
            parser.feed(text)
        except (_HeadComplete, ValueError, AssertionError):
            # Some malformed declarations are rejected by HTMLParser.
            pass
    label = "Saved HTML file"
    if suffix == ".body":
        label = "Saved HTML response body" if parser.html else "Saved response body"
    return label + " (metadata only)" + (f". Page title: {parser.title}" if parser.title else "")

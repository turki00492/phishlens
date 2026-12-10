"""Email ingestion: .eml files, raw pasted text, and CSV files.

All parsing uses only the Python standard library (email, csv, re, html).
No content is ever fetched or executed.
"""

from __future__ import annotations

import csv
import email
import email.policy
import html
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

# Headers PhishLens cares about.
INTEREST_HEADERS = (
    "From", "To", "Subject", "Date", "Reply-To", "Return-Path",
    "Received-SPF", "Authentication-Results", "Message-ID", "Content-Type",
    "X-Mailer",
)


@dataclass
class EmailData:
    """A normalized email, ready for analysis."""
    source: str                       # "eml" | "raw" | "csv"
    headers: dict = field(default_factory=dict)
    body_text: str = ""              # visible plain text (HTML stripped)
    body_html: str = ""               # raw HTML body, if any (never rendered)
    attachments: List[str] = field(default_factory=list)  # filenames ONLY

    @property
    def sender(self) -> str:
        return self.headers.get("From", "")

    @property
    def recipient(self) -> str:
        return self.headers.get("To", "")

    @property
    def subject(self) -> str:
        return self.headers.get("Subject", "")

    @property
    def reply_to(self) -> str:
        return self.headers.get("Reply-To", "")

    @property
    def return_path(self) -> str:
        return self.headers.get("Return-Path", "")


_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")
_URL_TOKEN_RE = re.compile(r"alt\s*=|src\s*=", re.I)


def strip_html(raw_html: str) -> str:
    """Safely strip HTML to visible text without ever rendering it."""
    if not raw_html:
        return ""
    text = re.sub(r"(?is)<(script|style|head)[^>]*>.*?</\1>", " ", raw_html)
    text = _URL_TOKEN_RE.sub(" ", text)      # do not leak URLs from img alt/src
    text = _TAG_RE.sub(" ", text)
    text = html.unescape(text)
    text = text.replace("\xa0", " ")          # nbsp -> space
    return _WS_RE.sub(" ", text).strip()


def _defang(url: str) -> str:
    """Revert common defanging (hxxp://, example[.]com) for text analysis."""
    url = url.replace("hxxp", "http").replace("hxtp", "http")
    return re.sub(r"\[\.\]", ".", url)


def _extract_body_text_and_html(msg: email.message.EmailMessage, msg_obj):
    html_part, plain_part = "", ""
    if msg_obj.is_multipart():
        for part in msg_obj.walk():
            if part.is_multipart():
                continue
            ctype = part.get_content_type()
            disp = (part.get_content_disposition() or "")
            filename = part.get_filename()
            if filename:
                continue
            try:
                payload = part.get_content()
            except Exception:
                payload = ""
            if ctype == "text/html" and disp != "attachment":
                html_part += str(payload)
            elif ctype == "text/plain" and disp != "attachment":
                plain_part += str(payload)
    else:
        try:
            payload = msg_obj.get_content()
        except Exception:
            payload = ""
        if msg_obj.get_content_type() == "text/html":
            html_part = str(payload)
        else:
            plain_part = str(payload)
    text = plain_part or strip_html(html_part)
    return text, html_part


def load_eml(path) -> EmailData:
    """Parse a .eml file into EmailData. Attachment payloads are never read."""
    path = Path(path)
    with open(path, "rb") as fh:
        msg_obj = email.message_from_binary_file(fh, policy=email.policy.default)

    headers = {h: str(msg_obj.get(h, "")) for h in INTEREST_HEADERS}
    body_text, body_html = _extract_body_text_and_html(None, msg_obj)

    attachments = []
    for part in msg_obj.walk():
        fn = part.get_filename()
        if fn:
            attachments.append(fn)  # name only; payload never touched

    return EmailData(source="eml", headers=headers, body_text=body_text,
                     body_html=body_html, attachments=attachments)


def load_raw_text(raw: str) -> EmailData:
    """Parse pasted raw email text (headers + body)."""
    msg_obj = email.message_from_string(raw, policy=email.policy.default)
    headers = {h: str(msg_obj.get(h, "")) for h in INTEREST_HEADERS}
    if not any(headers.values()):
        # No recognizable headers: treat whole blob as body-only text.
        return EmailData(source="raw", headers={"Subject": ""},
                         body_text=raw.strip())
    body_text, body_html = _extract_body_text_and_html(None, msg_obj)
    return EmailData(source="raw", headers=headers, body_text=body_text,
                     body_html=body_html)


def load_csv(path, text_column: Optional[str] = None) -> List[EmailData]:
    """Load emails from a CSV. Columns: a text/body column plus optional
    From/To/Subject columns. If the file has a 'label' column it is ignored
    (used only for training)."""
    path = Path(path)
    emails = []
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        cols = reader.fieldnames or []
        if text_column is None:
            for cand in ("text", "body", "message", "content", "email"):
                if cand in cols:
                    text_column = cand
                    break
        if text_column is None:
            raise ValueError(
                f"Could not find a text column in {cols}. "
                "Use --text-column to specify it."
            )
        for row in reader:
            headers = {
                "From": row.get("From", "") or "",
                "To": row.get("To", "") or "",
                "Subject": row.get("Subject", "") or "",
            }
            body = (row.get(text_column) or "").strip()
            emails.append(EmailData(source="csv", headers=headers,
                                    body_text=body))
    return emails


def load_any(path: Optional[str] = None, raw: Optional[str] = None,
             text_column: Optional[str] = None) -> List[EmailData]:
    """Unified entry point: dispatch on file extension."""
    out: List[EmailData] = []
    if raw is not None:
        out.append(load_raw_text(raw))
    if path is not None:
        p = Path(path)
        if p.suffix.lower() == ".eml":
            out.append(load_eml(p))
        elif p.suffix.lower() == ".csv":
            out.extend(load_csv(p, text_column))
        elif p.suffix.lower() in (".txt", ""):
            out.append(load_raw_text(p.read_text(encoding="utf-8", errors="replace")))
        else:
            raise ValueError(f"Unsupported file type: {p.suffix}")
    if not out:
        raise ValueError("Nothing to analyze: provide --file or --text.")
    return out

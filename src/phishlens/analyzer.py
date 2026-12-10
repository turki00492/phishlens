"""Feature extraction: sender, recipient, URLs, domains, mismatches.

Purely string-based. Never resolves anything online.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from email.utils import parseaddr
from typing import List, Tuple
from urllib.parse import urlparse

from .ingest import EmailData, _defang
from .safety import is_dangerous_attachment

URL_RE = re.compile(
    r"(?:(?:https?|hxxps?|ftp):\/\/|www\.)[^\s<>\"')\]]+",
    re.I,
)
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,24}\b", re.I
)
IP_URL_RE = re.compile(r"^(?:https?|hxxps?)://\d{1,3}(?:\.\d{1,3}){3}", re.I)
EMAIL_ADDR_RE = re.compile(r"[\w.+-]+@[\w.-]+\.\w+")

# Well-known brands whose names are frequently impersonated.
BRAND_DOMAINS = [
    "paypal.com", "microsoft.com", "apple.com", "google.com", "amazon.com",
    "netflix.com", "facebook.com", "instagram.com", "whatsapp.com",
    "linkedin.com", "ebay.com", "chase.com", "wellsfargo.com", "citi.com",
    "alrajhibank.com.sa", "alrajhibank.com", "stcpay.com.sa", "stc.com.sa",
    "mobily.com.sa", "zain.sa", "aramco.com", "taweelat.alinma.com",
    "alinma.com", "anb.com.sa", "riyadbank.com", "dhl.com", "fedex.com",
    "aramex.com", "ups.com", "arabic-post", "gov.sa", "absher.sa",
]

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "t.ly", "s.id",
}

SUSPICIOUS_TLDS = {
    ".zip", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".click",
    ".link", ".work", ".country", ".kim", ".loan", ".men", ".mom", ".move",
    ".rest", ".review", ".surf", ".cam", ".quest", ".cyou", ".icu",
}

ZERO_WIDTH_CHARS = {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"}


@dataclass
class AnalyzedEmail:
    email: EmailData
    urls: List[str] = field(default_factory=list)
    url_domains: List[str] = field(default_factory=list)
    sender_address: str = ""
    sender_display: str = ""
    sender_domain: str = ""
    reply_to_domain: str = ""
    return_path_domain: str = ""
    link_text_mismatches: List[Tuple[str, str]] = field(default_factory=list)
    has_html: bool = False
    has_form: bool = False
    zero_width_count: int = 0
    dangerous_attachments: List[str] = field(default_factory=list)

    @property
    def full_text(self) -> str:
        return " ".join([
            self.email.subject, self.email.sender, self.email.reply_to,
            self.email.body_text,
        ])


def domain_of(address: str) -> str:
    _, addr = parseaddr(address)
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].lower().strip().strip("<>")


def _normalize_url(u: str) -> str:
    u = _defang(u.strip().rstrip(".,;:!?"))
    return u


def extract_urls(text: str, html_body: str = "") -> List[str]:
    found = [m.group(0) for m in URL_RE.finditer(text or "")]
    seen, out = set(), []
    for u in found:
        u = _normalize_url(u)
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def _link_text_vs_href(html_body: str) -> List[Tuple[str, str]]:
    """Return (anchor_text, href) pairs where the visible text looks like a
    different domain than the actual href."""
    pairs = []
    for m in re.finditer(
            r"<a[^>]+href\s*=\s*[\"']([^\"']+)[\"'][^>]*>(.*?)</a>",
            html_body or "", re.I | re.S):
        href = _normalize_url(m.group(1))
        text = re.sub(r"<[^>]+>", " ", m.group(2)).strip()
        if not href.lower().startswith(("http", "www")):
            continue
        try:
            href_host = urlparse(href).netloc.lower()
        except ValueError:
            continue
        if "@" in text:  # mailto-style text
            continue
        text_m = DOMAIN_RE.search(text)
        if text_m:
            text_host = text_m.group(0).lower().lstrip("www.")
            href_host_cmp = href_host.lstrip("www.")
            if (text_host in href_host_cmp
                    or href_host_cmp in text_host):
                continue
            pairs.append((text, href))
    return pairs


def analyze_email(em: EmailData) -> AnalyzedEmail:
    subject = em.subject or ""
    display, addr = parseaddr(em.sender)
    body = em.body_text or ""
    html_body = em.body_html or ""

    urls = extract_urls(subject + "\n" + body, html_body)
    url_domains = []
    for u in urls:
        try:
            host = urlparse(u).netloc.lower()
        except ValueError:
            host = ""
        if host:
            url_domains.append(host)
        else:
            m = DOMAIN_RE.search(u)
            if m:
                url_domains.append(m.group(0).lower())

    zero_width = sum((body + html_body).count(c) for c in ZERO_WIDTH_CHARS)

    return AnalyzedEmail(
        email=em,
        urls=urls,
        url_domains=url_domains,
        sender_display=display.strip('" '),
        sender_address=addr,
        sender_domain=domain_of(em.sender),
        reply_to_domain=domain_of(em.reply_to),
        return_path_domain=domain_of(em.return_path),
        link_text_mismatches=_link_text_vs_href(html_body),
        has_html=bool(html_body),
        has_form=bool(re.search(r"<form[^>]*>", html_body or "", re.I)),
        zero_width_count=zero_width,
        dangerous_attachments=[a for a in em.attachments
                               if is_dangerous_attachment(a)],
    )

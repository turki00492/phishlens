"""Component 1 + 2: ingestion (.eml / raw / CSV) and feature extraction."""

import csv
from pathlib import Path

from phishlens.analyzer import analyze_email
from phishlens.ingest import load_any, load_eml, load_raw_text, strip_html

ROOT = Path(__file__).resolve().parents[1]


def test_eml_ingestion_parses_headers():
    em = load_eml(ROOT / "samples" / "phishing.eml")
    assert em.source == "eml"
    assert "paypa1-secure.top" in em.sender
    assert "Verify Your Account" in em.subject
    assert em.reply_to == "recovery@qq9873.tk"


def test_eml_body_extracted_from_html():
    em = load_eml(ROOT / "samples" / "phishing.eml")
    assert "suspended" in em.body_text
    assert "<html>" not in em.body_text  # HTML stripped


def test_raw_text_ingestion():
    raw = ("From: a@b.com\nTo: c@d.com\nSubject: Hello\n\n"
           "Plain body with a link http://example.com/x")
    em = load_raw_text(raw)
    assert em.sender == "a@b.com"
    assert "Plain body" in em.body_text


def test_csv_ingestion(tmp_path):
    p = tmp_path / "emails.csv"
    with open(p, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["From", "Subject", "body"])
        w.writerow(["x@y.com", "Hi", "Meeting moved to 3 PM"])
    emails = load_any(path=str(p))
    assert len(emails) == 1
    assert emails[0].subject == "Hi"


def test_strip_html_removes_tags_and_scripts():
    out = strip_html("<html><script>alert(1)</script>"
                     "<p>Hello <b>world</b></p></html>")
    assert "alert" not in out
    assert "Hello world" in out


def test_analysis_extracts_urls_and_domains(phish_email):
    a = analyze_email(phish_email)
    assert any("192.0.2.1" in u for u in a.urls)
    assert "paypa1-secure.top" in a.sender_domain
    assert a.reply_to_domain == "qq9873.tk"


def test_analysis_link_text_mismatch():
    from phishlens.ingest import EmailData
    em = EmailData(source="raw", headers={"Subject": "Check this"},
                   body_text="Click www.microsoft.com",
                   body_html='<a href="http://evil.example/login">'
                             'http://www.microsoft.com/login</a>')
    a = analyze_email(em)
    assert len(a.link_text_mismatches) == 1


def test_analysis_zero_width_hidden_chars(phish_email):
    phish_email.body_text += "\u200bverify\u200b"
    a = analyze_email(phish_email)
    assert a.zero_width_count >= 2

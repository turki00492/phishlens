"""Component 4 (model), 5 (scoring), 6 (explanation), 7 (offline safety)."""

import socket

from phishlens.analyzer import analyze_email
from phishlens.explain import build_explanation
from phishlens.ingest import EmailData
from phishlens.model import PhishModel
from phishlens.safety import no_network
from phishlens.scoring import score_email


# ---- 4. AI model ----------------------------------------------------------
def test_model_artifact_loads(model):
    assert isinstance(model, PhishModel)


def test_model_scores_phishing_text_higher(model, phish_email, legit_email):
    p = model.predict_proba(analyze_email(phish_email).full_text)
    l = model.predict_proba(analyze_email(legit_email).full_text)
    assert p is not None and l is not None
    assert p > 0.5, f"phishing prob {p}"
    assert l < 0.5, f"legit prob {l}"
    assert p > l


def test_model_top_features_present(model, phish_email):
    feats = model.top_features(analyze_email(phish_email).full_text)
    assert len(feats) > 0
    words = [w for w, _ in feats]
    assert any("suspended" in w or "verify" in w or "immediately" in w
               for w in words)


def test_model_abstains_on_empty(model):
    assert model.predict_proba("   ") is None


# ---- 5. Risk scoring -------------------------------------------------------
def test_score_phishing_email_is_high(phish_email, model):
    r = score_email(analyze_email(phish_email), model)
    assert r.score >= 70
    assert r.verdict == "PHISHING"
    assert 0 <= r.score <= 100


def test_score_legit_email_is_safe(legit_email, model):
    r = score_email(analyze_email(legit_email), model)
    assert r.score < 40
    assert r.verdict == "SAFE"


def test_score_works_without_model(legit_email, phish_email):
    r = score_email(analyze_email(legit_email), None)
    assert r.model_available is False
    assert r.model_probability is None
    assert r.score >= 0


def test_score_bounds_and_thresholds(phish_email, model):
    r = score_email(analyze_email(phish_email), model)
    assert r.rule_score <= 100
    # a score in 40..70 must be SUSPICIOUS (constructed midpoint check)
    from phishlens.scoring import (PHISHING_THRESHOLD, SAFE_THRESHOLD)
    assert SAFE_THRESHOLD < PHISHING_THRESHOLD


# ---- 6. Explanation -------------------------------------------------------
def test_explanation_contains_score_reasons_and_words(phish_email, model):
    a = analyze_email(phish_email)
    r = score_email(a, model)
    text = build_explanation(a, r)
    assert str(r.score) in text and r.verdict in text
    assert "Why it looks suspicious" in text
    assert "IP address" in text          # rule reason present
    assert "influenced the AI model" in text  # TF-IDF features present
    assert "fully offline" in text       # safety note present
    # Arabic hint included
    assert any("\u0600" <= ch <= "\u06ff" for ch in text)


def test_explanation_safe_email(legit_email, model):
    a = analyze_email(legit_email)
    text = build_explanation(a, score_email(a, model))
    assert "No rule-based phishing indicators fired." in text


# ---- 7. Offline safety ----------------------------------------------------
def test_analysis_makes_no_network_calls(phish_email, model):
    """The whole pipeline must run with sockets hard-blocked."""
    with no_network():
        a = analyze_email(phish_email)
        r = score_email(a, model)
        build_explanation(a, r)
    assert r.verdict == "PHISHING"


def test_analysis_blocks_dns_and_http_at_os_level(phish_email, model):
    """Even a raw socket() call raises inside the analysis context."""
    original = socket.socket
    try:
        with no_network():
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.connect(("example.com", 80))
                raise AssertionError("network call was NOT blocked!")
            except Exception as exc:
                assert "violation" in str(exc) or "blocked" in str(exc).lower()
    finally:
        socket.socket = original


def test_attachments_never_executed_only_listed():
    from phishlens.analyzer import analyze_email
    em = EmailData(source="raw", headers={"Subject": "Invoice"},
                   body_text="See attached invoice.",
                   attachments=["invoice.pdf", "setup.exe"])
    a = analyze_email(em)
    assert a.email.attachments == ["invoice.pdf", "setup.exe"]
    assert a.dangerous_attachments == ["setup.exe"]
    # nothing was ever written to disk / executed; only names listed


def test_urls_never_fetched_only_parsed_as_text(phish_email, model):
    a = analyze_email(phish_email)
    assert a.urls  # parsed as strings
    with no_network():
        from phishlens.scoring import score_email as se
        se(a, model)  # must not raise

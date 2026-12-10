"""Component 3: rule-based detection engine."""

from phishlens.analyzer import analyze_email
from phishlens.ingest import EmailData
from phishlens.rules import rule_score, run_rules


def _ids(analyzed):
    return {s.rule_id for s in run_rules(analyzed)}


def test_ip_url_rule(phish_email):
    assert "ip_url" in _ids(analyze_email(phish_email))


def test_url_shortener_rule():
    em = EmailData(source="raw", headers={"Subject": "s"},
                   body_text="See http://bit.ly/abc123 now")
    assert "url_shortener" in _ids(analyze_email(em))


def test_suspicious_tld_rule(phish_email):
    assert "suspicious_tld" in _ids(analyze_email(phish_email))  # .top/.tk


def test_brand_lookalike_rule():
    em = EmailData(source="raw", headers={"Subject": "s"},
                   body_text="Verify at http://paypa1-secure.example.com")
    assert "brand_lookalike" in _ids(analyze_email(em))


def test_urgency_rule_english(phish_email):
    assert "urgency_language" in _ids(analyze_email(phish_email))


def test_urgency_rule_arabic():
    em = EmailData(source="raw", headers={"Subject": "تنبيه"},
                   body_text="تم تعليق حسابك، أكد الحساب خلال 24 ساعة "
                             "عبر http://example.com")
    assert "urgency_language" in _ids(analyze_email(em))


def test_credential_rule(phish_email):
    assert "credential_request" in _ids(analyze_email(phish_email))


def test_reply_to_mismatch_rule(phish_email):
    assert "reply_to_mismatch" in _ids(analyze_email(phish_email))


def test_return_path_mismatch_rule(phish_email):
    assert "return_path_mismatch" in _ids(analyze_email(phish_email))


def test_display_name_impersonation_rule():
    em = EmailData(source="raw",
                   headers={"From": "PayPal Service <nope@random-mail.net>",
                            "Subject": "hi"},
                   body_text="Hello, just a note about your order.")
    assert "display_name_impersonation" in _ids(analyze_email(em))


def test_spf_fail_rule():
    em = EmailData(source="raw",
                   headers={"From": "a@b.com",
                            "Authentication-Results":
                                "mx.example.com; spf=fail "
                                "(sender IP is 1.2.3.4)"},
                   body_text="Hi")
    assert "auth_fail" in _ids(analyze_email(em))


def test_html_form_and_hidden_chars_rules():
    em = EmailData(source="raw", headers={"Subject": "s"},
                   body_text="verify\u200b now",
                   body_html="<form action='http://x.y/login'>"
                             "<input type=password></form>")
    ids = _ids(analyze_email(em))
    assert "html_form" in ids
    assert "hidden_characters" in ids


def test_excessive_exclamations_rule():
    em = EmailData(source="raw", headers={"Subject": "WOW!!!"},
                   body_text="Amazing!!! Offer!!!")
    assert "excessive_exclamations" in _ids(analyze_email(em))


def test_reward_rule():
    em = EmailData(source="raw", headers={"Subject": "Winner"},
                   body_text="Congratulations you have won a prize! "
                             "Claim your gift card at http://x.example")
    assert "too_good_to_be_true" in _ids(analyze_email(em))


def test_no_rules_fire_on_clean_email(legit_email):
    a = analyze_email(legit_email)
    assert run_rules(a) == []
    assert rule_score(run_rules(a)) == 0

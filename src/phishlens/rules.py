"""Rule-based phishing indicator engine.

Each rule inspects the AnalyzedEmail (pure strings, offline) and returns a
list of Signal objects with weights that feed the risk score.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from difflib import SequenceMatcher
from typing import List
from urllib.parse import urlparse

from .analyzer import (AnalyzedEmail, DOMAIN_RE, IP_URL_RE,
                       SUSPICIOUS_TLDS, URL_SHORTENERS)


@dataclass
class Signal:
    rule_id: str
    reason: str            # human-readable, explains WHY it fired
    weight: int           # contribution to the rule score (before cap)


# ---------------------------------------------------------------- keywords
URGENCY_KEYWORDS_EN = [
    "urgent", "immediately", "act now", "verify now", "verify your account",
    "account suspended", "account will be suspended", "final warning",
    "last notice", "your account will be", "expires", "within 24 hours",
    "asap", "don't delay", "limited time", "click here immediately",
    "unusual activity", "unauthorized", "suspended", "deactivated",
]
URGENCY_KEYWORDS_AR = [
    "تأكيد الحساب", "تم تعليق حسابك", "سيتم إيقاف", "عاجل", "فوري",
    "خلال ٢٤ ساعة", "خلال 24 ساعة", "آخر تحذير", "انتهت صلاحية",
    "نشاط مريب", "حماية حسابك", "تم تجميد", "غير مصرح",
]
CREDENTIAL_KEYWORDS = [
    "password", "verify your password", "confirm your password",
    "log-in to your account", "login to confirm", "ssn", "social security",
    "credit card number", "cvv", "otp", "one-time code", "pin code",
    "confirm your identity", "update your payment",
    "كلمة المرور", "رقم البطاقة", "الرقم السري", "رمز التحقق",
]
REWARD_KEYWORDS = [
    "you have won", "winner", "prize", "lottery", "congratulations you",
    "gift card", "claim your", "inheritance", "refund is waiting",
    "لقد فزت", "جائزة", "اليانصيو", "استلم جائزتك",
]


def _norm(a: str, b: str) -> float:
    return SequenceMatcher(None, a, b).ratio()


def _brand_lookalike(host: str) -> str:
    """Return the brand name if host is a lookalike of a known brand."""
    base = host.lower().lstrip("www.")
    # Leet/digit substitutions used to fake brand names (paypa1, g00gle).
    leet = str.maketrans("01345", "oleas")
    for brand in BRAND_SHORT:
        if base == brand or base == "www." + brand:
            return ""
        brand_name = brand.split(".")[0]
        for part in re.split(r"[.-]", base):
            norm_part = part.translate(leet)
            if not (4 <= len(norm_part) <= 20):
                continue
            if norm_part == brand_name:
                return brand
            if len(part.split(".")[0]) >= 4 and \
                    _norm(norm_part, brand_name) >= 0.85:
                return brand
    return ""


BRAND_SHORT = [b for b in [
    "paypal.com", "microsoft.com", "apple.com", "google.com", "amazon.com",
    "netflix.com", "facebook.com", "instagram.com", "whatsapp.com",
    "linkedin.com", "ebay.com", "chase.com", "wellsfargo.com", "citibank.com",
    "dhl.com", "fedex.com", "aramex.com", "alrajhibank.com",
    "riyadbank.com", "alinma.com", "anb.com.sa", "stcpay.com.sa",
]]

BRAND_NAMES = ["paypal", "microsoft", "apple", "google", "amazon", "netflix",
               "facebook", "instagram", "whatsapp", "linkedin", "ebay",
               "chase", "dhl", "fedex", "aramex", "alrajhi", "stc pay",
               "stcpay", "alinma", "riyad bank", "windows", "outlook"]


def _signals_for(a: AnalyzedEmail) -> List[Signal]:
    s: List[Signal] = []
    text_l = a.email.body_text.lower()
    subj_l = a.email.subject.lower()
    blob = subj_l + " " + text_l

    # --- link-based rules ------------------------------------------------
    for u in a.urls:
        if IP_URL_RE.match(u):
            s.append(Signal("ip_url",
                            f"Link uses a raw IP address instead of a "
                            f"domain name: {u}", 25))
            break
    for d in a.url_domains:
        base = d.lstrip("www.")
        if base in URL_SHORTENERS:
            s.append(Signal("url_shortener",
                            f"URL shortener hides the real destination: "
                            f"{d}", 15))
            break
    for d in a.url_domains + [a.sender_domain, a.reply_to_domain]:
        d = d.lstrip("www.")
        if any(d.endswith(t) for t in SUSPICIOUS_TLDS):
            s.append(Signal("suspicious_tld",
                            f"Domain uses a TLD commonly abused by phishers: "
                            f"{d}", 12))
            break
    for d in a.url_domains:
        brand = _brand_lookalike(d)
        if brand:
            s.append(Signal("brand_lookalike",
                           f"Domain '{d}' imitates the well-known brand "
                           f"domain '{brand}'", 25))
            break
    if a.link_text_mismatches:
        n = len(a.link_text_mismatches)
        txt, href = a.link_text_mismatches[0]
        s.append(Signal("link_text_mismatch",
                        f"{n} link(s) show one domain as visible text but "
                        f"point elsewhere (e.g. '{txt}' -> '{href}')", 20))
    if "http://" in (a.email.body_html or "").lower():
        pass  # http (non-TLS) links alone are weak; skipped

    # --- sender-based rules ---------------------------------------------
    if a.sender_domain and a.reply_to_domain and \
            a.sender_domain != a.reply_to_domain:
        s.append(Signal("reply_to_mismatch",
                        f"Reply-To domain ({a.reply_to_domain}) differs from "
                        f"the From domain ({a.sender_domain})", 20))
    if a.sender_domain and a.return_path_domain and \
            a.sender_domain != a.return_path_domain:
        s.append(Signal("return_path_mismatch",
                        f"Return-Path domain ({a.return_path_domain}) "
                        f"differs from the From domain "
                        f"({a.sender_domain})", 15))
    auth = a.email.headers.get("Authentication-Results", "") or ""
    if re.search(r"spf\s*=\s*fail|dkim\s*=\s*fail|dmarc\s*=\s*fail", auth,
                 re.I):
        s.append(Signal("auth_fail",
                        "SPF/DKIM/DMARC authentication failed for this email",
                        25))
    disp_l = a.sender_display.lower()
    if a.sender_domain:
        for bn in BRAND_NAMES:
            if bn in disp_l and bn not in a.sender_domain:
                s.append(Signal("display_name_impersonation",
                                f"Display name '{a.sender_display}' mentions "
                                f"'{bn}' but the sender domain is "
                                f"'{a.sender_domain}'", 22))
                break

    # --- content-based rules --------------------------------------------
    fired_urg = [k for k in URGENCY_KEYWORDS_EN + URGENCY_KEYWORDS_AR
                 if k in blob]
    if fired_urg:
        s.append(Signal("urgency_language",
                        f"Urgency/threat language detected: "
                        f"{', '.join(sorted(set(fired_urg))[:4])}", 18))
    fired_cred = [k for k in CREDENTIAL_KEYWORDS if k in blob]
    if fired_cred:
        s.append(Signal("credential_request",
                        f"Asks the user to submit credentials/OTP: "
                        f"{', '.join(sorted(set(fired_cred))[:4])}", 20))
    fired_reward = [k for k in REWARD_KEYWORDS if k in blob]
    if fired_reward:
        s.append(Signal("too_good_to_be_true",
                        f"Prize/reward bait language: "
                        f"{', '.join(sorted(set(fired_reward))[:3])}", 15))
    excl = blob.count("!")
    if excl >= 3:
        s.append(Signal("excessive_exclamations",
                        f"{excl} exclamation marks used", 8))
    if a.zero_width_count > 0:
        s.append(Signal("hidden_characters",
                        f"{a.zero_width_count} zero-width/invisible "
                        f"characters hidden in the text", 15))
    if a.has_form:
        s.append(Signal("html_form",
                        "HTML body contains a form (possible in-email "
                        "credential harvesting)", 18))
    if a.dangerous_attachments:
        s.append(Signal("dangerous_attachment",
                        f"Attachment with a risky executable/script "
                        f"extension: {', '.join(a.dangerous_attachments)}",
                        20))
    if re.search(r"is\s+over\s+quota|do\s+not\s+reply|no-reply| kindly",
                 blob):
        pass
    if a.email.attachments and not a.dangerous_attachments:
        s.append(Signal("has_attachment", "Attachments present: " +
                        ", ".join(a.email.attachments) + " (not executed)", 3))
    return s


def run_rules(a: AnalyzedEmail) -> List[Signal]:
    """Run the rule engine. Returns all fired signals, deduplicated by id."""
    seen, out = {}, []
    for sig in _signals_for(a):
        if sig.rule_id not in seen:
            seen[sig.rule_id] = sig
            out.append(sig)
    return out


def rule_score(signals: List[Signal]) -> int:
    """Aggregate fired weights into a 0-100 rule score (capped)."""
    return min(100, sum(s.weight for s in signals))

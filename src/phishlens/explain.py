"""Human-readable explanation of every verdict."""

from __future__ import annotations

from typing import List

from .analyzer import AnalyzedEmail
from .scoring import MODEL_WEIGHT, RULE_WEIGHT, RiskResult, VERDICTS

ARABIC_HINTS = {
    "SAFE": "لا توجد مؤشرات تصيد مهمة - تعامل مع الرسالة كبريد عادي.",
    "SUSPICIOUS": "توجد مؤشرات مشبوهة: لا تضغط على الروابط حتى تتحقق من "
                  "المرسل عبر قناة مستقلة.",
    "PHISHING": "مؤشرات تصيد قوية: لا تفتح الروابط أو المرفقات، بل احذف "
                "الرسالة أو أبلغ عنها.",
}


def build_explanation(a: AnalyzedEmail, result: RiskResult) -> str:
    lines: List[str] = []
    em = a.email

    lines.append("=" * 62)
    lines.append("PhishLens analysis report")
    lines.append("=" * 62)
    lines.append(f"Subject : {em.subject or '(none)'}")
    lines.append(f"From    : {em.sender or '(unknown)'}")
    lines.append(f"To      : {em.recipient or '(unknown)'}")
    if a.urls:
        lines.append(f"Links   : {len(a.urls)} found (inspected as text "
                     "only, never opened)")
    if em.attachments:
        lines.append(f"Attach. : {', '.join(em.attachments)} "
                     "(names listed only, never executed)")
    lines.append("-" * 62)
    lines.append(f"RESULT  : {result.score}/100  ->  {result.verdict}")
    lines.append(VERDICTS[result.verdict])
    lines.append(f"({result.verdict}: {ARABIC_HINTS[result.verdict]})")
    lines.append("-" * 62)

    lines.append("How this score was computed:")
    if result.model_available and result.model_probability is not None:
        lines.append(
            f"  - AI model (TF-IDF + Logistic Regression): "
            f"P(phishing) = {result.model_probability:.2f} "
            f"(confidence {result.model_confidence:.2f}) "
            f"[weight {MODEL_WEIGHT}]")
    else:
        lines.append("  - AI model not available; rule engine only.")
    lines.append(f"  - Rule engine: {result.rule_score}/100 "
                 f"[weight {RULE_WEIGHT}]")

    lines.append("-" * 62)
    if result.signals:
        lines.append("Why it looks suspicious (rules that fired):")
        for sig in result.signals:
            lines.append(f"  [+] {sig.reason}  (weight {sig.weight})")
    else:
        lines.append("No rule-based phishing indicators fired.")

    if result.top_features:
        strong = [f for f in result.top_features if f[1] > 0]
        if strong:
            lines.append("-" * 62)
            lines.append("Words that most influenced the AI model "
                         "(phishing-leaning):")
            for word, contrib in strong:
                lines.append(f"  * '{word}'  (contribution {contrib:.3f})")

    lines.append("-" * 62)
    lines.append("Safety note: this analysis was performed fully offline. "
                 "No URL was fetched, no DNS was resolved, no attachment "
                 "was executed.")
    return "\n".join(lines)

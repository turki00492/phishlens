"""Risk scoring: combine the rule engine and the AI model into 0-100."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from .analyzer import AnalyzedEmail
from .model import PhishModel
from .rules import Signal, rule_score, run_rules

SAFE_THRESHOLD = 40       # score < 40            -> SAFE
PHISHING_THRESHOLD = 70   # score > 70            -> PHISHING
                            # 40 <= score <= 70    -> SUSPICIOUS

# Weights for combining the two engines.
MODEL_WEIGHT = 0.6
RULE_WEIGHT = 0.4

VERDICTS = {
    "SAFE": "No meaningful phishing indicators were found. Treat as normal "
            "mail, but stay alert.",
    "SUSPICIOUS": "Several weak-to-moderate indicators are present. Do not "
                  "click links or reply until you verify the sender through "
                  "an independent channel.",
    "PHISHING": "Strong phishing indicators found. Do NOT click any link, "
                "do not reply, do not open attachments. Delete or report it.",
}


@dataclass
class RiskResult:
    score: int                       # 0-100
    verdict: str                     # SAFE | SUSPICIOUS | PHISHING
    rule_score: int
    model_probability: Optional[float]  # None when model unavailable
    model_available: bool
    signals: List[Signal] = field(default_factory=list)
    top_features: List[Tuple[str, float]] = field(default_factory=list)
    model_confidence: float = 0.0

    def summary_line(self) -> str:
        return f"{self.score}/100 - {self.verdict}"


def _model_confidence(proba: float) -> float:
    """Distance of the model probability from an indifferent 0.5."""
    return abs(proba - 0.5) * 2.0


def score_email(a: AnalyzedEmail, model: Optional[PhishModel]) -> RiskResult:
    signals = run_rules(a)
    rs = rule_score(signals)

    proba = None
    feats: List[Tuple[str, float]] = []
    conf = 0.0
    if model is not None:
        proba = model.predict_proba(a.full_text)
        if proba is not None:
            feats = model.top_features(a.full_text)
            conf = _model_confidence(proba)

    if proba is None:
        # model unavailable -> rule score alone
        final = float(rs)
    else:
        model_100 = proba * 100.0
        final = MODEL_WEIGHT * model_100 + RULE_WEIGHT * float(rs)

    final = max(0, min(100, final))
    if final < SAFE_THRESHOLD:
        verdict = "SAFE"
    elif final <= PHISHING_THRESHOLD:
        verdict = "SUSPICIOUS"
    else:
        verdict = "PHISHING"

    return RiskResult(
        score=round(final),
        verdict=verdict,
        rule_score=rs,
        model_probability=proba,
        model_available=model is not None,
        signals=signals,
        top_features=feats,
        model_confidence=round(conf, 3),
    )

"""PhishLens - offline phishing email detection and explanation tool.

PhishLens ingests emails (.eml, raw text, CSV), analyzes headers, body and
links with a rule engine plus a pre-trained TF-IDF + Logistic Regression
model, and produces a 0-100 risk score with a human-readable explanation.

SAFETY: analysis is 100% offline. No URL is ever fetched, no DNS query is
made, no attachment is ever executed or extracted. URLs are inspected as
plain strings only.
"""

__version__ = "1.0.0"

from .analyzer import analyze_email, EmailData  # noqa: F401

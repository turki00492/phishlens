"""Command-line interface for PhishLens.

Usage:
    python -m phishlens analyze --file sample.eml
    python -m phishlens analyze --file emails.csv --text-column body
    python -m phishlens analyze --text "From: a@b.com\n\n..."
    python -m phishlens demo
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List

from .analyzer import analyze_email
from .explain import build_explanation
from .ingest import load_any
from .model import DEFAULT_MODEL_PATH, PhishModel
from .scoring import score_email


def _analyze_one(em, model) -> None:
    analyzed = analyze_email(em)
    result = score_email(analyzed, model)
    print(build_explanation(analyzed, result))
    print()


def cmd_analyze(args: argparse.Namespace) -> int:
    model = PhishModel.load(args.model)
    emails = load_any(path=args.file, raw=args.text,
                      text_column=args.text_column)
    for em in emails:
        _analyze_one(em, model)
    return 0


def cmd_demo(_args: argparse.Namespace) -> int:
    root = Path(__file__).resolve().parents[2]
    samples = [root / "samples" / "phishing.eml",
               root / "samples" / "legit.eml"]
    model = PhishModel.load(None)
    print("PhishLens demo - analyzing bundled sample emails\n")
    for s in samples:
        if not s.exists():
            print(f"Sample missing: {s}")
            continue
        print(f"### File: {s.name}")
        _analyze_one(load_any(path=str(s))[0], model)
    return 0


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="phishlens",
        description="Offline phishing email detection and explanation.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_an = sub.add_parser("analyze", help="Analyze one or more emails")
    p_an.add_argument("--file", help="Path to .eml, .txt or .csv file")
    p_an.add_argument("--text", help="Raw email text pasted as a string")
    p_an.add_argument("--text-column",
                      help="CSV column holding the email body "
                           "(default: auto-detect)")
    p_an.add_argument("--model", default=str(DEFAULT_MODEL_PATH),
                      help="Path to the trained model artifact")
    p_an.set_defaults(func=cmd_analyze)

    p_demo = sub.add_parser("demo", help="Run the demo on bundled samples")
    p_demo.set_defaults(func=cmd_demo)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

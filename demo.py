"""Demo script: analyze the bundled sample emails and a pasted-text example.

Run:  python demo.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from phishlens.analyzer import analyze_email  # noqa: E402
from phishlens.explain import build_explanation  # noqa: E402
from phishlens.ingest import load_any  # noqa: E402
from phishlens.model import PhishModel  # noqa: E402
from phishlens.scoring import score_email  # noqa: E402

ROOT = Path(__file__).resolve().parent


def report(em, model):
    a = analyze_email(em)
    result = score_email(a, model)
    print(build_explanation(a, result))
    print()


def main():
    model = PhishModel.load()
    if model is None:
        print("WARNING: model artifact missing - run scripts/train_model.py")

    print("#" * 62)
    print("# Demo 1: bundled phishing sample (.eml)")
    print("#" * 62)
    report(load_any(path=str(ROOT / "samples" / "phishing.eml"))[0], model)

    print("#" * 62)
    print("# Demo 2: bundled legitimate sample (.eml)")
    print("#" * 62)
    report(load_any(path=str(ROOT / "samples" / "legit.eml"))[0], model)

    print("#" * 62)
    print("# Demo 3: pasted raw text (the example from the assignment)")
    print("#" * 62)
    raw = (
        "From: support@example.com\n"
        "Subject: Urgent! Verify Your Account\n\n"
        "Your account will be suspended. Click here immediately "
        "to verify your password.\n"
        "hxxp://192.0.2.1/login"
    )
    report(load_any(raw=raw)[0], model)


if __name__ == "__main__":
    main()

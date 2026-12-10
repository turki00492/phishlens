"""Train the PhishLens TF-IDF + Logistic Regression model.

Run OFFLINE (one-time, at build time - NOT at inference):
    python scripts/train_model.py [--data data/training_emails.csv]

Produces models/phishlens_model.joblib containing the fitted vectorizer
and classifier. The analyzer loads this artifact and never retrains.
"""

from __future__ import annotations

import argparse
import csv
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import cross_val_score, train_test_split

ROOT = Path(__file__).resolve().parents[1]


def load_dataset(path: Path):
    texts, labels = [], []
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            texts.append(row["text"])
            labels.append(int(row["label"]))
    return texts, labels


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", default=str(ROOT / "data" / "training_emails.csv"))
    parser.add_argument("--out", default=str(ROOT / "models" / "phishlens_model.joblib"))
    args = parser.parse_args()

    texts, labels = load_dataset(Path(args.data))
    print(f"Loaded {len(texts)} samples "
          f"({sum(labels)} phishing / {len(labels) - sum(labels)} legit)")

    vectorizer = TfidfVectorizer(
        ngram_range=(1, 2),
        max_features=5000,
        sublinear_tf=True,
        analyzer="char_wb" if False else "word",
    )
    clf = LogisticRegression(max_iter=2000, C=4.0, class_weight="balanced")

    X = vectorizer.fit_transform(texts)
    X_train, X_test, y_train, y_test = train_test_split(
        X, labels, test_size=0.3, random_state=42, stratify=labels)

    clf.fit(X_train, y_train)
    y_pred = clf.predict(X_test)
    print("Held-out accuracy:", round(accuracy_score(y_test, y_pred), 3))
    print(classification_report(y_test, y_pred,
                                target_names=["legit", "phishing"]))

    cv = cross_val_score(clf, X, labels, cv=5)
    print("5-fold CV accuracy: %.3f (+/- %.3f)" % (cv.mean(), cv.std() * 2))

    # Refit on ALL data before shipping the artifact.
    clf.fit(X, labels)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"vectorizer": vectorizer, "classifier": clf}, out)
    print(f"Model artifact saved to {out}")


if __name__ == "__main__":
    main()

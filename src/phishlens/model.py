"""TF-IDF + Logistic Regression model wrapper.

The model is TRAINED OFFLINE by scripts/train_model.py and saved with
joblib. At inference time PhishLens only LOADS the artifact - it never
trains. If the artifact is missing, the model abstains (probability
None) and only the rule engine is used.
"""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Tuple

import joblib

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MODEL_PATH = PROJECT_ROOT / "models" / "phishlens_model.joblib"


class PhishModel:
    """Loads a pre-trained (vectorizer, classifier) pair."""

    def __init__(self, vectorizer, classifier):
        self.vectorizer = vectorizer
        self.classifier = classifier

    @classmethod
    def load(cls, path: Optional[str] = None) -> Optional["PhishModel"]:
        p = Path(path) if path else DEFAULT_MODEL_PATH
        if not p.exists():
            return None
        artifact = joblib.load(p)
        return cls(artifact["vectorizer"], artifact["classifier"])

    def predict_proba(self, text: str) -> Optional[float]:
        """Return P(phishing) in [0,1], or None if the model is unavailable."""
        if not text.strip():
            return None
        X = self.vectorizer.transform([text])
        proba = self.classifier.predict_proba(X)[0]
        classes = list(self.classifier.classes_)
        idx = classes.index(1) if 1 in classes else classes.index("phishing") \
            if "phishing" in classes else 1
        return float(proba[idx])

    def top_features(self, text: str, top_k: int = 5
                     ) -> List[Tuple[str, float]]:
        """Top TF-IDF features present in this text, with their contribution
        (coefficient * tf-idf value) toward the phishing class."""
        X = self.vectorizer.transform([text])
        if X.nnz == 0:
            return []
        vocab = self.vectorizer.get_feature_names_out()
        coefs = self.classifier.coef_[0]
        row = X.tocsr()
        contributions = []
        for col_idx in row.indices:
            word = vocab[col_idx]
            val = row[0, col_idx]
            contributions.append((word, float(coefs[col_idx]) * float(val)))
        # positive contribution => pushes toward phishing
        contributions.sort(key=lambda t: t[1], reverse=True)
        return contributions[:top_k]

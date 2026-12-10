# PhishLens — Offline Phishing Email Detection & Explanation

**PhishLens** ingests an email (.eml file, pasted raw text, or CSV), analyzes
its headers, body, and links **entirely offline**, and answers:

- Is it **PHISHING**, **SUSPICIOUS**, or **SAFE**?
- A **risk score from 0 to 100**
- **Why** — every rule that fired, and the words that most influenced the AI model

> ⚠️ **Safety guarantee:** during analysis PhishLens never fetches a URL,
> never resolves DNS, never opens a socket, and never executes or extracts
> attachments (only filenames are listed). This is enforced by design and
> verified by a dedicated test that blocks all sockets at the OS level.

---

## Setup

```bash
git clone <your-repo-url> phishlens
cd phishlens
pip install -r requirements.txt
```

Python ≥ 3.9. Only `scikit-learn`, `joblib`, and `pytest` are required.

For the `python -m phishlens` CLI, install the package in editable mode
(`python -m pip install -e .`) or run it with `PYTHONPATH=src`.

## Usage

```bash
# Analyze an .eml file
python -m phishlens analyze --file samples/phishing.eml

# Analyze pasted raw text
python -m phishlens analyze --text $'From: support@example.com\nSubject: Urgent! Verify Your Account\n\nClick here immediately: hxxp://192.0.2.1/login'

# Analyze every row of a CSV (auto-detects a text/body/message column)
python -m phishlens analyze --file emails.csv --text-column body

# Run the demo (2 sample emails + the pasted-text example)
python -m phishlens demo        # or: python demo.py

# Run the test suite (33 tests)
pytest -v
```

## Architecture

```
                       ┌────────────────────────────────────────┐
  .eml / raw / CSV ──► │ 1. ingest.py      parse headers/body   │
                       └───────────────┬────────────────────────┘
                                       ▼
                       ┌────────────────────────────────────────┐
                       │ 2. analyzer.py   sender, URLs, domains,  │
                       │                 link-text vs href, HTML │
                       └───────┬───────────────────────┬────────┘
                               ▼                       ▼
              ┌────────────────────────────┐ ┌──────────────────────┐
              │ 3. rules.py                │ │ 4. model.py          │
              │ 15 rule-based indicators   │ │ TF-IDF + LogReg      │
              │ (IP URLs, shorteners, TLDs,│ │ (pre-trained via     │
              │ homoglyphs, urgency EN/AR, │ │  joblib, loaded only)│
              │ credentials, forms, SPF…) │ └──────────┬───────────┘
              └───────────────┬────────────┘            │
                              ▼                         ▼
                       ┌────────────────────────────────────────┐
                       │ 5. scoring.py                           │
                       │ score = 0.6 × model + 0.4 × rules (0–100)│
                       │ <40 SAFE · 40–70 SUSPICIOUS · >70 PHISH │
                       └───────────────────┬────────────────────┘
                                           ▼
                       ┌────────────────────────────────────────┐
                       │ 6. explain.py — fired rules + why,     │
                       │ top TF-IDF words, model confidence,    │
                       │ verdict + Arabic hint                  │
                       └────────────────────────────────────────┘

                       7. safety.py — enforced across ALL steps:
                       no fetch / no DNS / no sockets / no execution
```

## How the scoring works

1. **Rule engine (0–100):** 15 indicators each add a fixed weight (e.g. raw
   IP link = 25, brand-lookalike domain = 25, urgency language = 18,
   SPF fail = 25, HTML credential form = 18 …). The sum is capped at 100.
2. **AI model (0–100):** a TF-IDF (word 1–2 grams) + Logistic Regression
   classifier trained on the bundled `data/training_emails.csv`
   (60 labeled samples, English + Arabic) outputs P(phishing) × 100.
3. **Final score** = `0.6 × model_score + 0.4 × rule_score`, clipped to
   0–100. If the model artifact is missing, the rule score alone is used.

| Score | Verdict |
|---|---|
| < 40 | SAFE |
| 40 – 70 | SUSPICIOUS |
| > 70 | PHISHING |

## The AI model

- Trained **offline, once**, by `scripts/train_model.py`; the artifact
  `models/phishlens_model.joblib` ships with the repo.
- At inference PhishLens **loads** it — it never trains at analysis time.
- Explanations use the classifier coefficients on the TF-IDF features
  actually present in the email ("suspended", "verify", "فوراً" …).

Retrain (optional):

```bash
python scripts/train_model.py            # edit data/training_emails.csv first
```

## Safety guarantees (component 7)

- URLs are parsed **as strings only** (regex + `urlparse`); defanged forms
  (`hxxp://`, `example[.]com`) are normalized for inspection, never opened.
- No DNS, no HTTP, no sockets — proven by
  `tests/test_model_scoring_safety.py::test_analysis_makes_no_network_calls`
  which monkeypatches `socket.socket` to raise, then runs the full pipeline.
- Attachments: filenames and sizes only; payload bytes are never decoded,
  written to disk, or executed.

## Tests

```bash
pytest -v          # 33 tests across all 7 components, incl. offline-safety
```

## Limitations

- The bundled dataset (60 samples) is small and synthetic-ish; expect lower
  accuracy on real-world mail than a production dataset (e.g. Nazario or
  Enron+SpamAssassin) would give. The rule engine compensates on classic
  phishing patterns.
- Arabic keyword coverage is a starter set, not exhaustive.
- Image-only phishing (no text) can evade both engines.
- PhishLens is an assistive tool, not a legal arbiter: a SAFE verdict is not
  a guarantee — always apply common sense.

## License

MIT — see [LICENSE](LICENSE).

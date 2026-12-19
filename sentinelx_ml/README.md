# SentinelX - Member 2 (Machine Learning Developer)

URL threat classification for the SentinelX platform: feature extraction, a
Random Forest model, a prediction function and a drop-in Python module for the
FastAPI backend (Member 1).

## IMPORTANT - demo model

The bundled model in `sentinelx_ml/model/` was trained on **synthetic URLs**
(`sentinelx_ml/synthetic.py`) so that everything runs out of the box. Its
metadata says `"model_mode": "demo-synthetic"` and every prediction carries
`"is_demo_model": true`. **Do not present its output as real-world threat
detection.** Its ~99% holdout accuracy only shows it recovers patterns in
generated data. Retrain on a real labelled dataset (below) before production;
real-world accuracy will be much lower and must be measured on your own data.

## What is included

| Item | Purpose |
|------|---------|
| `sentinelx_ml/features.py` | 42 lexical URL features (no network access, URL is never visited) + human-readable indicators |
| `sentinelx_ml/train.py` | Trains the Random Forest from a CSV or synthetic data; writes model + `metadata.json` with holdout metrics |
| `sentinelx_ml/predict.py` | `predict_url`, `predict_batch`, `model_info`, `ThreatClassifier` |
| `sentinelx_ml/model/` | Trained demo model + metadata |
| `contracts/ml_prediction.schema.json` | JSON Schema of the prediction result (copy to `shared/contracts`) |
| `examples/fastapi_integration.py` | Ready-made FastAPI endpoints |
| `tests/test_ml.py` | 13 unit tests |
| `data/sample_urls.csv` | 600 **synthetic** rows showing the CSV format |

## Setup (Windows PowerShell)

```powershell
cd SENTINELX_MEMBER_2
python -m venv .venv
.\.venv\Scripts\Activate.ps1
# If activation is blocked:  Set-ExecutionPolicy -Scope Process Bypass
pip install -r requirements.txt
python -m unittest discover -s tests -v
```

Try it:

```powershell
python -m sentinelx_ml.predict "http://paypal-secure-login.xyz/verify" "https://github.com"
```

## Backend integration (Member 1)

Option A - install into the backend's virtual environment:

```powershell
pip install -e C:\path\to\SENTINELX_MEMBER_2
```

Option B - copy the `sentinelx_ml` folder next to the backend code (it is self-contained, model included).

```python
from sentinelx_ml import predict_url, predict_batch, model_info

result = predict_url("http://paypal-secure-login.xyz/verify")
# {
#   "url": "...", "label": "PHISHING", "confidence": 0.99, "risk_score": 100,
#   "is_threat": true,
#   "probabilities": {"malicious": 0.0, "phishing": 0.99, "safe": 0.01},
#   "indicators": ["Domain imitates a well-known brand name", ...],
#   "model_version": "rf-...", "model_mode": "demo-synthetic",
#   "is_demo_model": true, "error": null
# }
```

* `predict_url` never raises for bad input; it returns `label: "UNKNOWN"` with an `error` message.
* It raises `ModelNotFoundError` if the model files are missing (a deployment bug, surfaced on purpose).
* The model loads once per process (thread-safe lazy singleton). Use `predict_batch` for lists.
* Custom model location: set `SENTINELX_ML_MODEL_DIR` or pass `ThreatClassifier(model_dir=...)`.
* Run the example service: `pip install fastapi uvicorn` then `uvicorn examples.fastapi_integration:app --port 8001`.
* Pass `model_mode` / `is_demo_model` through to clients so the UI can label demo results.

### Labels and confidence

The model predicts `safe`, `phishing` or `malicious`. With `p_threat = 1 - P(safe)`:

| Condition | Label | `confidence` |
|-----------|-------|--------------|
| `p_threat >= 0.60` | `PHISHING` or `MALICIOUS` (higher class probability) | `p_threat` |
| `0.35 <= p_threat < 0.60` | `SUSPICIOUS` | `p_threat` |
| `p_threat < 0.35` | `SAFE` | `P(safe)` |
| invalid input | `UNKNOWN` | `0.0` |

`risk_score` = `p_threat` x 100. Thresholds are constructor arguments
(`threat_threshold`, `suspicious_threshold`); tune them on real validation data.
`indicators` are rule-based hints about what looks odd in the URL, not the model's reasoning.

## Training on a real dataset

Prepare a CSV with header `url,label` (labels: safe/benign, phishing, malicious/malware/defacement).
Common sources: PhishTank or OpenPhish (phishing), URLhaus (malware), Tranco top sites (benign);
check each source's licence and terms. Use full URLs, including paths, and balance the classes sensibly.

```powershell
python -m sentinelx_ml.train --data C:\data\urls.csv
```

This overwrites `sentinelx_ml/model/` and records holdout accuracy, threat recall,
false-positive rate on safe URLs and a confusion matrix in `metadata.json`
(shown in the console). The shipped model is refit on all data after evaluation.
Use `--out <dir>` to keep several models side by side.

Tips for real data: de-duplicate (done automatically), avoid benign sets made only of
top-ranked domains (the model will over-flag ordinary small sites), and keep a
time-separated test set because phishing patterns drift.

## Limitations

* Lexical features only: no page content, domain age, WHOIS, TLS or reputation lookups. Well-disguised or compromised legitimate sites can be missed; unusual but legitimate URLs can be flagged.
* Scheme-less input is treated as `http://`, so pass full URLs when possible.
* Model files are pickles (joblib): only load files you trained or trust.
* Use as one signal alongside blocklists/threat intelligence, not as the sole decision.

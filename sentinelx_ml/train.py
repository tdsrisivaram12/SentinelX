"""Train the SentinelX URL Random Forest.

Usage (from the project root):
    python -m sentinelx_ml.train                       # DEMO model on synthetic data
    python -m sentinelx_ml.train --data urls.csv       # real model from labelled CSV

CSV format: header row with columns ``url,label``. Accepted labels (case-insens.):
    safe:      safe, benign, good, legitimate, 0
    phishing:  phishing, phish
    malicious: malicious, malware, defacement, bad, 1
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

from .config import DEFAULT_MODEL_DIR, METADATA_FILENAME, MODEL_FILENAME
from .features import FEATURE_NAMES, InvalidURLError, extract_features, features_to_vector
from .synthetic import generate_dataset

DEFAULT_OUT_DIR = DEFAULT_MODEL_DIR

LABEL_MAP = {
    "safe": "safe", "benign": "safe", "good": "safe", "legitimate": "safe", "0": "safe",
    "phishing": "phishing", "phish": "phishing",
    "malicious": "malicious", "malware": "malicious", "defacement": "malicious",
    "bad": "malicious", "1": "malicious",
}


def load_csv(path: Path) -> List[Tuple[str, str]]:
    rows: List[Tuple[str, str]] = []
    seen = set()
    unknown_labels = set()
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames or not {"url", "label"} <= {f.strip().lower() for f in reader.fieldnames}:
            raise SystemExit("CSV must have header columns: url,label")
        for raw in reader:
            row = {k.strip().lower(): (v or "").strip() for k, v in raw.items() if k}
            url, label = row.get("url", ""), LABEL_MAP.get(row.get("label", "").lower())
            if not label:
                unknown_labels.add(row.get("label", ""))
                continue
            if url and url not in seen:  # de-duplicate to avoid train/test leakage
                seen.add(url)
                rows.append((url, label))
    if unknown_labels:
        print(f"[warn] ignored rows with unrecognised labels: {sorted(unknown_labels)[:10]}")
    return rows


def build_matrix(rows: List[Tuple[str, str]]) -> Tuple[np.ndarray, np.ndarray, int]:
    X, y, skipped = [], [], 0
    for url, label in rows:
        try:
            X.append(features_to_vector(extract_features(url)))
            y.append(label)
        except InvalidURLError:
            skipped += 1
    return np.asarray(X, dtype=float), np.asarray(y), skipped


def train(rows: List[Tuple[str, str]], out_dir: Path, mode: str, n_estimators: int = 200,
          seed: int = 42) -> Dict:
    X, y, skipped = build_matrix(rows)
    classes = sorted(set(y))
    if len(classes) < 2 or "safe" not in classes:
        raise SystemExit(f"Need 'safe' plus at least one threat class; found {classes}")
    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.2, stratify=y, random_state=seed)

    model = RandomForestClassifier(
        n_estimators=n_estimators, max_depth=24, min_samples_leaf=2,
        class_weight="balanced_subsample", n_jobs=-1, random_state=seed,
    )
    model.fit(X_tr, y_tr)
    pred = model.predict(X_te)

    report = classification_report(y_te, pred, output_dict=True, zero_division=0)
    cm = confusion_matrix(y_te, pred, labels=list(model.classes_))
    safe_mask = y_te == "safe"
    threat_recall = float(np.mean(pred[~safe_mask] != "safe")) if (~safe_mask).any() else None
    false_positive_rate = float(np.mean(pred[safe_mask] != "safe")) if safe_mask.any() else None
    top = sorted(zip(FEATURE_NAMES, model.feature_importances_), key=lambda t: -t[1])[:12]

    # Refit on ALL data for the shipped model (holdout metrics above are from the split model).
    model.fit(X, y)

    out_dir.mkdir(parents=True, exist_ok=True)
    version = f"rf-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
    meta = {
        "model_version": version,
        "model_mode": mode,  # "demo-synthetic" or "trained-dataset"
        "algorithm": "RandomForestClassifier",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "n_samples": int(len(y)),
        "n_skipped_invalid": skipped,
        "classes": [str(c) for c in model.classes_],
        "feature_names": FEATURE_NAMES,
        "sklearn_version": sklearn.__version__,
        "holdout_metrics": {
            "accuracy": float(report["accuracy"]),
            "threat_recall": threat_recall,
            "safe_false_positive_rate": false_positive_rate,
            "per_class": {c: {k: float(v) for k, v in report[c].items()} for c in model.classes_},
            "confusion_matrix": {"labels": [str(c) for c in model.classes_], "matrix": cm.tolist()},
        },
        "top_feature_importances": [{"feature": f, "importance": float(i)} for f, i in top],
    }
    joblib.dump(model, out_dir / MODEL_FILENAME, compress=3)
    (out_dir / METADATA_FILENAME).write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Train the SentinelX URL threat model")
    ap.add_argument("--data", type=Path, help="Labelled CSV (url,label). Omit to build a DEMO model from synthetic data.")
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT_DIR, help="Output directory for model + metadata")
    ap.add_argument("--n-estimators", type=int, default=200)
    ap.add_argument("--synthetic-size", type=int, default=6000)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args(argv)

    if args.data:
        rows, mode = load_csv(args.data), "trained-dataset"
        print(f"Loaded {len(rows)} unique labelled URLs from {args.data}")
    else:
        rows, mode = generate_dataset(args.synthetic_size, args.seed), "demo-synthetic"
        print("[WARNING] No --data given: training a DEMO model on SYNTHETIC URLs.")
        print("          Do NOT present its output as real-world threat detection.")

    meta = train(rows, args.out, mode, args.n_estimators, args.seed)
    m = meta["holdout_metrics"]
    print(f"\nModel saved to {args.out}  (version {meta['model_version']}, mode {mode})")
    print(f"Holdout accuracy:            {m['accuracy']:.3f}")
    print(f"Threat recall:               {m['threat_recall']:.3f}")
    print(f"Safe false-positive rate:    {m['safe_false_positive_rate']:.3f}")
    if mode == "demo-synthetic":
        print("\nNote: synthetic-data metrics measure pattern recall on generated URLs only.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

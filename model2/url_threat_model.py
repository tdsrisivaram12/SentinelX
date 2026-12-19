"""Embedded URL Threat ML Model for SentinelX Model 2.

Trained on the user-provided real-world `malicious_phish.csv` dataset
(651k+ URLs labeled benign, defacement, phishing, malware). Compares
Random Forest and XGBoost on lexical/structural URL security features,
evaluates on a held-out test split, and exports the best model via joblib
for scoring embedded URLs extracted from PDF documents.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier

MODEL2_DIR = Path(__file__).resolve().parent
USER_URL_DATASET = MODEL2_DIR / "data" / "user_datasets" / "malicious_phish.csv"
PHISHING_SITE_DATASET = MODEL2_DIR / "data" / "user_datasets" / "phishing_site_urls.csv"
ARTIFACTS_DIR = MODEL2_DIR / "artifacts"
URL_MODEL_PATH = ARTIFACTS_DIR / "url_threat_model.joblib"
URL_EVAL_REPORT_PATH = ARTIFACTS_DIR / "url_evaluation_report.json"

RANDOM_STATE = 42

URL_LABEL_MAP: Dict[str, int] = {
    "benign": 0,
    "defacement": 1,
    "phishing": 2,
    "malware": 3,
}
INV_URL_LABEL_MAP: Dict[int, str] = {v: k.upper() for k, v in URL_LABEL_MAP.items()}

URL_FEATURE_COLUMNS: List[str] = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "dot_count",
    "hyphen_count",
    "underscore_count",
    "slash_count",
    "question_count",
    "equal_count",
    "at_count",
    "ampersand_count",
    "percent_count",
    "digit_count",
    "letter_count",
    "digit_ratio",
    "letter_ratio",
    "shannon_entropy",
    "has_ip_address",
    "is_shortener",
    "subdomain_count",
    "suspicious_keyword_count",
]

_IP_REGEX = re.compile(
    r"(?:^|://|\.)(?:\d{1,3}\.){3}\d{1,3}(?:[:/]|$)"
)
_SHORTENERS = (
    "bit.ly",
    "goo.gl",
    "tinyurl.com",
    "t.co",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "adf.ly",
    "shorte.st",
    "tiny.cc",
    "rebrand.ly",
)
_SHORTENER_REGEX = re.compile(
    r"(?:^|://|www\.)(?:" + "|".join(re.escape(s) for s in _SHORTENERS) + r")(?:/|$)",
    re.IGNORECASE,
)
_SUSPICIOUS_KEYWORDS_REGEX = re.compile(
    r"(?:login|verify|secure|account|update|banking|confirm|signin|paypal|ebay|"
    r"password|admin|wp-admin|wp-content|cmd|shell|exe|apk|wallet|recover|support|"
    r"free|bonus|click|credential)",
    re.IGNORECASE,
)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def normalize_url_for_features(url: str) -> str:
    """Normalize URL by stripping scheme, leading 'www.', and trailing slash.

    Eliminates scheme-presence bias in malicious_phish.csv (where benign rows
    mostly omit http/https while defacement/malware rows include it).
    """
    u = str(url).strip()
    u = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", u)
    u = re.sub(r"^www\.", "", u, flags=re.IGNORECASE)
    u = u.rstrip("/")
    return u


def extract_single_url_features(url: str) -> Dict[str, float]:
    """Extract scheme-invariant lexical and structural features from a single URL."""
    u = normalize_url_for_features(url)
    u_len = len(u)
    parsed = urlparse(f"http://{u}")
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    digit_count = sum(ch.isdigit() for ch in u)
    letter_count = sum(ch.isalpha() for ch in u)

    return {
        "url_length": float(u_len),
        "hostname_length": float(len(host)),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "dot_count": float(u.count(".")),
        "hyphen_count": float(u.count("-")),
        "underscore_count": float(u.count("_")),
        "slash_count": float(u.count("/")),
        "question_count": float(u.count("?")),
        "equal_count": float(u.count("=")),
        "at_count": float(u.count("@")),
        "ampersand_count": float(u.count("&")),
        "percent_count": float(u.count("%")),
        "digit_count": float(digit_count),
        "letter_count": float(letter_count),
        "digit_ratio": float(digit_count / u_len) if u_len else 0.0,
        "letter_ratio": float(letter_count / u_len) if u_len else 0.0,
        "shannon_entropy": float(_shannon_entropy(u)),
        "has_ip_address": float(1 if _IP_REGEX.search(u) else 0),
        "is_shortener": float(1 if _SHORTENER_REGEX.search(u) else 0),
        "subdomain_count": float(max(0, host.count(".") - 1)) if host else 0.0,
        "suspicious_keyword_count": float(len(_SUSPICIOUS_KEYWORDS_REGEX.findall(u))),
    }


def extract_url_features_batch(urls: pd.Series) -> pd.DataFrame:
    """Fast vectorized scheme-invariant feature extraction for large URL datasets."""
    s = (
        urls.astype(str)
        .str.strip()
        .str.replace(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", regex=True)
        .str.replace(r"^www\.", "", case=False, regex=True)
        .str.rstrip("/")
    )

    # Fast host/path/query splitting on normalized URL
    host_part = (
        s.str.split("/", n=1)
        .str[0]
        .str.split("?", n=1)
        .str[0]
        .str.split(":", n=1)
        .str[0]
        .str.lower()
    )
    after_host = s.str.split("/", n=1).str[1].fillna("")
    path_part = after_host.str.split("?", n=1).str[0]
    query_part = s.str.split("?", n=1).str[1].fillna("")

    url_len = s.str.len().astype(np.float32)
    safe_len = url_len.replace(0, 1.0)

    digit_count = s.str.count(r"\d").astype(np.float32)
    letter_count = s.str.count(r"[A-Za-z]").astype(np.float32)

    features = pd.DataFrame(
        {
            "url_length": url_len,
            "hostname_length": host_part.str.len().astype(np.float32),
            "path_length": path_part.str.len().astype(np.float32),
            "query_length": query_part.str.len().astype(np.float32),
            "dot_count": s.str.count(r"\.").astype(np.float32),
            "hyphen_count": s.str.count(r"-").astype(np.float32),
            "underscore_count": s.str.count(r"_").astype(np.float32),
            "slash_count": s.str.count(r"/").astype(np.float32),
            "question_count": s.str.count(r"\?").astype(np.float32),
            "equal_count": s.str.count(r"=").astype(np.float32),
            "at_count": s.str.count(r"@").astype(np.float32),
            "ampersand_count": s.str.count(r"&").astype(np.float32),
            "percent_count": s.str.count(r"%").astype(np.float32),
            "digit_count": digit_count,
            "letter_count": letter_count,
            "digit_ratio": (digit_count / safe_len).astype(np.float32),
            "letter_ratio": (letter_count / safe_len).astype(np.float32),
            "shannon_entropy": np.array(
                [_shannon_entropy(u) for u in s.tolist()], dtype=np.float32
            ),
            "has_ip_address": s.str.contains(_IP_REGEX, regex=True).astype(np.float32),
            "is_shortener": s.str.contains(_SHORTENER_REGEX, regex=True).astype(np.float32),
            "subdomain_count": (host_part.str.count(r"\.") - 1).clip(lower=0).astype(np.float32),
            "suspicious_keyword_count": s.str.count(_SUSPICIOUS_KEYWORDS_REGEX).astype(np.float32),
        }
    )
    return features[URL_FEATURE_COLUMNS]


def _eval_multiclass(y_true: np.ndarray, y_prob: np.ndarray) -> Dict[str, Any]:
    y_pred = np.argmax(y_prob, axis=1)
    # Also compute binary threat metrics (non-benign = 1 vs benign = 0)
    y_true_bin = (y_true > 0).astype(int)
    y_prob_threat = 1.0 - y_prob[:, 0]
    y_pred_bin = (y_pred > 0).astype(int)

    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "macro_precision": round(
            float(precision_score(y_true, y_pred, average="macro", zero_division=0)), 4
        ),
        "macro_recall": round(
            float(recall_score(y_true, y_pred, average="macro", zero_division=0)), 4
        ),
        "macro_f1": round(
            float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4
        ),
        "weighted_f1": round(
            float(f1_score(y_true, y_pred, average="weighted", zero_division=0)), 4
        ),
        "roc_auc_ovr": round(
            float(roc_auc_score(y_true, y_prob, multi_class="ovr", average="macro")), 4
        ),
        "binary_threat_recall": round(
            float(recall_score(y_true_bin, y_pred_bin, zero_division=0)), 4
        ),
        "binary_threat_precision": round(
            float(precision_score(y_true_bin, y_pred_bin, zero_division=0)), 4
        ),
        "binary_threat_roc_auc": round(
            float(roc_auc_score(y_true_bin, y_prob_threat)), 4
        ),
        "confusion_matrix": confusion_matrix(y_true, y_pred).tolist(),
    }


def train_url_threat_model(
    dataset_path: Path = USER_URL_DATASET,
    phishing_dataset_path: Optional[Path] = PHISHING_SITE_DATASET,
) -> Dict[str, Any]:
    """Train, compare (Random Forest vs XGBoost), evaluate, and export URL threat model.

    Combines both Kaggle real-world URL datasets when present:
      - sid321axn/malicious-urls-dataset (malicious_phish.csv)
      - taruntiwarihp/phishing-site-urls (phishing_site_urls.csv)
    Deduplicates on normalized URLs and removes conflicting labels before splitting.
    """
    frames: List[pd.DataFrame] = []
    sources_used: List[str] = []
    raw_rows_total = 0

    if dataset_path.is_file():
        print(f"Loading Kaggle dataset 1: {dataset_path}")
        d1 = pd.read_csv(dataset_path, low_memory=False)
        raw_rows_total += len(d1)
        d1 = d1.dropna(subset=["url", "type"]).copy()
        d1 = pd.DataFrame(
            {
                "url": d1["url"].astype(str).str.strip(),
                "type": d1["type"].astype(str).str.strip().str.lower(),
                "priority": 1,  # finer-grained 4-class label
            }
        )
        d1 = d1[d1["type"].isin(URL_LABEL_MAP.keys()) & (d1["url"].str.len() > 0)]
        frames.append(d1)
        sources_used.append("sid321axn/malicious-urls-dataset (malicious_phish.csv)")

    if phishing_dataset_path is not None and phishing_dataset_path.is_file():
        print(f"Loading Kaggle dataset 2: {phishing_dataset_path}")
        d2 = pd.read_csv(phishing_dataset_path, low_memory=False)
        raw_rows_total += len(d2)
        d2 = d2.dropna(subset=["URL", "Label"]).copy()
        label_norm = (
            d2["Label"]
            .astype(str)
            .str.strip()
            .str.lower()
            .map({"good": "benign", "bad": "phishing"})
        )
        d2 = pd.DataFrame(
            {
                "url": d2["URL"].astype(str).str.strip(),
                "type": label_norm,
                "priority": 2,
            }
        )
        d2 = d2[d2["type"].isin(URL_LABEL_MAP.keys()) & (d2["url"].str.len() > 0)]
        frames.append(d2)
        sources_used.append("taruntiwarihp/phishing-site-urls (phishing_site_urls.csv)")

    if not frames:
        raise FileNotFoundError(
            f"No URL datasets found at {dataset_path} or {phishing_dataset_path}"
        )

    df = pd.concat(frames, ignore_index=True)
    # Normalize URL key before deduplication so identical normalized URLs cannot leak across splits
    df["norm_url"] = (
        df["url"]
        .str.replace(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", regex=True)
        .str.replace(r"^www\.", "", case=False, regex=True)
        .str.rstrip("/")
        .str.lower()
    )
    df["is_malicious"] = (df["type"] != "benign").astype(int)

    # Drop URLs with conflicting benign vs malicious labels across datasets
    bin_nunique = df.groupby("norm_url")["is_malicious"].transform("nunique")
    conflicting = int((bin_nunique > 1).sum())
    df = df[bin_nunique == 1].copy()

    # Keep finer-grained label (priority=1 from malicious_phish.csv) when URL is in both
    df = (
        df.sort_values("priority")
        .drop_duplicates(subset=["norm_url"], keep="first")
        .reset_index(drop=True)
    )
    df["label"] = df["type"].map(URL_LABEL_MAP).astype(int)

    print(
        f"Combined unique normalized URLs: {len(df):,} "
        f"(raw_total={raw_rows_total:,}, conflicting_dropped={conflicting:,})"
    )
    print("Class counts:", df["type"].value_counts().to_dict())

    print("Extracting 22 scheme-invariant lexical/structural URL features...")
    X = extract_url_features_batch(df["url"])
    y = df["label"].values

    # Stratified 70% / 15% / 15% split
    X_train_val, X_test, y_train_val, y_test = train_test_split(
        X, y, test_size=0.15, stratify=y, random_state=RANDOM_STATE
    )
    X_train, X_val, y_train, y_val = train_test_split(
        X_train_val,
        y_train_val,
        test_size=0.15 / 0.85,
        stratify=y_train_val,
        random_state=RANDOM_STATE,
    )
    print(f"Splits -> Train: {len(X_train):,} | Val: {len(X_val):,} | Test: {len(X_test):,}")

    # Class imbalance handling strictly on training split
    train_sample_weights = compute_sample_weight(class_weight="balanced", y=y_train)

    print("\n--- Training Random Forest URL Classifier ---")
    rf = RandomForestClassifier(
        n_estimators=150,
        max_depth=24,
        min_samples_split=4,
        class_weight="balanced",
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )
    rf.fit(X_train, y_train)
    rf_val_prob = rf.predict_proba(X_val)
    rf_val_metrics = _eval_multiclass(y_val, rf_val_prob)

    print("\n--- Training XGBoost URL Classifier ---")
    xgb = XGBClassifier(
        objective="multi:softprob",
        num_class=4,
        eval_metric="mlogloss",
        tree_method="hist",
        n_estimators=350,
        max_depth=10,
        learning_rate=0.1,
        subsample=0.9,
        colsample_bytree=0.85,
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )
    xgb.fit(X_train, y_train, sample_weight=train_sample_weights)
    xgb_val_prob = xgb.predict_proba(X_val)
    xgb_val_metrics = _eval_multiclass(y_val, xgb_val_prob)

    # Select best on validation macro_f1 and binary_threat_recall
    rf_key = (rf_val_metrics["macro_f1"], rf_val_metrics["binary_threat_recall"])
    xgb_key = (xgb_val_metrics["macro_f1"], xgb_val_metrics["binary_threat_recall"])

    if xgb_key >= rf_key:
        best_name = "XGBoost"
        best_model = xgb
        best_val = xgb_val_metrics
    else:
        best_name = "RandomForest"
        best_model = rf
        best_val = rf_val_metrics

    # Final evaluation on held-out test set
    rf_test_metrics = _eval_multiclass(y_test, rf.predict_proba(X_test))
    xgb_test_metrics = _eval_multiclass(y_test, xgb.predict_proba(X_test))
    best_test_prob = best_model.predict_proba(X_test)
    best_test_pred = np.argmax(best_test_prob, axis=1)
    cls_report = classification_report(
        y_test,
        best_test_pred,
        target_names=["BENIGN", "DEFACEMENT", "PHISHING", "MALWARE"],
        output_dict=True,
    )

    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    bundle = {
        "model": best_model,
        "model_name": best_name,
        "feature_columns": URL_FEATURE_COLUMNS,
        "label_map": INV_URL_LABEL_MAP,
        "datasets": sources_used,
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "validation_metrics": best_val,
    }
    joblib.dump(bundle, URL_MODEL_PATH)

    report = {
        "datasets": sources_used,
        "raw_rows_total": raw_rows_total,
        "conflicting_rows_removed": conflicting,
        "cleaned_unique_normalized_urls": int(len(df)),
        "class_distribution": df["type"].value_counts().to_dict(),
        "splits": {
            "train": int(len(X_train)),
            "val": int(len(X_val)),
            "test": int(len(X_test)),
        },
        "selected_model": best_name,
        "validation_comparison": {
            "RandomForest": rf_val_metrics,
            "XGBoost": xgb_val_metrics,
        },
        "test_comparison": {
            "RandomForest": rf_test_metrics,
            "XGBoost": xgb_test_metrics,
        },
        "selected_model_classification_report": cls_report,
        "saved_model_path": str(URL_MODEL_PATH),
    }
    URL_EVAL_REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("\n=== URL Threat Model Summary ===")
    print(json.dumps(report, indent=2))
    return report


class URLThreatPredictor:
    """Loads the trained URL threat classifier to score URLs embedded in PDFs."""

    # Ignore benign XML/C2PA namespace & certificate URIs commonly found in PDF metadata
    _BENIGN_SCHEMA_PREFIXES = (
        "http://www.w3.org/",
        "https://www.w3.org/",
        "http://ns.adobe.com/",
        "http://purl.org/",
        "http://crt-c2pa.",
        "http://ocsp-c2pa.",
        "http://cv.iptc.org/",
    )

    def __init__(self, model_path: str | Path = URL_MODEL_PATH) -> None:
        self.model_path = Path(model_path)
        if not self.model_path.is_file():
            raise FileNotFoundError(
                f"URL threat model not found at {self.model_path}. "
                "Run `python -m model2.url_threat_model` first."
            )
        bundle = joblib.load(self.model_path)
        self.model = bundle["model"]
        self.model_name: str = bundle["model_name"]
        self.feature_columns: List[str] = bundle["feature_columns"]
        self.label_map: Dict[int, str] = bundle["label_map"]

    def is_metadata_schema_uri(self, url: str) -> bool:
        low = url.lower().strip()
        return any(low.startswith(p) for p in self._BENIGN_SCHEMA_PREFIXES)

    def predict_urls(self, urls: List[str]) -> Dict[str, Any]:
        """Score a list of extracted PDF URLs and summarize embedded URL risk."""
        scorable = [u for u in urls if u and not self.is_metadata_schema_uri(u)]
        if not scorable:
            return {
                "model": self.model_name,
                "urls_scored": 0,
                "flagged_urls": [],
                "max_threat_probability": 0.0,
                "results": [],
            }

        X = pd.DataFrame([extract_single_url_features(u) for u in scorable])[
            self.feature_columns
        ]
        probs = self.model.predict_proba(X)

        results: List[Dict[str, Any]] = []
        flagged: List[Dict[str, Any]] = []
        max_threat = 0.0

        for url, p_vec in zip(scorable, probs):
            pred_idx = int(np.argmax(p_vec))
            pred_label = self.label_map[pred_idx]
            p_benign = float(p_vec[0])
            threat_prob = round(1.0 - p_benign, 4)
            max_threat = max(max_threat, threat_prob)

            entry = {
                "url": url,
                "prediction": pred_label,
                "confidence": round(float(p_vec[pred_idx]), 4),
                "threat_probability": threat_prob,
                "probabilities": {
                    self.label_map[i]: round(float(p_vec[i]), 4)
                    for i in range(len(p_vec))
                },
            }
            results.append(entry)
            if pred_label != "BENIGN" and threat_prob >= 0.65:
                flagged.append(entry)

        return {
            "model": self.model_name,
            "urls_scored": len(scorable),
            "flagged_url_count": len(flagged),
            "max_threat_probability": round(max_threat, 4),
            "flagged_urls": flagged,
            "results": results,
        }


if __name__ == "__main__":
    train_url_threat_model()

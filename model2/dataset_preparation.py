"""Dataset preparation pipeline for SentinelX Model 2 (PDF Threat Detection).

Uses the publicly available CIC-Evasive-PDFMal2022 dataset (Canadian Institute
for Cybersecurity, University of New Brunswick) with authentic Benign and
Malicious labels. Performs cleaning, deduplication, categorical normalization,
derived structural feature engineering, and leakage-free stratified
train / validation / test splitting.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

from model2.pdf_features import CIC_BASE_FEATURES

MODEL2_DIR = Path(__file__).resolve().parent
DATA_DIR = MODEL2_DIR / "data"
USER_DATA_DIR = DATA_DIR / "user_datasets"
USER_PDF_CSV = USER_DATA_DIR / "PDFMalware2022.csv"
USER_PDF_PARQUET = USER_DATA_DIR / "PDFMalware2022.parquet"
RAW_DATASET_PATH = USER_PDF_CSV if USER_PDF_CSV.is_file() else (DATA_DIR / "PDFMalware2022.csv")
PROCESSED_DIR = DATA_DIR / "processed"

PUBLIC_DATASET_URL = (
    "https://raw.githubusercontent.com/arcofiero/"
    "PDF_Malware_Detection/main/PDFMalware2022.csv"
)

CATEGORICAL_FEATURES: List[str] = ["text", "header"]
NUMERIC_BASE_FEATURES: List[str] = [
    c for c in CIC_BASE_FEATURES if c not in CATEGORICAL_FEATURES
]
DERIVED_NUMERIC_FEATURES: List[str] = [
    "obj_endobj_diff",
    "stream_endstream_diff",
    "js_total",
    "suspicious_action_total",
    "obfuscation_indicator_total",
    "has_valid_header",
    "pages_mismatch",
]
MODEL_NUMERIC_FEATURES: List[str] = NUMERIC_BASE_FEATURES + DERIVED_NUMERIC_FEATURES
MODEL_ALL_FEATURES: List[str] = MODEL_NUMERIC_FEATURES + CATEGORICAL_FEATURES

LABEL_MAP: Dict[str, int] = {"Benign": 0, "Malicious": 1}
VALID_HEADERS = {
    "%PDF-1.0",
    "%PDF-1.1",
    "%PDF-1.2",
    "%PDF-1.3",
    "%PDF-1.4",
    "%PDF-1.5",
    "%PDF-1.6",
    "%PDF-1.7",
    "%PDF-2.0",
}


def normalize_text_category(val: object) -> str:
    """Normalize the 'text' categorical feature to clean known buckets."""
    if pd.isna(val):
        return "unclear"
    s = str(val).strip()
    if s in {"Yes", "No", "unclear"}:
        return s
    return "unclear"


def normalize_header_category(val: object) -> str:
    """Normalize PDF header strings to standard versions or anomaly buckets."""
    if pd.isna(val):
        return "missing_or_invalid"
    s = str(val).strip()
    if s in VALID_HEADERS:
        return s
    if s.startswith("%PDF-"):
        return "malformed_header"
    return "missing_or_invalid"


def add_derived_features(df: pd.DataFrame) -> pd.DataFrame:
    """Compute deterministic structural features identically for training & inference.

    Does NOT use any target labels or dataset-wide statistics (zero leakage).
    """
    out = df.copy()

    # Coerce all base numeric features cleanly (corrupted strings -> NaN)
    for col in NUMERIC_BASE_FEATURES:
        if col in out.columns:
            out[col] = pd.to_numeric(out[col], errors="coerce")
        else:
            out[col] = np.nan

    # Normalize categorical columns
    out["text"] = out["text"].map(normalize_text_category)
    out["header"] = out["header"].map(normalize_header_category)

    # Derived structural inconsistency & aggregate risk indicators
    out["obj_endobj_diff"] = (out["obj"] - out["endobj"]).abs()
    out["stream_endstream_diff"] = (out["stream"] - out["endstream"]).abs()

    js_pos = out["JS"].clip(lower=0)
    javascript_pos = out["Javascript"].clip(lower=0)
    out["js_total"] = js_pos + javascript_pos

    out["suspicious_action_total"] = (
        out["OpenAction"].clip(lower=0)
        + out["AA"].clip(lower=0)
        + out["launch"].clip(lower=0)
    )
    out["obfuscation_indicator_total"] = (
        out["ObjStm"].clip(lower=0)
        + out["JBIG2Decode"].clip(lower=0)
        + out["RichMedia"].clip(lower=0)
        + out["XFA"].clip(lower=0)
        + out["Colors"].clip(lower=0)
    )
    out["has_valid_header"] = out["header"].isin(VALID_HEADERS).astype(float)
    out["pages_mismatch"] = (
        out["pages"].clip(lower=0) - out["pageno"].clip(lower=0)
    ).abs()

    return out


def build_preprocessor() -> ColumnTransformer:
    """Build a leakage-free scikit-learn ColumnTransformer.

    Must be fit strictly on the training split.
    """
    numeric_pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
        ]
    )
    categorical_pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="most_frequent")),
            (
                "onehot",
                OneHotEncoder(handle_unknown="ignore", sparse_output=False),
            ),
        ]
    )
    return ColumnTransformer(
        transformers=[
            ("num", numeric_pipeline, MODEL_NUMERIC_FEATURES),
            ("cat", categorical_pipeline, CATEGORICAL_FEATURES),
        ],
        remainder="drop",
    )


def ensure_dataset_downloaded(dataset_path: Path = RAW_DATASET_PATH) -> Path:
    """Ensure CIC-Evasive-PDFMal2022 CSV exists locally, downloading if needed."""
    if dataset_path.is_file() and dataset_path.stat().st_size > 0:
        return dataset_path

    import requests

    dataset_path.parent.mkdir(parents=True, exist_ok=True)
    resp = requests.get(PUBLIC_DATASET_URL, timeout=60)
    resp.raise_for_status()
    dataset_path.write_bytes(resp.content)
    return dataset_path


def clean_dataset(raw_df: pd.DataFrame) -> Tuple[pd.DataFrame, Dict[str, int]]:
    """Clean raw CIC-Evasive-PDFMal2022 records without data leakage.

    Steps:
      1. Drop records with missing or unrecognized target labels.
      2. Coerce numeric columns (corrupt traceback tokens -> NaN, to be
         imputed strictly on the training split later) and normalize categoricals.
      3. Drop rows that are completely missing all numeric features.
      4. Remove conflicting duplicate feature vectors (same features, opposite
         labels) and deduplicate identical feature vectors so identical samples
         cannot leak across train / val / test splits.
    """
    stats: Dict[str, int] = {"raw_rows": int(len(raw_df))}

    df = raw_df.copy()
    # Keep only valid ground-truth labels (no synthetic/fake labels)
    df["Class"] = df["Class"].astype(str).str.strip()
    df = df[df["Class"].isin(LABEL_MAP.keys())].copy()
    stats["after_valid_label_filter"] = int(len(df))

    df["label"] = df["Class"].map(LABEL_MAP).astype(int)

    # Apply deterministic per-row feature cleaning & derived feature computation
    df = add_derived_features(df)

    # Drop rows with all numeric base features missing
    all_num_na = df[NUMERIC_BASE_FEATURES].isna().all(axis=1)
    df = df[~all_num_na].copy()
    stats["after_empty_row_drop"] = int(len(df))

    # Detect and drop conflicting duplicate feature vectors (same features, both classes)
    label_nunique = df.groupby(MODEL_ALL_FEATURES, dropna=False)["label"].transform(
        "nunique"
    )
    conflicting_mask = label_nunique > 1
    stats["conflicting_duplicates_removed"] = int(conflicting_mask.sum())
    df = df[~conflicting_mask].copy()

    # Deduplicate identical feature vectors to prevent train/val/test leakage
    before_dedup = len(df)
    df = df.drop_duplicates(subset=MODEL_ALL_FEATURES, keep="first").reset_index(
        drop=True
    )
    stats["exact_feature_duplicates_removed"] = int(before_dedup - len(df))
    stats["cleaned_rows"] = int(len(df))

    return df[MODEL_ALL_FEATURES + ["label"]], stats


def prepare_datasets(
    raw_path: Path = RAW_DATASET_PATH,
    output_dir: Path = PROCESSED_DIR,
    test_size: float = 0.15,
    val_size: float = 0.15,
    random_state: int = 42,
) -> Dict[str, object]:
    """Run full dataset preparation and write stratified train/val/test CSVs."""
    dataset_path = ensure_dataset_downloaded(raw_path)
    if dataset_path.suffix.lower() == ".parquet":
        raw_df = pd.read_parquet(dataset_path)
    else:
        raw_df = pd.read_csv(dataset_path, low_memory=False)
    cleaned_df, stats = clean_dataset(raw_df)

    X = cleaned_df[MODEL_ALL_FEATURES]
    y = cleaned_df["label"]

    # First split off held-out test set (stratified)
    X_train_val, X_test, y_train_val, y_test = train_test_split(
        X,
        y,
        test_size=test_size,
        stratify=y,
        random_state=random_state,
    )

    # Split remaining data into train and validation (stratified)
    relative_val_size = val_size / (1.0 - test_size)
    X_train, X_val, y_train, y_val = train_test_split(
        X_train_val,
        y_train_val,
        test_size=relative_val_size,
        stratify=y_train_val,
        random_state=random_state,
    )

    output_dir.mkdir(parents=True, exist_ok=True)
    train_df = X_train.copy()
    train_df["label"] = y_train.values
    val_df = X_val.copy()
    val_df["label"] = y_val.values
    test_df = X_test.copy()
    test_df["label"] = y_test.values

    train_path = output_dir / "train.csv"
    val_path = output_dir / "val.csv"
    test_path = output_dir / "test.csv"

    train_df.to_csv(train_path, index=False)
    val_df.to_csv(val_path, index=False)
    test_df.to_csv(test_path, index=False)

    # Verify zero overlap of exact feature vectors across splits
    summary = {
        "dataset_source": "CIC-Evasive-PDFMal2022 (UNB Canadian Institute for Cybersecurity)",
        "cleaning_stats": stats,
        "feature_counts": {
            "base_numeric": len(NUMERIC_BASE_FEATURES),
            "derived_numeric": len(DERIVED_NUMERIC_FEATURES),
            "categorical": len(CATEGORICAL_FEATURES),
            "total_input_features": len(MODEL_ALL_FEATURES),
        },
        "splits": {
            "train": {
                "rows": int(len(train_df)),
                "benign": int((y_train == 0).sum()),
                "malicious": int((y_train == 1).sum()),
            },
            "val": {
                "rows": int(len(val_df)),
                "benign": int((y_val == 0).sum()),
                "malicious": int((y_val == 1).sum()),
            },
            "test": {
                "rows": int(len(test_df)),
                "benign": int((y_test == 0).sum()),
                "malicious": int((y_test == 1).sum()),
            },
        },
        "benign_with_js_in_cleaned": int(
            ((cleaned_df["JS"] > 0) & (cleaned_df["label"] == 0)).sum()
        ),
        "malicious_without_js_in_cleaned": int(
            ((cleaned_df["JS"] <= 0) & (cleaned_df["label"] == 1)).sum()
        ),
        "missing_values_remaining_for_train_imputation": int(
            cleaned_df[MODEL_NUMERIC_FEATURES].isna().sum().sum()
        ),
    }

    summary_path = output_dir / "dataset_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


if __name__ == "__main__":
    report = prepare_datasets()
    print(json.dumps(report, indent=2))

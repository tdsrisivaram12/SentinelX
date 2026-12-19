"""Model training, hyperparameter tuning, and selection for SentinelX Model 2.

Trains and compares:
  - Random Forest Classifier
  - XGBoost Classifier

All preprocessing (median imputation, one-hot encoding) and class-imbalance
handling (SMOTE) are encapsulated inside an imblearn Pipeline fit strictly on
each training fold to prevent data leakage. Validation-set metrics guide model
selection and three-tier probability triage thresholds (BENIGN / SUSPICIOUS /
MALICIOUS), prioritizing malicious recall while controlling false positives.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Tuple

import joblib
import numpy as np
import pandas as pd
from imblearn.over_sampling import SMOTE
from imblearn.pipeline import Pipeline as ImbPipeline
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    fbeta_score,
    make_scorer,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import RandomizedSearchCV, StratifiedKFold
from xgboost import XGBClassifier

from model2.dataset_preparation import (
    CATEGORICAL_FEATURES,
    MODEL_ALL_FEATURES,
    MODEL_NUMERIC_FEATURES,
    PROCESSED_DIR,
    build_preprocessor,
    prepare_datasets,
)

MODEL2_DIR = Path(__file__).resolve().parent
ARTIFACTS_DIR = MODEL2_DIR / "artifacts"
BEST_MODEL_PATH = ARTIFACTS_DIR / "best_pdf_threat_model.joblib"
RF_MODEL_PATH = ARTIFACTS_DIR / "rf_model.joblib"
XGB_MODEL_PATH = ARTIFACTS_DIR / "xgb_model.joblib"
TRAINING_REPORT_PATH = ARTIFACTS_DIR / "training_comparison.json"

RANDOM_STATE = 42


def compute_binary_metrics(
    y_true: np.ndarray, y_prob: np.ndarray, threshold: float = 0.5
) -> Dict[str, Any]:
    """Compute binary classification metrics at a given probability threshold."""
    y_pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    return {
        "threshold": round(float(threshold), 4),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "f1_5_score": round(
            float(fbeta_score(y_true, y_pred, beta=1.5, zero_division=0)), 4
        ),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_prob)), 4),
        "false_positive_rate": round(fpr, 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def tune_triage_thresholds(
    y_val: np.ndarray, y_val_prob: np.ndarray
) -> Dict[str, float]:
    """Calibrate three-tier triage thresholds strictly on the validation set.

    - P(malicious) >= malicious_threshold  -> MALICIOUS
    - suspicious_threshold <= P < malicious -> SUSPICIOUS
    - P(malicious) < suspicious_threshold  -> BENIGN

    Prioritizes high malicious recall (catching threats at or above
    suspicious_threshold) while controlling false positives at malicious_threshold.
    """
    # 1. Select malicious_threshold maximizing F1_score with FPR <= 0.015 (fallback: best F1)
    best_mal_t = 0.50
    best_mal_score = -1.0
    for t in np.linspace(0.45, 0.85, 41):
        y_pred = (y_val_prob >= t).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_val, y_pred).ravel()
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 1.0
        f1 = f1_score(y_val, y_pred, zero_division=0)
        if fpr <= 0.015 and f1 > best_mal_score:
            best_mal_score = f1
            best_mal_t = float(t)

    if best_mal_score < 0:
        # Fallback: maximize F1 across [0.45, 0.80]
        for t in np.linspace(0.45, 0.80, 36):
            f1 = f1_score(y_val, (y_val_prob >= t).astype(int), zero_division=0)
            if f1 > best_mal_score:
                best_mal_score = f1
                best_mal_t = float(t)

    # 2. Select suspicious_threshold maximizing recall (>= 0.992 target) with controlled alert volume
    best_susp_t = min(0.30, round(best_mal_t - 0.15, 2))
    for t in np.linspace(0.35, 0.10, 26):
        if t >= best_mal_t - 0.10:
            continue
        rec = recall_score(y_val, (y_val_prob >= t).astype(int), zero_division=0)
        if rec >= 0.992:
            best_susp_t = float(t)
            break

    # Ensure well-separated band
    best_susp_t = round(min(best_susp_t, best_mal_t - 0.15), 2)
    best_susp_t = max(0.15, best_susp_t)
    best_mal_t = round(best_mal_t, 2)

    return {
        "suspicious_threshold": best_susp_t,
        "malicious_threshold": best_mal_t,
        "critical_threshold": 0.85,
    }


def _train_random_forest(
    X_train: pd.DataFrame, y_train: np.ndarray
) -> Tuple[ImbPipeline, Dict[str, Any]]:
    """Tune and fit a Random Forest pipeline with leakage-free SMOTE."""
    pipeline = ImbPipeline(
        steps=[
            ("preprocessor", build_preprocessor()),
            ("smote", SMOTE(random_state=RANDOM_STATE)),
            (
                "classifier",
                RandomForestClassifier(
                    random_state=RANDOM_STATE,
                    n_jobs=-1,
                ),
            ),
        ]
    )

    param_distributions = {
        "classifier__n_estimators": [200, 300, 400],
        "classifier__max_depth": [None, 15, 25, 35],
        "classifier__min_samples_split": [2, 5, 10],
        "classifier__min_samples_leaf": [1, 2, 4],
        "classifier__max_features": ["sqrt", "log2"],
        "classifier__class_weight": [None, "balanced", "balanced_subsample"],
    }

    # Recall-weighted F-beta (beta=1.5) prioritizes malicious recall while controlling FPs
    scorer = make_scorer(fbeta_score, beta=1.5)
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=RANDOM_STATE)

    search = RandomizedSearchCV(
        estimator=pipeline,
        param_distributions=param_distributions,
        n_iter=15,
        scoring=scorer,
        cv=cv,
        n_jobs=-1,
        random_state=RANDOM_STATE,
        refit=True,
        verbose=1,
    )
    search.fit(X_train, y_train)
    return search.best_estimator_, {
        "best_cv_f1_5": round(float(search.best_score_), 4),
        "best_params": search.best_params_,
    }


def _train_xgboost(
    X_train: pd.DataFrame, y_train: np.ndarray
) -> Tuple[ImbPipeline, Dict[str, Any]]:
    """Tune and fit an XGBoost pipeline with leakage-free SMOTE."""
    pipeline = ImbPipeline(
        steps=[
            ("preprocessor", build_preprocessor()),
            ("smote", SMOTE(random_state=RANDOM_STATE)),
            (
                "classifier",
                XGBClassifier(
                    objective="binary:logistic",
                    eval_metric="logloss",
                    tree_method="hist",
                    random_state=RANDOM_STATE,
                    n_jobs=-1,
                ),
            ),
        ]
    )

    param_distributions = {
        "classifier__n_estimators": [200, 300, 450],
        "classifier__max_depth": [4, 6, 8, 10],
        "classifier__learning_rate": [0.03, 0.05, 0.1, 0.15],
        "classifier__subsample": [0.8, 0.9, 1.0],
        "classifier__colsample_bytree": [0.7, 0.85, 1.0],
        "classifier__min_child_weight": [1, 3, 5],
        "classifier__gamma": [0.0, 0.1, 0.3],
        "classifier__scale_pos_weight": [1.0, 1.2, 1.5],
    }

    scorer = make_scorer(fbeta_score, beta=1.5)
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=RANDOM_STATE)

    search = RandomizedSearchCV(
        estimator=pipeline,
        param_distributions=param_distributions,
        n_iter=18,
        scoring=scorer,
        cv=cv,
        n_jobs=-1,
        random_state=RANDOM_STATE,
        refit=True,
        verbose=1,
    )
    search.fit(X_train, y_train)
    return search.best_estimator_, {
        "best_cv_f1_5": round(float(search.best_score_), 4),
        "best_params": search.best_params_,
    }


def train_and_select_model() -> Dict[str, Any]:
    """Run full training, comparison, selection, and model export."""
    if not (PROCESSED_DIR / "train.csv").is_file():
        print("Processed splits not found; running dataset_preparation first...")
        prepare_datasets()

    train_df = pd.read_csv(PROCESSED_DIR / "train.csv")
    val_df = pd.read_csv(PROCESSED_DIR / "val.csv")

    X_train = train_df[MODEL_ALL_FEATURES]
    y_train = train_df["label"].values
    X_val = val_df[MODEL_ALL_FEATURES]
    y_val = val_df["label"].values

    print(f"Training samples: {len(X_train)} | Validation samples: {len(X_val)}")

    print("\n--- Tuning Random Forest Classifier ---")
    rf_model, rf_cv = _train_random_forest(X_train, y_train)
    rf_val_prob = rf_model.predict_proba(X_val)[:, 1]
    rf_val_metrics = compute_binary_metrics(y_val, rf_val_prob, threshold=0.5)

    print("\n--- Tuning XGBoost Classifier ---")
    xgb_model, xgb_cv = _train_xgboost(X_train, y_train)
    xgb_val_prob = xgb_model.predict_proba(X_val)[:, 1]
    xgb_val_metrics = compute_binary_metrics(y_val, xgb_val_prob, threshold=0.5)

    # Compare models on validation set: prioritize F1.5 (recall-weighted) & ROC-AUC
    rf_rank_key = (
        rf_val_metrics["f1_5_score"],
        rf_val_metrics["roc_auc"],
        -rf_val_metrics["false_positive_rate"],
    )
    xgb_rank_key = (
        xgb_val_metrics["f1_5_score"],
        xgb_val_metrics["roc_auc"],
        -xgb_val_metrics["false_positive_rate"],
    )

    if xgb_rank_key >= rf_rank_key:
        best_name = "XGBoost"
        best_model = xgb_model
        best_val_prob = xgb_val_prob
        best_val_metrics = xgb_val_metrics
        best_cv = xgb_cv
    else:
        best_name = "RandomForest"
        best_model = rf_model
        best_val_prob = rf_val_prob
        best_val_metrics = rf_val_metrics
        best_cv = rf_cv

    thresholds = tune_triage_thresholds(y_val, best_val_prob)

    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(rf_model, RF_MODEL_PATH)
    joblib.dump(xgb_model, XGB_MODEL_PATH)

    bundle = {
        "model": best_model,
        "model_name": best_name,
        "feature_columns": MODEL_ALL_FEATURES,
        "numeric_features": MODEL_NUMERIC_FEATURES,
        "categorical_features": CATEGORICAL_FEATURES,
        "thresholds": thresholds,
        "label_map": {0: "BENIGN", 1: "MALICIOUS"},
        "cv_results": best_cv,
        "validation_metrics": best_val_metrics,
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "dataset": "CIC-Evasive-PDFMal2022",
    }
    joblib.dump(bundle, BEST_MODEL_PATH)

    comparison = {
        "selected_model": best_name,
        "selection_criterion": "Validation F1.5 (recall-weighted), ROC-AUC, and controlled FPR",
        "calibrated_triage_thresholds": thresholds,
        "candidates": {
            "RandomForest": {
                "cv": rf_cv,
                "validation_metrics": rf_val_metrics,
            },
            "XGBoost": {
                "cv": xgb_cv,
                "validation_metrics": xgb_val_metrics,
            },
        },
        "saved_model_path": str(BEST_MODEL_PATH),
    }
    TRAINING_REPORT_PATH.write_text(json.dumps(comparison, indent=2), encoding="utf-8")

    print("\n=== Validation Comparison Summary ===")
    print(json.dumps(comparison, indent=2))
    return comparison


def train_format_model(
    format_family: str,
    dataset_path: str | Path,
    label_column: str = "label",
) -> Dict[str, Any]:
    """Train and compare Random Forest vs XGBoost for any supported document format.

    Accepts either:
      - A labeled CSV/Parquet file containing the format's schema columns and a
        binary label column (0/1 or Benign/Malicious), OR
      - A directory containing `benign/` and `malicious/` subdirectories of real
        documents of that format (extracts features automatically using the
        format-specific extractor).
    """
    from sklearn.model_selection import train_test_split

    from model2.feature_extractor import FORMAT_EXTRACTORS
    from model2.preprocessing import (
        FORMAT_FEATURE_SCHEMAS,
        build_format_preprocessor,
        get_schema_columns,
        normalize_features_for_format,
    )

    fam = format_family.lower()
    if fam == "pdf":
        return train_and_select_model()
    if fam not in FORMAT_FEATURE_SCHEMAS:
        raise ValueError(
            f"Unsupported format '{format_family}'. Choose from: {list(FORMAT_FEATURE_SCHEMAS.keys())}"
        )

    src = Path(dataset_path)
    feature_cols = get_schema_columns(fam)

    if src.is_dir():
        benign_dir = src / "benign"
        mal_dir = src / "malicious"
        if not benign_dir.is_dir() or not mal_dir.is_dir():
            raise FileNotFoundError(
                f"Directory dataset must contain 'benign/' and 'malicious/' subfolders: {src}"
            )
        extractor = FORMAT_EXTRACTORS[fam]
        rows = []
        labels = []
        for lbl, folder in ((0, benign_dir), (1, mal_dir)):
            for fpath in folder.rglob("*"):
                if fpath.is_file():
                    feats = extractor(fpath)
                    rows.append(normalize_features_for_format(fam, feats).iloc[0].to_dict())
                    labels.append(lbl)
        df = pd.DataFrame(rows)
        df["label"] = labels
    elif src.is_file():
        df = pd.read_parquet(src) if src.suffix.lower() == ".parquet" else pd.read_csv(src)
        if label_column not in df.columns:
            raise ValueError(f"Label column '{label_column}' not found in {src}")
        raw_lbl = df[label_column].astype(str).str.strip().str.lower()
        lbl_map = {"0": 0, "benign": 0, "1": 1, "malicious": 1}
        df = df[raw_lbl.isin(lbl_map)].copy()
        df["label"] = raw_lbl[raw_lbl.isin(lbl_map)].map(lbl_map).astype(int)
        for col in feature_cols:
            if col not in df.columns:
                df[col] = np.nan
    else:
        raise FileNotFoundError(f"Dataset path not found: {src}")

    df = df.drop_duplicates(subset=feature_cols, keep="first").reset_index(drop=True)
    if len(df) < 30 or df["label"].nunique() < 2:
        raise ValueError(
            f"Insufficient labeled data for format '{fam}' (rows={len(df)}, classes={df['label'].nunique()}). "
            "Provide a real-world dataset with both benign and malicious samples."
        )

    X = df[feature_cols]
    y = df["label"].values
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

    # Save processed splits for evaluate_model.py
    split_dir = PROCESSED_DIR / fam
    split_dir.mkdir(parents=True, exist_ok=True)
    X_test.assign(label=y_test).to_csv(split_dir / "test.csv", index=False)

    min_class = int(min((y_train == 0).sum(), (y_train == 1).sum()))
    use_smote = min_class >= 6
    preproc = build_format_preprocessor(fam)

    rf_steps = [("preprocessor", preproc)]
    xgb_steps = [("preprocessor", build_format_preprocessor(fam))]
    if use_smote:
        rf_steps.append(("smote", SMOTE(random_state=RANDOM_STATE)))
        xgb_steps.append(("smote", SMOTE(random_state=RANDOM_STATE)))

    rf_pipe = ImbPipeline(
        steps=rf_steps
        + [
            (
                "classifier",
                RandomForestClassifier(
                    n_estimators=250,
                    class_weight="balanced",
                    random_state=RANDOM_STATE,
                    n_jobs=-1,
                ),
            )
        ]
    )
    xgb_pipe = ImbPipeline(
        steps=xgb_steps
        + [
            (
                "classifier",
                XGBClassifier(
                    objective="binary:logistic",
                    eval_metric="logloss",
                    tree_method="hist",
                    n_estimators=250,
                    max_depth=6,
                    learning_rate=0.08,
                    random_state=RANDOM_STATE,
                    n_jobs=-1,
                ),
            )
        ]
    )

    rf_pipe.fit(X_train, y_train)
    xgb_pipe.fit(X_train, y_train)

    rf_val_prob = rf_pipe.predict_proba(X_val)[:, 1]
    xgb_val_prob = xgb_pipe.predict_proba(X_val)[:, 1]
    rf_val_metrics = compute_binary_metrics(y_val, rf_val_prob)
    xgb_val_metrics = compute_binary_metrics(y_val, xgb_val_prob)

    if (xgb_val_metrics["f1_5_score"], xgb_val_metrics["roc_auc"]) >= (
        rf_val_metrics["f1_5_score"],
        rf_val_metrics["roc_auc"],
    ):
        best_name, best_model, best_val_prob, best_val_metrics = (
            "XGBoost",
            xgb_pipe,
            xgb_val_prob,
            xgb_val_metrics,
        )
    else:
        best_name, best_model, best_val_prob, best_val_metrics = (
            "RandomForest",
            rf_pipe,
            rf_val_prob,
            rf_val_metrics,
        )

    thresholds = tune_triage_thresholds(y_val, best_val_prob)
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    out_model_path = ARTIFACTS_DIR / f"best_{fam}_threat_model.joblib"
    joblib.dump(
        {
            "model": best_model,
            "model_name": best_name,
            "format_family": fam,
            "feature_columns": feature_cols,
            "thresholds": thresholds,
            "label_map": {0: "BENIGN", 1: "MALICIOUS"},
            "validation_metrics": best_val_metrics,
            "trained_at_utc": datetime.now(timezone.utc).isoformat(),
            "dataset": str(src.name),
        },
        out_model_path,
    )

    test_metrics = compute_binary_metrics(
        y_test, best_model.predict_proba(X_test)[:, 1], threshold=thresholds["malicious_threshold"]
    )
    summary = {
        "format_family": fam,
        "selected_model": best_name,
        "saved_model_path": str(out_model_path),
        "calibrated_triage_thresholds": thresholds,
        "validation_comparison": {"RandomForest": rf_val_metrics, "XGBoost": xgb_val_metrics},
        "test_metrics": test_metrics,
    }
    (ARTIFACTS_DIR / f"training_{fam}_comparison.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    print(json.dumps(summary, indent=2))
    return summary


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Train SentinelX Model 2 document classifiers")
    parser.add_argument(
        "--format",
        default="pdf",
        choices=["pdf", "word", "excel", "ppt", "csv", "text", "rtf"],
        help="Document format family to train (default: pdf)",
    )
    parser.add_argument(
        "--dataset",
        default=None,
        help="Path to labeled CSV/Parquet dataset or directory with benign/ and malicious/ subfolders",
    )
    parser.add_argument("--label-column", default="label", help="Target label column name")
    args = parser.parse_args()

    if args.format == "pdf" and args.dataset is None:
        train_and_select_model()
    else:
        if not args.dataset:
            parser.error(f"--dataset is required when training format '{args.format}'")
        train_format_model(args.format, args.dataset, label_column=args.label_column)

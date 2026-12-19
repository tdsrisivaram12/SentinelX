"""Comprehensive test-set evaluation module for SentinelX Model 2.

Evaluates both trained candidate models (Random Forest and XGBoost) on the
held-out test split, calculates Accuracy, Precision, Recall, F1-score,
Confusion Matrix, ROC-AUC, and PR-AUC, audits the three-tier triage policy
(BENIGN / SUSPICIOUS / MALICIOUS), verifies benign-with-JavaScript handling,
and saves evaluation artifacts (JSON report + PNG plots).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    roc_curve,
)

from model2.dataset_preparation import MODEL_ALL_FEATURES, PROCESSED_DIR
from model2.train_model import (
    ARTIFACTS_DIR,
    BEST_MODEL_PATH,
    RF_MODEL_PATH,
    XGB_MODEL_PATH,
    compute_binary_metrics,
)

EVAL_REPORT_PATH = ARTIFACTS_DIR / "evaluation_report.json"


def _triage_breakdown(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    suspicious_t: float,
    malicious_t: float,
) -> Dict[str, Any]:
    """Audit how ground-truth Benign/Malicious test samples map to 3 triage tiers."""
    tiers = np.where(
        y_prob >= malicious_t,
        "MALICIOUS",
        np.where(y_prob >= suspicious_t, "SUSPICIOUS", "BENIGN"),
    )

    breakdown: Dict[str, Dict[str, int]] = {}
    for tier in ("BENIGN", "SUSPICIOUS", "MALICIOUS"):
        mask = tiers == tier
        breakdown[tier] = {
            "total": int(mask.sum()),
            "true_benign": int(((y_true == 0) & mask).sum()),
            "true_malicious": int(((y_true == 1) & mask).sum()),
        }

    total_mal = int((y_true == 1).sum())
    total_ben = int((y_true == 0).sum())
    caught_mal = breakdown["MALICIOUS"]["true_malicious"] + breakdown["SUSPICIOUS"]["true_malicious"]
    hard_fp = breakdown["MALICIOUS"]["true_benign"]

    return {
        "thresholds": {
            "suspicious_threshold": suspicious_t,
            "malicious_threshold": malicious_t,
        },
        "tier_counts": breakdown,
        "malicious_catch_rate_suspicious_or_above": round(
            caught_mal / total_mal if total_mal else 0.0, 4
        ),
        "malicious_only_recall": round(
            breakdown["MALICIOUS"]["true_malicious"] / total_mal if total_mal else 0.0, 4
        ),
        "malicious_only_false_positive_rate": round(
            hard_fp / total_ben if total_ben else 0.0, 4
        ),
    }


def _save_plots(
    y_test: np.ndarray,
    rf_prob: np.ndarray,
    xgb_prob: np.ndarray,
    best_name: str,
    best_prob: np.ndarray,
    best_model: Any,
    malicious_t: float,
) -> Dict[str, str]:
    """Generate confusion matrix, ROC comparison, and top feature importance plots."""
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    saved: Dict[str, str] = {}

    # 1. Confusion Matrix for selected model
    y_pred = (best_prob >= malicious_t).astype(int)
    cm = confusion_matrix(y_test, y_pred)
    fig, ax = plt.subplots(figsize=(6, 5))
    sns.heatmap(
        cm,
        annot=True,
        fmt="d",
        cmap="Blues",
        xticklabels=["Benign", "Malicious"],
        yticklabels=["Benign", "Malicious"],
        ax=ax,
    )
    ax.set_xlabel("Predicted Label")
    ax.set_ylabel("True Label")
    ax.set_title(f"{best_name} Confusion Matrix (Test Set, t={malicious_t:.2f})")
    cm_path = ARTIFACTS_DIR / "confusion_matrix.png"
    fig.tight_layout()
    fig.savefig(cm_path, dpi=150)
    plt.close(fig)
    saved["confusion_matrix"] = str(cm_path)

    # 2. ROC Curve Comparison (RF vs XGBoost)
    rf_fpr, rf_tpr, _ = roc_curve(y_test, rf_prob)
    xgb_fpr, xgb_tpr, _ = roc_curve(y_test, xgb_prob)
    rf_auc = compute_binary_metrics(y_test, rf_prob)["roc_auc"]
    xgb_auc = compute_binary_metrics(y_test, xgb_prob)["roc_auc"]

    fig, ax = plt.subplots(figsize=(6.5, 5.5))
    ax.plot(rf_fpr, rf_tpr, label=f"Random Forest (AUC = {rf_auc:.4f})", lw=2)
    ax.plot(xgb_fpr, xgb_tpr, label=f"XGBoost (AUC = {xgb_auc:.4f})", lw=2)
    ax.plot([0, 1], [0, 1], "k--", alpha=0.5, label="Random Baseline")
    ax.set_xlabel("False Positive Rate")
    ax.set_ylabel("True Positive Rate (Recall)")
    ax.set_title("ROC Curve Comparison — Test Set")
    ax.legend(loc="lower right")
    ax.grid(alpha=0.3)
    roc_path = ARTIFACTS_DIR / "roc_curve_comparison.png"
    fig.tight_layout()
    fig.savefig(roc_path, dpi=150)
    plt.close(fig)
    saved["roc_curve_comparison"] = str(roc_path)

    # 3. Top-15 Feature Importances for selected model
    try:
        preprocessor = best_model.named_steps["preprocessor"]
        classifier = best_model.named_steps["classifier"]
        feature_names = list(preprocessor.get_feature_names_out())
        importances = classifier.feature_importances_
        top_idx = np.argsort(importances)[-15:][::-1]
        top_names = [feature_names[i].replace("num__", "").replace("cat__", "") for i in top_idx]
        top_vals = importances[top_idx]

        fig, ax = plt.subplots(figsize=(8, 5.5))
        ax.barh(top_names[::-1], top_vals[::-1], color="#1f77b4")
        ax.set_xlabel("Feature Importance")
        ax.set_title(f"Top 15 Most Important PDF Security Features ({best_name})")
        fi_path = ARTIFACTS_DIR / "feature_importance.png"
        fig.tight_layout()
        fig.savefig(fi_path, dpi=150)
        plt.close(fig)
        saved["feature_importance"] = str(fi_path)
    except Exception:
        pass

    return saved


def evaluate_models() -> Dict[str, Any]:
    """Run full evaluation on the held-out test set."""
    test_path = PROCESSED_DIR / "test.csv"
    if not test_path.is_file():
        raise FileNotFoundError(
            f"Test split not found at {test_path}. Run dataset_preparation.py first."
        )
    if not BEST_MODEL_PATH.is_file():
        raise FileNotFoundError(
            f"Trained model not found at {BEST_MODEL_PATH}. Run train_model.py first."
        )

    test_df = pd.read_csv(test_path)
    X_test = test_df[MODEL_ALL_FEATURES]
    y_test = test_df["label"].values

    bundle = joblib.load(BEST_MODEL_PATH)
    best_name = bundle["model_name"]
    best_model = bundle["model"]
    thresholds = bundle["thresholds"]
    susp_t = thresholds["suspicious_threshold"]
    mal_t = thresholds["malicious_threshold"]

    rf_model = joblib.load(RF_MODEL_PATH)
    xgb_model = joblib.load(XGB_MODEL_PATH)

    rf_prob = rf_model.predict_proba(X_test)[:, 1]
    xgb_prob = xgb_model.predict_proba(X_test)[:, 1]
    best_prob = best_model.predict_proba(X_test)[:, 1]

    rf_metrics = compute_binary_metrics(y_test, rf_prob, threshold=0.50)
    xgb_metrics = compute_binary_metrics(y_test, xgb_prob, threshold=0.50)
    best_calibrated_metrics = compute_binary_metrics(y_test, best_prob, threshold=mal_t)

    triage = _triage_breakdown(y_test, best_prob, susp_t, mal_t)

    # Audit Benign PDFs containing JavaScript (must not blindly flag all JS PDFs!)
    benign_js_mask = (test_df["label"] == 0) & (
        (test_df["JS"] > 0) | (test_df["Javascript"] > 0)
    )
    benign_js_count = int(benign_js_mask.sum())
    benign_js_probs = best_prob[benign_js_mask.values] if benign_js_count > 0 else np.array([])
    benign_js_audit = {
        "total_benign_pdfs_with_js_in_test": benign_js_count,
        "correctly_cleared_as_benign": int((benign_js_probs < susp_t).sum()),
        "flagged_suspicious": int(
            ((benign_js_probs >= susp_t) & (benign_js_probs < mal_t)).sum()
        ),
        "false_positives_as_malicious": int((benign_js_probs >= mal_t).sum()),
    }

    plots = _save_plots(
        y_test=y_test,
        rf_prob=rf_prob,
        xgb_prob=xgb_prob,
        best_name=best_name,
        best_prob=best_prob,
        best_model=best_model,
        malicious_t=mal_t,
    )

    cls_report = classification_report(
        y_test,
        (best_prob >= mal_t).astype(int),
        target_names=["BENIGN", "MALICIOUS"],
        output_dict=True,
    )

    report = {
        "test_set_size": int(len(test_df)),
        "selected_model": best_name,
        "test_comparison_at_default_0_5": {
            "RandomForest": rf_metrics,
            "XGBoost": xgb_metrics,
        },
        "selected_model_at_calibrated_threshold": best_calibrated_metrics,
        "three_tier_triage_audit": triage,
        "benign_with_javascript_audit": benign_js_audit,
        "classification_report": cls_report,
        "saved_plots": plots,
    }

    EVAL_REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return report


def evaluate_format_model(format_family: str) -> Dict[str, Any]:
    """Evaluate a trained format-specific model on its held-out test split."""
    fam = format_family.lower()
    if fam == "pdf":
        return evaluate_models()

    model_path = ARTIFACTS_DIR / f"best_{fam}_threat_model.joblib"
    test_path = PROCESSED_DIR / fam / "test.csv"
    if not model_path.is_file() or not test_path.is_file():
        raise FileNotFoundError(
            f"Trained model or test split not found for format '{fam}'. "
            f"Run `python -m model2.train_model --format {fam} --dataset <path>` first."
        )

    bundle = joblib.load(model_path)
    test_df = pd.read_csv(test_path)
    feature_cols = bundle["feature_columns"]
    X_test = test_df[feature_cols]
    y_test = test_df["label"].values
    thresholds = bundle["thresholds"]

    y_prob = bundle["model"].predict_proba(X_test)[:, 1]
    metrics = compute_binary_metrics(y_test, y_prob, threshold=thresholds["malicious_threshold"])
    triage = _triage_breakdown(
        y_test, y_prob, thresholds["suspicious_threshold"], thresholds["malicious_threshold"]
    )
    report = {
        "format_family": fam,
        "selected_model": bundle["model_name"],
        "test_set_size": int(len(test_df)),
        "test_metrics": metrics,
        "three_tier_triage_audit": triage,
    }
    out_path = ARTIFACTS_DIR / f"evaluation_{fam}_report.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return report


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Evaluate SentinelX Model 2 document classifiers")
    parser.add_argument(
        "--format",
        default="pdf",
        choices=["pdf", "word", "excel", "ppt", "csv", "text", "rtf"],
        help="Document format family to evaluate (default: pdf)",
    )
    args = parser.parse_args()
    evaluate_format_model(args.format)

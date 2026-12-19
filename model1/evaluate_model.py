"""Model evaluation (Member 2): precision, recall, F1, confusion matrix and more.

Can be used programmatically (``evaluate(...)`` is called by the trainer) or as a
CLI that re-evaluates the exported model on the saved held-out test split:

    python -m model1.evaluate_model
    python -m model1.evaluate_model --urls-file my_labeled_urls.csv   # columns: url,label

Outputs in ``model1/reports``:
  metrics.json, classification_report.txt, evaluation_report.md,
  confusion_matrix.png, confusion_matrix_normalized.png, roc_curves.png,
  pr_curves.png, feature_importance.png, learning_curve.png, misclassified_samples.csv
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from sklearn.metrics import (accuracy_score, average_precision_score, classification_report,  # noqa: E402
                             confusion_matrix, f1_score, precision_recall_curve,
                             precision_recall_fscore_support, roc_auc_score, roc_curve)

from .config import LABELS, MODEL_META_PATH, MODEL_PATH, MODELS_DIR, PROCESSED_DIR, REPORTS_DIR  # noqa: E402


def _plot_cm(cm, labels, path: Path, normalize: bool):
    fig, ax = plt.subplots(figsize=(6, 5))
    data = cm.astype(float) / cm.sum(axis=1, keepdims=True).clip(min=1) if normalize else cm
    im = ax.imshow(data, cmap="Blues")
    ax.set_xticks(range(len(labels)), labels)
    ax.set_yticks(range(len(labels)), labels)
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_title("Confusion matrix" + (" (row-normalised)" if normalize else ""))
    for i in range(len(labels)):
        for j in range(len(labels)):
            txt = f"{data[i, j]:.3f}" if normalize else f"{int(data[i, j])}"
            ax.text(j, i, txt, ha="center", va="center",
                    color="white" if data[i, j] > data.max() / 2 else "black")
    fig.colorbar(im, ax=ax)
    fig.tight_layout()
    fig.savefig(path, dpi=130)
    plt.close(fig)


def evaluate(y_true, proba, feature_names, booster=None, out_dir: Path = REPORTS_DIR, sources=None, urls=None,
             warn_t: float = 0.5, block_t: float = 0.85, evals_result=None) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    y_pred = proba.argmax(axis=1)
    labels_idx = list(range(len(LABELS)))
    p, r, f, s = precision_recall_fscore_support(y_true, y_pred, labels=labels_idx, zero_division=0)
    cm = confusion_matrix(y_true, y_pred, labels=labels_idx)
    report_txt = classification_report(y_true, y_pred, labels=labels_idx, target_names=LABELS, digits=4, zero_division=0)

    metrics = {
        "n_test": int(len(y_true)),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "macro_f1": float(f1_score(y_true, y_pred, average="macro")),
        "weighted_f1": float(f1_score(y_true, y_pred, average="weighted")),
        "per_class": {LABELS[i]: {"precision": float(p[i]), "recall": float(r[i]), "f1": float(f[i]),
                                  "support": int(s[i])} for i in labels_idx},
        "confusion_matrix": cm.tolist(),
    }
    try:
        metrics["roc_auc_ovr_macro"] = float(roc_auc_score(y_true, proba, multi_class="ovr", average="macro"))
    except ValueError:
        pass

    # Binary view: malicious (Phishing|Malware) vs Genuine, as used by the response engine
    y_bin = (y_true != 0).astype(int)
    risk = 1.0 - proba[:, 0]
    pred_bin = (y_pred != 0).astype(int)
    tp = int(((pred_bin == 1) & (y_bin == 1)).sum()); fp = int(((pred_bin == 1) & (y_bin == 0)).sum())
    fn = int(((pred_bin == 0) & (y_bin == 1)).sum()); tn = int(((pred_bin == 0) & (y_bin == 0)).sum())
    metrics["binary"] = {
        "precision": tp / max(tp + fp, 1), "recall": tp / max(tp + fn, 1),
        "f1": 2 * tp / max(2 * tp + fp + fn, 1), "fpr": fp / max(fp + tn, 1),
        "roc_auc": float(roc_auc_score(y_bin, risk)) if len(set(y_bin)) > 1 else None,
        "pr_auc": float(average_precision_score(y_bin, risk)) if len(set(y_bin)) > 1 else None,
    }
    # Response-engine view (allow / warn / block) at the calibrated thresholds
    decision = np.where(risk >= block_t, 2, np.where(risk >= warn_t, 1, 0))
    resp = {}
    for cid, lab in enumerate(LABELS):
        m = y_true == cid
        if m.any():
            resp[lab] = {"allow": float((decision[m] == 0).mean()), "warn": float((decision[m] == 1).mean()),
                         "block": float((decision[m] == 2).mean())}
    metrics["response_engine"] = {"warn_threshold": warn_t, "block_threshold": block_t, "rates_by_true_class": resp}

    # Per-source accuracy (spots weak data sources)
    if sources is not None:
        per_src = {}
        for src in sorted(set(sources)):
            m = sources == src
            per_src[str(src)] = {"n": int(m.sum()), "accuracy": float((y_pred[m] == y_true[m]).mean())}
        metrics["per_source_accuracy"] = per_src

    # ----- plots
    _plot_cm(cm, LABELS, out_dir / "confusion_matrix.png", normalize=False)
    _plot_cm(cm, LABELS, out_dir / "confusion_matrix_normalized.png", normalize=True)

    fig, axes = plt.subplots(1, 2, figsize=(12, 5))
    for cid, lab in enumerate(LABELS):
        yb = (y_true == cid).astype(int)
        if len(set(yb)) < 2:
            continue
        fpr_, tpr_, _ = roc_curve(yb, proba[:, cid])
        axes[0].plot(fpr_, tpr_, label=f"{lab} (AUC={roc_auc_score(yb, proba[:, cid]):.4f})")
        pr_, rc_, _ = precision_recall_curve(yb, proba[:, cid])
        axes[1].plot(rc_, pr_, label=f"{lab} (AP={average_precision_score(yb, proba[:, cid]):.4f})")
    axes[0].plot([0, 1], [0, 1], "k--", lw=0.8)
    axes[0].set(xlabel="False positive rate", ylabel="True positive rate", title="ROC (one-vs-rest)")
    axes[0].set_xscale("log"); axes[0].set_xlim(1e-4, 1)
    axes[1].set(xlabel="Recall", ylabel="Precision", title="Precision-Recall (one-vs-rest)")
    for a in axes:
        a.legend(loc="lower right"); a.grid(alpha=0.3)
    fig.tight_layout(); fig.savefig(out_dir / "roc_pr_curves.png", dpi=130); plt.close(fig)

    if booster is not None:
        gain = booster.get_score(importance_type="gain")
        top = sorted(gain.items(), key=lambda kv: kv[1], reverse=True)[:25]
        metrics["top_features_gain"] = {k: float(v) for k, v in top}
        fig, ax = plt.subplots(figsize=(8, 8))
        ax.barh([k for k, _ in top][::-1], [v for _, v in top][::-1], color="#2b6cb0")
        ax.set_title("Top-25 features by gain"); ax.set_xlabel("Average gain")
        fig.tight_layout(); fig.savefig(out_dir / "feature_importance.png", dpi=130); plt.close(fig)

    if evals_result:
        fig, ax = plt.subplots(figsize=(7, 4))
        for split in evals_result:
            ax.plot(evals_result[split]["mlogloss"], label=f"{split} mlogloss")
        ax.set(xlabel="Boosting round", ylabel="mlogloss", title="Learning curve"); ax.legend(); ax.grid(alpha=0.3)
        fig.tight_layout(); fig.savefig(out_dir / "learning_curve.png", dpi=130); plt.close(fig)

    # misclassified examples for error analysis
    if urls is not None:
        wrong = np.where(y_pred != y_true)[0]
        conf = proba[wrong, y_pred[wrong]]
        order = wrong[np.argsort(-conf)][:300]
        with open(out_dir / "misclassified_samples.csv", "w", encoding="utf-8") as fh:
            fh.write("url,true,predicted,confidence,source\n")
            for i in order:
                u = str(urls[i]).replace('"', '""')
                fh.write(f'"{u}",{LABELS[y_true[i]]},{LABELS[y_pred[i]]},{proba[i, y_pred[i]]:.4f},'
                         f'{sources[i] if sources is not None else ""}\n')

    (out_dir / "classification_report.txt").write_text(report_txt, encoding="utf-8")
    (out_dir / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    _write_markdown(metrics, report_txt, out_dir)
    print(report_txt, flush=True)
    return metrics


def _write_markdown(m: dict, report_txt: str, out_dir: Path) -> None:
    cm = m["confusion_matrix"]
    lines = ["# SentinelX Model 1 - URL classifier evaluation", "",
             f"Test samples: **{m['n_test']}** (domain-grouped hold-out)", "",
             f"* Accuracy: **{m['accuracy']:.4f}**", f"* Macro F1: **{m['macro_f1']:.4f}**",
             f"* Weighted F1: **{m['weighted_f1']:.4f}**"]
    if "roc_auc_ovr_macro" in m:
        lines.append(f"* ROC-AUC (OvR macro): **{m['roc_auc_ovr_macro']:.4f}**")
    b = m["binary"]
    lines += [f"* Malicious-vs-Genuine: precision {b['precision']:.4f}, recall {b['recall']:.4f}, "
              f"F1 {b['f1']:.4f}, FPR {b['fpr']:.4f}", "", "## Per-class", "",
              "| Class | Precision | Recall | F1 | Support |", "|---|---|---|---|---|"]
    for lab, v in m["per_class"].items():
        lines.append(f"| {lab} | {v['precision']:.4f} | {v['recall']:.4f} | {v['f1']:.4f} | {v['support']} |")
    lines += ["", "## Confusion matrix (rows = actual, cols = predicted)", "",
              "| | " + " | ".join(LABELS) + " |", "|---" * (len(LABELS) + 1) + "|"]
    for i, lab in enumerate(LABELS):
        lines.append(f"| **{lab}** | " + " | ".join(str(c) for c in cm[i]) + " |")
    re_ = m["response_engine"]
    lines += ["", f"## Response engine (warn >= {re_['warn_threshold']:.3f}, block >= {re_['block_threshold']:.3f})", "",
              "| True class | Allow | Warn | Block |", "|---|---|---|---|"]
    for lab, v in re_["rates_by_true_class"].items():
        lines.append(f"| {lab} | {v['allow']:.2%} | {v['warn']:.2%} | {v['block']:.2%} |")
    lines += ["", "![cm](confusion_matrix.png)", "![roc](roc_pr_curves.png)", "![fi](feature_importance.png)", "",
              "```", report_txt, "```"]
    (out_dir / "evaluation_report.md").write_text("\n".join(lines), encoding="utf-8")


def main(argv=None):
    import xgboost as xgb
    ap = argparse.ArgumentParser(description="Evaluate the exported SentinelX URL model")
    ap.add_argument("--urls-file", help="optional CSV with columns url,label (Genuine/Phishing/Malware)")
    args = ap.parse_args(argv)
    meta = json.loads(MODEL_META_PATH.read_text())
    booster = xgb.Booster(); booster.load_model(str(MODEL_PATH))
    names = meta["feature_names"]
    if args.urls_file:
        import pandas as pd
        from .url_features import extract_features
        df = pd.read_csv(args.urls_file)
        X = np.array([[extract_features(u)[n] for n in names] for u in df["url"]], dtype=np.float32)
        y = df["label"].map({l: i for i, l in enumerate(LABELS)}).to_numpy()
        urls, sources = df["url"].to_numpy(), np.array(["custom"] * len(df))
        out = REPORTS_DIR / "custom_eval"
    else:
        d = np.load(PROCESSED_DIR / "features.npz", allow_pickle=True)
        idx = np.load(MODELS_DIR / "split_indices.npz")["test"]
        X, y, urls, sources = d["X"][idx], d["y"][idx], d["urls"][idx], d["sources"][idx]
        out = REPORTS_DIR
    proba = booster.predict(xgb.DMatrix(X, feature_names=names),
                            iteration_range=(0, meta["best_iteration"] + 1))
    evaluate(y, proba, names, booster, out, sources=sources, urls=urls,
             warn_t=meta["thresholds"]["warn"], block_t=meta["thresholds"]["block"])


if __name__ == "__main__":
    main()

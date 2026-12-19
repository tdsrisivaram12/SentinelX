"""Train the SentinelX Production Stacked Ensemble (Feature 7, Member 2).

Architecture (Leak-Free Domain-Grouped Multi-View Stacking)
-----------------------------------------------------------
  * **Stage 1 (Text Views)**:
      - Character 3-5 n-gram TF-IDF (120k features) + calibrated L2 linear classifier
      - Word/token 1-2 n-gram TF-IDF (80k features) + calibrated L2 linear classifier
      - Strict domain-grouped 5-fold OOF probabilities on train (zero domain leakage)
  * **Stage 2 (Tree Ensemble on 110 security features + 6 OOF text probabilities = 116 features)**:
      - Deep XGBoost (`multi:softprob`, `tree_method=hist`, balanced weights, early stopping)
      - Deep LightGBM (`multiclass`, `num_leaves=127`, balanced weights, early stopping)
      - Validation-optimal soft-voting blend (`w_xgb * P_xgb + w_lgb * P_lgb`)
  * **Threshold Calibration**:
      - Calibrates `warn` (<= 2.0% FPR) and `block` (<= 0.3% FPR) on the held-out val fold.
  * **Exports**:
      - `models/url_xgb_model.json`
      - `models/url_lgb_model.txt`
      - `models/url_text_stack.joblib`
      - `models/url_model_meta.json`
"""
from __future__ import annotations

import argparse
import json
import time
from datetime import datetime, timezone

import lightgbm as lgb
import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.metrics import log_loss
from sklearn.utils.class_weight import compute_sample_weight

from .config import (LABELS, LGB_MODEL_PATH, MODEL_META_PATH, MODEL_PATH, MODELS_DIR, PROCESSED_DIR, REPORTS_DIR,
                     TEXT_STACK_PATH)
from .text_stack import META_FEATURE_NAMES, URLTextStacker, canonical_text

XGB_PARAMS = {
    "objective": "multi:softprob",
    "num_class": 3,
    "tree_method": "hist",
    "max_depth": 10,
    "learning_rate": 0.06,
    "subsample": 0.85,
    "colsample_bytree": 0.80,
    "min_child_weight": 4,
    "gamma": 0.1,
    "reg_lambda": 2.0,
    "reg_alpha": 0.2,
    "max_bin": 256,
    "eval_metric": ["mlogloss", "merror"],
    "nthread": -1,
    "seed": 42,
}

LGB_PARAMS = {
    "objective": "multiclass",
    "num_class": 3,
    "metric": "multi_logloss",
    "boosting_type": "gbdt",
    "num_leaves": 127,
    "max_depth": 12,
    "learning_rate": 0.06,
    "feature_fraction": 0.80,
    "bagging_fraction": 0.85,
    "bagging_freq": 1,
    "min_child_samples": 40,
    "reg_lambda": 2.0,
    "reg_alpha": 0.2,
    "n_jobs": -1,
    "verbose": -1,
    "seed": 42,
}


def log(msg: str) -> None:
    print(f"[train {time.strftime('%H:%M:%S')}] {msg}", flush=True)


def load_features():
    d = np.load(PROCESSED_DIR / "features.npz", allow_pickle=True)
    return d["X"], d["y"], [str(n) for n in d["names"]], d["groups"], d["urls"], d["sources"]


def grouped_split(y, groups, n_splits=5, seed=42):
    """Fast O(N) stratified domain-grouped split with 0 shared domains between train and test."""
    rng = np.random.default_rng(seed)
    g = np.array([gg if gg else f"__row{i}" for i, gg in enumerate(groups)], dtype=object)
    codes, uniques = pd.factorize(g, sort=False)
    n_groups = len(uniques)
    n_classes = int(y.max()) + 1
    counts = np.zeros((n_groups, n_classes), dtype=np.int64)
    np.add.at(counts, (codes, y), 1)
    dom_class = counts.argmax(axis=1)

    target_test = np.bincount(y, minlength=n_classes) / float(n_splits)
    test_group = np.zeros(n_groups, dtype=bool)
    acc = np.zeros(n_classes, dtype=np.float64)

    for cid in np.argsort(target_test):
        g_ids = np.where(dom_class == cid)[0]
        rng.shuffle(g_ids)
        for gid in g_ids:
            if acc[cid] >= target_test[cid]:
                break
            test_group[gid] = True
            acc += counts[gid]

    test_mask = test_group[codes]
    return np.where(~test_mask)[0], np.where(test_mask)[0]


def threshold_for_fpr(risk_genuine: np.ndarray, target_fpr: float) -> float:
    if len(risk_genuine) == 0:
        return 0.5
    return float(np.quantile(risk_genuine, 1 - target_fpr))


def main(argv=None):
    ap = argparse.ArgumentParser(description="Train SentinelX Stacked Ensemble (Char/Word TF-IDF + XGBoost + LightGBM)")
    ap.add_argument("--max-rounds", type=int, default=1600)
    ap.add_argument("--warn-fpr", type=float, default=0.02)
    ap.add_argument("--block-fpr", type=float, default=0.003)
    ap.add_argument("--no-text-stack", action="store_true", help="Disable char/word TF-IDF stacking")
    args = ap.parse_args(argv)

    X, y, base_names, groups, urls, sources = load_features()
    log(f"loaded X={X.shape}, classes={np.bincount(y).tolist()}")

    train_idx, test_idx = grouped_split(y, groups, n_splits=5, seed=42)
    tr_sub, val_sub = grouped_split(y[train_idx], groups[train_idx], n_splits=8, seed=1)
    tr_idx, val_idx = train_idx[tr_sub], train_idx[val_sub]
    np.savez_compressed(MODELS_DIR / "split_indices.npz", train=tr_idx, val=val_idx, test=test_idx)
    shared = set(groups[tr_idx]) & set(groups[test_idx]) - {""}
    log(f"train={len(tr_idx)} val={len(val_idx)} test={len(test_idx)} | domains shared train/test: {len(shared)}")

    # ---- Stage 1: Leak-free Domain-Grouped Char + Word TF-IDF OOF Stacking
    use_text = not args.no_text_stack
    if use_text:
        t0 = time.time()
        log("building canonical URL bodies for multi-view TF-IDF stacking ...")
        tr_texts = [canonical_text(str(u)) for u in urls[tr_idx]]
        val_texts = [canonical_text(str(u)) for u in urls[val_idx]]
        te_texts = [canonical_text(str(u)) for u in urls[test_idx]]

        stacker = URLTextStacker()
        oof_tr = stacker.fit_oof_and_full(tr_texts, y[tr_idx], groups[tr_idx], n_splits=5, log_fn=log)
        meta_val = stacker.transform_texts(val_texts)
        meta_te = stacker.transform_texts(te_texts)
        stacker.save(TEXT_STACK_PATH)
        log(f"text stacker ready in {time.time() - t0:.1f}s -> {TEXT_STACK_PATH}")

        X_tr = np.hstack([X[tr_idx], oof_tr]).astype(np.float32)
        X_val = np.hstack([X[val_idx], meta_val]).astype(np.float32)
        X_te = np.hstack([X[test_idx], meta_te]).astype(np.float32)
        names = base_names + META_FEATURE_NAMES
    else:
        X_tr, X_val, X_te = X[tr_idx], X[val_idx], X[test_idx]
        names = list(base_names)

    w_tr = compute_sample_weight("balanced", y[tr_idx])
    w_val = compute_sample_weight("balanced", y[val_idx])

    # ---- Stage 2A: Deep XGBoost
    log(f"training XGBoost on {X_tr.shape} ...")
    t0 = time.time()
    dtrain = xgb.DMatrix(X_tr, label=y[tr_idx], weight=w_tr, feature_names=names)
    dval = xgb.DMatrix(X_val, label=y[val_idx], weight=w_val, feature_names=names)
    dtest = xgb.DMatrix(X_te, feature_names=names)
    evals_result = {}
    xgb_booster = xgb.train(
        XGB_PARAMS, dtrain, num_boost_round=args.max_rounds,
        evals=[(dtrain, "train"), (dval, "val")],
        early_stopping_rounds=60, evals_result=evals_result, verbose_eval=100,
    )
    xgb_booster.save_model(str(MODEL_PATH))
    log(f"XGBoost done in {time.time() - t0:.1f}s, best_iter={xgb_booster.best_iteration}")

    p_val_xgb = xgb_booster.predict(dval, iteration_range=(0, xgb_booster.best_iteration + 1))
    p_te_xgb = xgb_booster.predict(dtest, iteration_range=(0, xgb_booster.best_iteration + 1))

    # ---- Stage 2B: Deep LightGBM
    log(f"training LightGBM on {X_tr.shape} ...")
    t0 = time.time()
    lgb_tr = lgb.Dataset(X_tr, label=y[tr_idx], weight=w_tr, feature_name=names)
    lgb_val = lgb.Dataset(X_val, label=y[val_idx], weight=w_val, feature_name=names, reference=lgb_tr)
    lgb_booster = lgb.train(
        LGB_PARAMS, lgb_tr, num_boost_round=args.max_rounds,
        valid_sets=[lgb_val],
        callbacks=[lgb.early_stopping(60, verbose=False), lgb.log_evaluation(100)],
    )
    lgb_booster.save_model(str(LGB_MODEL_PATH))
    log(f"LightGBM done in {time.time() - t0:.1f}s, best_iter={lgb_booster.best_iteration}")

    p_val_lgb = lgb_booster.predict(X_val, num_iteration=lgb_booster.best_iteration)
    p_te_lgb = lgb_booster.predict(X_te, num_iteration=lgb_booster.best_iteration)

    # ---- Optimal Soft-Voting Ensemble Weight on Val Fold
    best_w, best_loss = 0.5, 1e9
    for w in np.linspace(0.0, 1.0, 21):
        blend = w * p_val_xgb + (1.0 - w) * p_val_lgb
        ll = log_loss(y[val_idx], np.clip(blend, 1e-7, 1 - 1e-7), sample_weight=w_val)
        if ll < best_loss:
            best_loss, best_w = ll, float(w)
    w_xgb, w_lgb = round(best_w, 3), round(1.0 - best_w, 3)
    log(f"optimal ensemble weights: XGBoost={w_xgb:.2f}, LightGBM={w_lgb:.2f} (val weighted logloss={best_loss:.4f})")

    p_val = w_xgb * p_val_xgb + w_lgb * p_val_lgb
    p_test = w_xgb * p_te_xgb + w_lgb * p_te_lgb

    # ---- Threshold Calibration on Val Fold
    risk_val = 1.0 - p_val[:, 0]
    gen_mask = y[val_idx] == 0
    warn_t = max(0.35, min(0.75, threshold_for_fpr(risk_val[gen_mask], args.warn_fpr)))
    block_t = max(warn_t + 0.1, min(0.97, threshold_for_fpr(risk_val[gen_mask], args.block_fpr)))
    log(f"calibrated thresholds: warn>={warn_t:.3f} (FPR {args.warn_fpr:.1%}), block>={block_t:.3f} (FPR {args.block_fpr:.2%})")

    # ---- Evaluation on Held-Out Test Fold
    from .evaluate_model import evaluate
    metrics = evaluate(
        y[test_idx], p_test, names, xgb_booster, REPORTS_DIR,
        sources=sources[test_idx], urls=urls[test_idx],
        warn_t=warn_t, block_t=block_t, evals_result=evals_result,
    )

    meta = {
        "model_file": MODEL_PATH.name,
        "lgb_model_file": LGB_MODEL_PATH.name,
        "text_stack_file": TEXT_STACK_PATH.name if use_text else None,
        "model_type": "Stacked Multi-View Ensemble (Char+Word TF-IDF -> XGBoost + LightGBM)",
        "ensemble_weights": {"xgboost": w_xgb, "lightgbm": w_lgb},
        "xgboost_version": xgb.__version__,
        "lightgbm_version": lgb.__version__,
        "labels": LABELS,
        "base_feature_names": base_names,
        "feature_names": names,
        "best_iteration": int(xgb_booster.best_iteration),
        "lgb_best_iteration": int(lgb_booster.best_iteration),
        "thresholds": {
            "warn": round(warn_t, 4), "block": round(block_t, 4),
            "warn_target_fpr": args.warn_fpr, "block_target_fpr": args.block_fpr,
        },
        "split": {
            "method": "Fast O(N) Stratified Domain-Grouped Split (0 shared domains)",
            "train": int(len(tr_idx)), "val": int(len(val_idx)), "test": int(len(test_idx)),
        },
        "class_counts": {LABELS[i]: int(c) for i, c in enumerate(np.bincount(y, minlength=3))},
        "test_metrics": metrics,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    MODEL_META_PATH.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    log(f"exported ensemble -> {MODEL_PATH}, {LGB_MODEL_PATH}, {TEXT_STACK_PATH}")
    log(
        f"FINAL TEST: accuracy={metrics['accuracy']:.4f}  macro-F1={metrics['macro_f1']:.4f}  "
        f"ROC-AUC={metrics.get('roc_auc_ovr_macro', 0):.4f}  "
        f"binary(malicious) P={metrics['binary']['precision']:.4f} R={metrics['binary']['recall']:.4f}"
    )


if __name__ == "__main__":
    main()

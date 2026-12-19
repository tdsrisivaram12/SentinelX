"""Multi-view Character & Word N-gram TF-IDF Stacker for SentinelX Model 1.

Produces 6 leak-free domain-grouped out-of-fold probability meta-features:
  * Char 3-5 n-gram view (`char_p_gen`, `char_p_phish`, `char_p_mal`)
  * Word/token 1-2 n-gram view (`word_p_gen`, `word_p_phish`, `word_p_mal`)

Used as Stage-1 features for the Stage-2 XGBoost + LightGBM stacked ensemble.
Canonical URL body (scheme-less, www-less) is used so dataset scheme artefacts
never leak into the text models.
"""
from __future__ import annotations

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import SGDClassifier

from .url_normalizer import NormalizedURL, normalize_url

META_FEATURE_NAMES = [
    "char_p_gen", "char_p_phish", "char_p_mal",
    "word_p_gen", "word_p_phish", "word_p_mal",
]


def canonical_text(url: str | NormalizedURL) -> str:
    n = url if isinstance(url, NormalizedURL) else normalize_url(url, unwrap=False)
    host = n.host[4:] if n.host.startswith("www.") else n.host
    path = n.path if n.path != "/" else ""
    body = host + (f":{n.port}" if n.port else "") + path + (("?" + n.query) if n.query else "")
    return body.lower()


def _make_char_vec():
    return TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(3, 5),
        max_features=120_000,
        min_df=3,
        sublinear_tf=True,
        dtype=np.float32,
    )


def _make_word_vec():
    return TfidfVectorizer(
        analyzer="word",
        token_pattern=r"[a-z0-9]{2,}",
        ngram_range=(1, 2),
        max_features=80_000,
        min_df=3,
        sublinear_tf=True,
        dtype=np.float32,
    )


def _make_clf(seed: int = 42):
    return SGDClassifier(
        loss="log_loss",
        penalty="l2",
        alpha=1.5e-5,
        max_iter=35,
        tol=1e-4,
        class_weight="balanced",
        random_state=seed,
        n_jobs=-1,
    )


def _domain_kfold(y: np.ndarray, groups: np.ndarray, n_splits: int = 5, seed: int = 42) -> np.ndarray:
    """Fast O(N) assignment of every sample to a fold in [0..n_splits-1] with 0 shared domains."""
    rng = np.random.default_rng(seed)
    g = np.array([gg if gg else f"__r{i}" for i, gg in enumerate(groups)], dtype=object)
    codes, uniques = pd.factorize(g, sort=False)
    n_groups = len(uniques)
    n_classes = int(y.max()) + 1
    counts = np.zeros((n_groups, n_classes), dtype=np.int64)
    np.add.at(counts, (codes, y), 1)
    dom_class = counts.argmax(axis=1)

    group_fold = np.zeros(n_groups, dtype=np.int32)
    for cid in range(n_classes):
        g_ids = np.where(dom_class == cid)[0]
        rng.shuffle(g_ids)
        for idx, gid in enumerate(g_ids):
            group_fold[gid] = idx % n_splits
    return group_fold[codes]


class URLTextStacker:
    def __init__(self) -> None:
        self.char_vec = _make_char_vec()
        self.word_vec = _make_word_vec()
        self.char_clf = _make_clf(42)
        self.word_clf = _make_clf(43)

    def fit_oof_and_full(
        self,
        texts: list[str],
        y: np.ndarray,
        groups: np.ndarray,
        n_splits: int = 5,
        log_fn=print,
    ) -> np.ndarray:
        """Compute leak-free domain-grouped OOF probabilities on train, then fit full stacker."""
        n = len(texts)
        oof = np.zeros((n, 6), dtype=np.float32)
        folds = _domain_kfold(y, groups, n_splits=n_splits, seed=42)

        log_fn(f"fitting char+word TF-IDF on {n} URLs for {n_splits}-fold domain-grouped OOF ...")
        X_char_all = self.char_vec.fit_transform(texts)
        X_word_all = self.word_vec.fit_transform(texts)

        for fold in range(n_splits):
            val_m = folds == fold
            tr_m = ~val_m
            c_clf = _make_clf(42 + fold)
            w_clf = _make_clf(142 + fold)
            c_clf.fit(X_char_all[tr_m], y[tr_m])
            w_clf.fit(X_word_all[tr_m], y[tr_m])
            oof[val_m, 0:3] = c_clf.predict_proba(X_char_all[val_m]).astype(np.float32)
            oof[val_m, 3:6] = w_clf.predict_proba(X_word_all[val_m]).astype(np.float32)
            log_fn(f"  OOF fold {fold + 1}/{n_splits} done")

        log_fn("fitting final char + word models on full training fold ...")
        self.char_clf.fit(X_char_all, y)
        self.word_clf.fit(X_word_all, y)
        return oof

    def transform_texts(self, texts: list[str]) -> np.ndarray:
        Xc = self.char_vec.transform(texts)
        Xw = self.word_vec.transform(texts)
        pc = self.char_clf.predict_proba(Xc).astype(np.float32)
        pw = self.word_clf.predict_proba(Xw).astype(np.float32)
        return np.hstack([pc, pw])

    def transform_one(self, url: str | NormalizedURL) -> dict[str, float]:
        t = canonical_text(url)
        arr = self.transform_texts([t])[0]
        return {name: float(arr[i]) for i, name in enumerate(META_FEATURE_NAMES)}

    def save(self, path) -> None:
        joblib.dump(self, path, compress=3)

    @classmethod
    def load(cls, path) -> "URLTextStacker":
        return joblib.load(path)

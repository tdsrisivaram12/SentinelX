"""Lightweight local hybrid vector store (TF-IDF + SVD dense semantic projection).

Uses scikit-learn and numpy (already present in SentinelX) so RAG runs completely
offline in <5ms with zero external model downloads, zero native C++ build issues,
and automatic on-disk cache persistence (`index_cache.joblib`).
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Callable, Optional

import joblib
import numpy as np
from sklearn.decomposition import TruncatedSVD
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import normalize

from .chunker import KnowledgeChunk

_TOKEN_RE = re.compile(r"[a-z0-9_]+", re.IGNORECASE)


class LocalHybridVectorStore:
    """Hybrid local vector store blending word TF-IDF, char-ngram TF-IDF, and SVD dense vectors."""

    def __init__(self, svd_components: int = 24) -> None:
        self.svd_components = svd_components
        self.chunks: list[KnowledgeChunk] = []
        self.fingerprint: str = ""
        self._word_vec: Optional[TfidfVectorizer] = None
        self._char_vec: Optional[TfidfVectorizer] = None
        self._svd: Optional[TruncatedSVD] = None
        self._word_matrix = None
        self._char_matrix = None
        self._dense_matrix: Optional[np.ndarray] = None
        self._chunk_tokens: list[set[str]] = []

    @staticmethod
    def _searchable_text(chunk: KnowledgeChunk) -> str:
        return f"{chunk.title} {chunk.section} {chunk.category} {chunk.text}"

    def build(
        self,
        chunks: list[KnowledgeChunk],
        fingerprint: str = "",
        embed_fn: Optional[Callable[[list[str]], np.ndarray]] = None,
    ) -> None:
        self.chunks = list(chunks)
        self.fingerprint = fingerprint
        if not self.chunks:
            return

        corpus = [self._searchable_text(c) for c in self.chunks]
        self._chunk_tokens = [set(_TOKEN_RE.findall(doc.lower())) for doc in corpus]

        self._word_vec = TfidfVectorizer(
            lowercase=True,
            stop_words="english",
            ngram_range=(1, 2),
            sublinear_tf=True,
            max_features=4000,
        )
        self._word_matrix = self._word_vec.fit_transform(corpus)

        self._char_vec = TfidfVectorizer(
            lowercase=True,
            analyzer="char_wb",
            ngram_range=(3, 5),
            sublinear_tf=True,
            max_features=5000,
        )
        self._char_matrix = self._char_vec.fit_transform(corpus)

        if embed_fn is not None:
            raw_dense = np.asarray(embed_fn(corpus), dtype=np.float32)
            self._dense_matrix = normalize(raw_dense, norm="l2")
            self._svd = None
        else:
            n_docs, n_feats = self._word_matrix.shape
            n_comp = max(2, min(self.svd_components, n_docs - 1, n_feats - 1))
            if n_docs >= 4 and n_feats >= 4:
                self._svd = TruncatedSVD(n_components=n_comp, random_state=42)
                dense = self._svd.fit_transform(self._word_matrix)
                self._dense_matrix = normalize(dense, norm="l2").astype(np.float32)
            else:
                self._svd = None
                self._dense_matrix = None

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "fingerprint": self.fingerprint,
            "svd_components": self.svd_components,
            "chunks": [c.to_dict() for c in self.chunks],
            "word_vec": self._word_vec,
            "char_vec": self._char_vec,
            "svd": self._svd,
            "word_matrix": self._word_matrix,
            "char_matrix": self._char_matrix,
            "dense_matrix": self._dense_matrix,
            "chunk_tokens": self._chunk_tokens,
        }
        joblib.dump(payload, path, compress=3)

    @classmethod
    def load(cls, path: Path) -> "LocalHybridVectorStore":
        payload = joblib.load(path)
        store = cls(svd_components=int(payload.get("svd_components", 24)))
        store.fingerprint = str(payload.get("fingerprint", ""))
        store.chunks = [KnowledgeChunk(**c) for c in payload.get("chunks", [])]
        store._word_vec = payload.get("word_vec")
        store._char_vec = payload.get("char_vec")
        store._svd = payload.get("svd")
        store._word_matrix = payload.get("word_matrix")
        store._char_matrix = payload.get("char_matrix")
        store._dense_matrix = payload.get("dense_matrix")
        store._chunk_tokens = payload.get("chunk_tokens", [])
        return store

    def search(
        self,
        query: str,
        *,
        top_k: int = 3,
        min_score: float = 0.10,
        category: Optional[str] = None,
    ) -> list[tuple[KnowledgeChunk, float]]:
        if not self.chunks or not query or not query.strip() or self._word_vec is None:
            return []

        q_clean = query.strip()
        q_word = self._word_vec.transform([q_clean])
        word_scores = (self._word_matrix @ q_word.T).toarray().ravel()

        q_char = self._char_vec.transform([q_clean])
        char_scores = (self._char_matrix @ q_char.T).toarray().ravel()

        if self._svd is not None and self._dense_matrix is not None:
            q_dense = self._svd.transform(q_word)
            norm = float(np.linalg.norm(q_dense))
            if norm > 1e-9:
                q_dense = q_dense / norm
                dense_scores = np.clip((self._dense_matrix @ q_dense.T).ravel(), 0.0, 1.0)
            else:
                dense_scores = np.zeros(len(self.chunks), dtype=np.float32)
        else:
            dense_scores = np.zeros(len(self.chunks), dtype=np.float32)

        q_tokens = set(_TOKEN_RE.findall(q_clean.lower()))
        lexical_bonus = np.zeros(len(self.chunks), dtype=np.float32)
        if q_tokens:
            denom = max(1, min(len(q_tokens), 8))
            for i, c_toks in enumerate(self._chunk_tokens):
                overlap = len(q_tokens.intersection(c_toks))
                lexical_bonus[i] = min(1.0, overlap / denom)

        # Weighted hybrid blend: sparse word TF-IDF + char n-grams + dense LSA semantic + lexical overlap
        blended = (
            0.48 * word_scores
            + 0.22 * char_scores
            + 0.18 * dense_scores
            + 0.12 * lexical_bonus
        )

        ranked_idx = np.argsort(-blended)
        results: list[tuple[KnowledgeChunk, float]] = []
        cat_filter = category.strip().lower() if category else None

        for idx in ranked_idx:
            chunk = self.chunks[int(idx)]
            if cat_filter and chunk.category.lower() != cat_filter:
                continue
            score = float(min(1.0, max(0.0, blended[int(idx)])))
            if score < min_score:
                continue
            results.append((chunk, round(score, 4)))
            if len(results) >= top_k:
                break

        return results

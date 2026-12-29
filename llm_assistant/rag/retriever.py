"""High-level Cybersecurity RAG Retriever for SentinelX."""
from __future__ import annotations

import threading
from pathlib import Path
from typing import Any, Optional

from ..schemas import KnowledgeSourceRef
from .chunker import KnowledgeChunk, compute_kb_fingerprint, load_and_chunk_directory
from .vector_store import LocalHybridVectorStore

DEFAULT_KB_DIR = Path(__file__).resolve().parent.parent / "knowledge_base"
DEFAULT_CACHE_PATH = Path(__file__).resolve().parent / "index_cache.joblib"


class CybersecurityRAGRetriever:
    """Thread-safe local retriever over verified SentinelX cybersecurity knowledge documents."""

    _instance: Optional["CybersecurityRAGRetriever"] = None
    _singleton_lock = threading.Lock()

    def __init__(
        self,
        kb_dir: Path | str = DEFAULT_KB_DIR,
        cache_path: Path | str = DEFAULT_CACHE_PATH,
    ) -> None:
        self.kb_dir = Path(kb_dir)
        self.cache_path = Path(cache_path)
        self._lock = threading.Lock()
        self.store = LocalHybridVectorStore()
        self._ensure_index()

    @classmethod
    def get(cls, kb_dir: Path | str | None = None) -> "CybersecurityRAGRetriever":
        if kb_dir is not None:
            return cls(kb_dir=kb_dir, cache_path=Path(kb_dir) / ".index_cache.joblib")
        with cls._singleton_lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    def _ensure_index(self) -> None:
        with self._lock:
            if not self.kb_dir.is_dir():
                return
            fp = compute_kb_fingerprint(self.kb_dir)
            if self.cache_path.is_file():
                try:
                    loaded = LocalHybridVectorStore.load(self.cache_path)
                    if loaded.fingerprint == fp and loaded.chunks:
                        self.store = loaded
                        return
                except Exception:
                    pass

            chunks = load_and_chunk_directory(self.kb_dir)
            self.store = LocalHybridVectorStore()
            self.store.build(chunks, fingerprint=fp)
            try:
                self.store.save(self.cache_path)
            except Exception:
                pass

    def rebuild(self) -> int:
        with self._lock:
            fp = compute_kb_fingerprint(self.kb_dir)
            chunks = load_and_chunk_directory(self.kb_dir)
            self.store = LocalHybridVectorStore()
            self.store.build(chunks, fingerprint=fp)
            try:
                self.store.save(self.cache_path)
            except Exception:
                pass
            return len(chunks)

    def retrieve(
        self,
        query: str,
        *,
        top_k: int = 3,
        min_score: float = 0.10,
        category: Optional[str] = None,
    ) -> list[tuple[KnowledgeChunk, float]]:
        return self.store.search(query, top_k=top_k, min_score=min_score, category=category)

    def retrieve_refs(
        self,
        query: str,
        *,
        top_k: int = 3,
        min_score: float = 0.10,
        category: Optional[str] = None,
    ) -> list[KnowledgeSourceRef]:
        hits = self.retrieve(query, top_k=top_k, min_score=min_score, category=category)
        return [
            KnowledgeSourceRef(
                chunk_id=chunk.chunk_id,
                doc_id=chunk.doc_id,
                title=chunk.title,
                section=chunk.section,
                category=chunk.category,
                source_reference=chunk.source_reference,
                score=score,
                excerpt=chunk.text[:260] + ("..." if len(chunk.text) > 260 else ""),
            )
            for chunk, score in hits
        ]

    @staticmethod
    def build_query_from_scan(scan_result: dict[str, Any]) -> str:
        """Build a focused retrieval query from high-signal fields of a scan verdict."""
        parts: list[str] = []
        status = str(scan_result.get("status") or scan_result.get("threat_status") or "")
        threat_type = str(scan_result.get("threat_type") or scan_result.get("model_prediction") or "")
        source_type = str(scan_result.get("source_type") or scan_result.get("file_type") or "")
        if status:
            parts.append(status)
        if threat_type:
            parts.append(threat_type)
        if source_type:
            parts.append(source_type)

        reasons = scan_result.get("reasons") or []
        if isinstance(reasons, list):
            parts.extend(str(r)[:140] for r in reasons[:4])

        target = str(scan_result.get("url") or scan_result.get("filename") or "")
        lower_t = target.lower()
        if "xn--" in lower_t:
            parts.append("homoglyph punycode IDN spoofing")
        if lower_t.endswith((".pdf", ".docx", ".xlsx")) or "file://" in lower_t:
            parts.append("malicious PDF document embedded link macro")
        if lower_t.endswith(".apk") or "apk://" in lower_t:
            parts.append("android apk sideloading dangerous permissions malware")
        if any(lower_t.startswith(p) for p in ("ms-msdt:", "search-ms:", "javascript:", "data:")):
            parts.append("dangerous protocol malware executable")
        if status.upper() == "UNKNOWN":
            parts.append("UNKNOWN verdict uncertainty insufficient evidence")
        if status.upper() == "NO_THREAT_DETECTED":
            parts.append("NO_THREAT_DETECTED verdict delayed threats")
        if status.upper() == "SUSPICIOUS" and not reasons:
            parts.append("SUSPICIOUS verdict uncertainty risk scores sentinelx verdicts")

        query = " ".join(p for p in parts if p).strip()
        return query or "phishing malware threat verdict preventive recommendations"

    def stats(self) -> dict[str, Any]:
        doc_ids = sorted({c.doc_id for c in self.store.chunks})
        categories = sorted({c.category for c in self.store.chunks})
        return {
            "knowledge_base_dir": str(self.kb_dir),
            "document_count": len(doc_ids),
            "chunk_count": len(self.store.chunks),
            "documents": doc_ids,
            "categories": categories,
            "index_type": "local_hybrid_tfidf_svd_cosine",
            "fingerprint_prefix": self.store.fingerprint[:12],
        }

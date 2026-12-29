"""Context Engineering for SentinelX LLM Security Assistant (Phase 6).

Responsibilities:
  1. Select ONLY security-relevant threat indicators from scan payloads (dropping
     verbose internal/noisy structures such as `raw_model2_result` or hash chains).
  2. Collect strictly authorized, read-only historical context from EvidenceBook
     (NEVER reading user passwords, session tokens, or private account tables).
  3. Apply PII & secret redaction BEFORE any external LLM request.
  4. Enforce strict token budgets with priority-based truncation so critical verdict
     facts are never lost while verbose noise is trimmed.
  5. Isolate all untrusted scan content inside explicit XML boundaries and detect
     embedded prompt-injection attempts.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Optional

from evidence.evidence_book import EvidenceBook

from .rag.chunker import KnowledgeChunk
from .redactor import RedactionReport, redact_payload, redact_text
from .schemas import ContextMetrics, KnowledgeSourceRef
from .security import InjectionAssessment, detect_injection_in_payload, isolate_untrusted_text

# Explicit allowlist of high-signal scan fields sent to the LLM
RELEVANT_SCAN_FIELDS: tuple[str, ...] = (
    "url",
    "filename",
    "source_path_or_url",
    "file_type",
    "format_family",
    "source_type",
    "status",
    "threat_status",
    "risk_score",
    "threat_type",
    "model_prediction",
    "action",
    "model_version",
    "matched_indicator",
    "reasons",
    "probabilities",
    "embedded_urls_count",
    "community_flagged",
    "title",
    "message",
    "timestamp",
    "scan_time",
)


def estimate_tokens(text: str) -> int:
    """Fast, deterministic token approximation (~4 characters per token)."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def truncate_to_token_budget(text: str, max_tokens: int) -> str:
    if max_tokens <= 0:
        return ""
    max_chars = max_tokens * 4
    if len(text) <= max_chars:
        return text
    return text[: max(0, max_chars - 24)].rstrip() + "\n...[truncated to budget]"


class TokenBudgetManager:
    """Allocates and tracks token budgets across prompt sections."""

    def __init__(self, total_budget: int = 2600) -> None:
        self.total_budget = max(800, total_budget)
        self.used = 0
        self.allocations: dict[str, int] = {}

    def fit_section(self, name: str, text: str, max_share: float) -> str:
        remaining = max(0, self.total_budget - self.used)
        cap = min(remaining, max(64, int(self.total_budget * max_share)))
        trimmed = truncate_to_token_budget(text, cap)
        tok = estimate_tokens(trimmed)
        self.used += tok
        self.allocations[name] = tok
        return trimmed


@dataclass
class EngineeredContext:
    sanitized_verdict: dict[str, Any]
    formatted_scan_context: str
    formatted_history_context: str
    formatted_rag_context: str
    rag_sources: list[KnowledgeSourceRef] = field(default_factory=list)
    injection_assessment: InjectionAssessment = field(default_factory=InjectionAssessment)
    metrics: ContextMetrics = field(default_factory=ContextMetrics)


def extract_relevant_scan_indicators(
    raw_scan: dict[str, Any],
) -> tuple[dict[str, Any], list[str], list[str]]:
    """Filter raw scan dict down to essential threat indicators only."""
    retained: dict[str, Any] = {}
    fields_retained: list[str] = []
    fields_dropped: list[str] = []

    for key, val in raw_scan.items():
        if key not in RELEVANT_SCAN_FIELDS or val is None or val == "":
            fields_dropped.append(key)
            continue

        if key == "reasons" and isinstance(val, list):
            retained[key] = [str(item)[:220] for item in val[:8]]
        elif key == "probabilities" and isinstance(val, dict):
            retained[key] = {str(k): round(float(v), 4) for k, v in list(val.items())[:5]}
        elif isinstance(val, str):
            retained[key] = val[:400]
        else:
            retained[key] = val
        fields_retained.append(key)

    # Normalize canonical status / target fields for downstream consistency
    if "status" not in retained and "threat_status" in retained:
        retained["status"] = retained["threat_status"]
    if "threat_type" not in retained and "model_prediction" in retained:
        retained["threat_type"] = retained["model_prediction"]
    if "url" not in retained:
        if "source_path_or_url" in retained:
            retained["url"] = retained["source_path_or_url"]
        elif "filename" in retained:
            retained["url"] = f"file://{retained['filename']}"

    # Include compact summary of flagged embedded URLs if present (never full raw dumps)
    embedded_res = raw_scan.get("embedded_url_results")
    if isinstance(embedded_res, list) and embedded_res:
        flagged = [
            {
                "url": str(u.get("url", ""))[:160],
                "status": u.get("status"),
                "risk_score": u.get("risk_score"),
            }
            for u in embedded_res
            if str(u.get("status", "")).upper() in {"MALICIOUS", "SUSPICIOUS"}
        ][:5]
        if flagged:
            retained["flagged_embedded_urls"] = flagged
            fields_retained.append("flagged_embedded_urls")

    return retained, fields_retained, fields_dropped


def collect_authorized_history_context(
    eb: EvidenceBook,
    target: Optional[str] = None,
    *,
    max_scans: int = 5,
    max_alerts: int = 4,
) -> dict[str, Any]:
    """Collect strictly authorized, read-only historical telemetry from EvidenceBook."""
    stats = eb.get_stats()
    history = eb.list_history(limit=40)
    alerts = eb.list_alerts(limit=25)

    matching_scans: list[dict[str, Any]] = []
    target_lower = (target or "").strip().lower()
    host_hint = ""
    if target_lower:
        cleaned = target_lower.replace("https://", "").replace("http://", "").replace("file://", "")
        host_hint = cleaned.split("/", 1)[0].split("?", 1)[0]

    for row in history:
        row_url = str(row.get("url", "")).lower()
        if host_hint and (host_hint in row_url or target_lower in row_url):
            matching_scans.append(
                {
                    "scan_id": row.get("scan_id"),
                    "url": row.get("url"),
                    "threat_status": row.get("threat_status"),
                    "risk_score": row.get("risk_score"),
                    "action": row.get("action"),
                    "scan_time": row.get("scan_time"),
                }
            )
        if len(matching_scans) >= max_scans:
            break

    # Check if confirmed in Evidence Book (read-only)
    eb_match = None
    if target and target.strip():
        try:
            m = eb.match_url(target.strip())
            if m:
                eb_match = {
                    "id": m.get("id"),
                    "domain": m.get("domain"),
                    "threat_type": m.get("threat_type"),
                    "source": m.get("source"),
                    "confidence": m.get("confidence"),
                    "match_type": m.get("match_type"),
                }
        except Exception:
            eb_match = None

    recent_alerts = [
        {
            "severity": a.get("severity"),
            "alert_type": a.get("alert_type"),
            "url": a.get("url"),
            "message": str(a.get("message", ""))[:180],
            "created_at": a.get("created_at"),
        }
        for a in alerts[:max_alerts]
    ]

    return {
        "platform_stats": {
            "total_scans": stats.get("total_scans", 0),
            "malicious_detected": stats.get("malicious_detected", 0),
            "suspicious_detected": stats.get("suspicious_detected", 0),
            "active_alerts": stats.get("active_alerts", 0),
            "evidence_book_size": stats.get("evidence_book_size", 0),
        },
        "evidence_book_match": eb_match,
        "related_prior_scans": matching_scans,
        "recent_alerts": recent_alerts,
    }


def format_rag_chunks(
    hits: list[tuple[KnowledgeChunk, float]],
) -> tuple[str, list[KnowledgeSourceRef]]:
    """Format retrieved KB chunks with explicit citation IDs."""
    if not hits:
        return "No knowledge base excerpts retrieved.", []

    lines: list[str] = []
    refs: list[KnowledgeSourceRef] = []
    for chunk, score in hits:
        lines.append(
            f"[{chunk.chunk_id}] {chunk.title} — {chunk.section} "
            f"(Ref: {chunk.source_reference}; relevance={score:.2f})\n{chunk.text}"
        )
        refs.append(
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
        )
    return "\n\n".join(lines), refs


def build_scan_context(
    raw_scan: dict[str, Any],
    *,
    eb: Optional[EvidenceBook] = None,
    rag_hits: Optional[list[tuple[KnowledgeChunk, float]]] = None,
    include_history: bool = True,
    max_token_budget: int = 2600,
) -> EngineeredContext:
    """Full Phase 6 pipeline: filter -> redact -> isolate untrusted data -> budget tokens."""
    budget = TokenBudgetManager(total_budget=max_token_budget)
    redaction_report = RedactionReport()

    # 1. Select only high-signal indicators
    filtered_scan, fields_retained, fields_dropped = extract_relevant_scan_indicators(raw_scan)

    # 2. Detect embedded prompt injection inside untrusted scan artifacts BEFORE isolation
    injection = detect_injection_in_payload(filtered_scan)

    # 3. Redact sensitive information before external API transmission
    redacted_scan, _ = redact_payload(filtered_scan, redaction_report)

    scan_json = json.dumps(redacted_scan, indent=2, ensure_ascii=False, default=str)
    isolated_scan = isolate_untrusted_text(scan_json, tag="UNTRUSTED_SCAN_DATA")
    formatted_scan = budget.fit_section("scan_data", isolated_scan, max_share=0.40)

    # 4. Authorized historical context (optional, read-only, redacted)
    history_records = 0
    formatted_history = "No historical records requested."
    if include_history and eb is not None:
        target = str(filtered_scan.get("url") or filtered_scan.get("filename") or "")
        raw_history = collect_authorized_history_context(eb, target=target)
        redacted_history, _ = redact_payload(raw_history, redaction_report)
        history_records = len(redacted_history.get("related_prior_scans", [])) + len(
            redacted_history.get("recent_alerts", [])
        )
        hist_json = json.dumps(redacted_history, indent=2, ensure_ascii=False, default=str)
        isolated_hist = isolate_untrusted_text(hist_json, tag="AUTHORIZED_TELEMETRY_HISTORY")
        formatted_history = budget.fit_section("history", isolated_hist, max_share=0.25)

    # 5. Retrieved cybersecurity RAG chunks (trusted verified KB)
    rag_text, rag_refs = format_rag_chunks(rag_hits or [])
    rag_text_clean, _ = redact_text(rag_text, redaction_report)
    formatted_rag = budget.fit_section("rag_knowledge", rag_text_clean, max_share=0.35)

    metrics = ContextMetrics(
        estimated_tokens=budget.used,
        max_token_budget=max_token_budget,
        redactions_applied=redaction_report.total_redactions,
        redacted_categories=list(redaction_report.categories),
        fields_retained=fields_retained,
        fields_dropped=fields_dropped,
        history_records_included=history_records,
        rag_chunks_included=len(rag_refs),
        injection_flagged_in_context=injection.detected,
    )

    return EngineeredContext(
        sanitized_verdict=redacted_scan,
        formatted_scan_context=formatted_scan,
        formatted_history_context=formatted_history,
        formatted_rag_context=formatted_rag,
        rag_sources=rag_refs,
        injection_assessment=injection,
        metrics=metrics,
    )

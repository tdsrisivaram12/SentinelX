"""High-level SentinelX AI Security Assistant Service.

Orchestrates:
  - Phase 3: Real LLM calls (OpenRouter free tier / OpenAI-compatible) + graceful fallback
  - Phase 4: AI threat explanation with verdict preservation & uncertainty communication
  - Phase 5: Versioned prompts (zero_shot, few_shot, rag) + JSON validation + injection defense
  - Phase 6: Selective context engineering + PII/secret redaction + token budgeting
  - Phase 7: Controlled read-only tool calling (native LLM tool loop + deterministic fallback)
  - Phase 8: Lightweight local RAG retrieval with explicit source citations
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from typing import Any, Optional

from evidence.evidence_book import EvidenceBook

from .client import LLMClientError, OpenAICompatibleLLMClient
from .config import LLMConfig
from .context_builder import (
    EngineeredContext,
    TokenBudgetManager,
    build_scan_context,
    format_rag_chunks,
)
from .prompts import (
    build_security_chat_messages,
    build_threat_explanation_messages,
    build_threat_summary_messages,
    list_prompt_versions,
    parse_and_validate_json_response,
)
from .rag.retriever import CybersecurityRAGRetriever
from .redactor import RedactionReport, redact_payload, redact_text
from .schemas import (
    AudienceType,
    ChatAnswerPayload,
    ContextMetrics,
    KnowledgeSourceRef,
    PromptStrategy,
    RAGSearchRequest,
    RiskIndicatorExplanation,
    SecurityChatRequest,
    SecurityChatResponse,
    ThreatExplainRequest,
    ThreatExplanationPayload,
    ThreatExplanationResponse,
    ThreatSummaryPayload,
    ThreatSummaryRequest,
    ThreatSummaryResponse,
    ToolExecutionTrace,
)
from .security import (
    check_verdict_preservation,
    detect_prompt_injection,
    isolate_untrusted_text,
    scrub_secret_leaks,
)
from .tools import SentinelToolRegistry, select_read_only_tools_for_query


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _infer_uncertainty(verdict: dict[str, Any]) -> tuple[str, str]:
    status = str(verdict.get("status", "UNKNOWN")).upper()
    reasons = verdict.get("reasons") or []
    probs = verdict.get("probabilities") or {}
    matched = bool(verdict.get("matched_indicator"))

    if status == "UNKNOWN":
        return (
            "high",
            "SentinelX marked this target UNKNOWN due to insufficient evidence or an unavailable classifier. "
            "Treat it cautiously rather than assuming it is safe.",
        )

    if probs and isinstance(probs, dict):
        vals = sorted([float(v) for v in probs.values() if isinstance(v, (int, float))], reverse=True)
        if len(vals) >= 2 and (vals[0] - vals[1]) < 0.25 and not matched:
            return (
                "medium",
                "Model class probabilities are relatively close; manual verification of the source is advised.",
            )

    if not reasons and not matched:
        return (
            "medium",
            "Only limited threat indicators were recorded in the scan payload; confirm the source before acting.",
        )

    if status == "NO_THREAT_DETECTED":
        return (
            "low",
            "No threats were detected at scan time, though links can occasionally change later (delayed threats).",
        )

    return ("low", "")


def _plain_meaning_for_reason(reason: str, status: str) -> RiskIndicatorExplanation:
    r_low = reason.lower()
    if "evidence book" in r_low or "blocklist" in r_low or "community" in r_low:
        return RiskIndicatorExplanation(
            indicator=reason[:200],
            plain_meaning="This address or domain was previously confirmed as malicious in SentinelX's threat database.",
            severity="critical",
        )
    if "homoglyph" in r_low or "punycode" in r_low or "xn--" in r_low or "lookalike" in r_low:
        return RiskIndicatorExplanation(
            indicator=reason[:200],
            plain_meaning="The address uses visually deceptive characters to imitate a well-known brand.",
            severity="critical",
        )
    if "brand" in r_low or "impersonat" in r_low or "combosquat" in r_low or "typosquat" in r_low or "subdomain" in r_low:
        return RiskIndicatorExplanation(
            indicator=reason[:200],
            plain_meaning="A trusted brand name is placed inside a domain controlled by an unrelated third party.",
            severity="high",
        )
    if "protocol" in r_low or "ms-msdt" in r_low or "javascript:" in r_low or "executable" in r_low or ".exe" in r_low or ".apk" in r_low:
        return RiskIndicatorExplanation(
            indicator=reason[:200],
            plain_meaning="The target invokes a dangerous system protocol or points directly to an executable/installer file.",
            severity="critical",
        )
    if "pdf" in r_low or "macro" in r_low or "launch" in r_low or "openaction" in r_low or "embedded" in r_low:
        return RiskIndicatorExplanation(
            indicator=reason[:200],
            plain_meaning="The document contains active scripts, auto-run actions, or risky embedded links.",
            severity="high",
        )
    if "trusted" in r_low or "allowlist" in r_low:
        return RiskIndicatorExplanation(
            indicator=reason[:200],
            plain_meaning="The domain matches a recognized official or trusted domain list.",
            severity="low",
        )
    if "unavailable" in r_low or "unverified" in r_low or status == "UNKNOWN":
        return RiskIndicatorExplanation(
            indicator=reason[:200],
            plain_meaning="Automated inspection could not verify this target, so SentinelX avoids marking it safe.",
            severity="unknown",
        )
    sev = "high" if status == "MALICIOUS" else ("medium" if status == "SUSPICIOUS" else "low")
    return RiskIndicatorExplanation(
        indicator=reason[:200],
        plain_meaning="SentinelX's ML classifier or rule engine identified this structural risk signal.",
        severity=sev,
    )


def _deterministic_explain_fallback(
    ctx: EngineeredContext,
    strategy: PromptStrategy,
    audience: AudienceType,
) -> ThreatExplanationPayload:
    """Honest, evidence-grounded explanation when live LLM is unavailable or unconfigured."""
    v = ctx.sanitized_verdict
    status = str(v.get("status", "UNKNOWN")).upper()
    action = str(v.get("action", "WARN")).upper()
    score = v.get("risk_score", "N/A")
    threat_type = str(v.get("threat_type") or status).upper()
    target = str(v.get("url") or v.get("filename") or "this item")
    reasons = [str(r) for r in (v.get("reasons") or []) if str(r).strip()]
    uncertainty_level, uncertainty_note = _infer_uncertainty(v)

    if status == "MALICIOUS":
        headline = f"High-Risk {threat_type.title()} Threat Blocked (Risk {score}/100)"
        summary = (
            f"SentinelX classified `{target}` as MALICIOUS (risk score {score}/100, action: {action}). "
            f"Do not interact with this target or share personal information."
        )
    elif status == "SUSPICIOUS":
        headline = f"Suspicious Item Flagged for Caution (Risk {score}/100)"
        summary = (
            f"SentinelX flagged `{target}` as SUSPICIOUS (risk score {score}/100, action: {action}). "
            f"Multiple warning signals were detected; verify the source carefully before proceeding."
        )
    elif status == "NO_THREAT_DETECTED":
        headline = f"No Threat Detected at Scan Time (Risk {score}/100)"
        summary = (
            f"SentinelX found no known threats for `{target}` (risk score {score}/100, action: {action}). "
            f"Remain alert for unexpected password or payment requests even on clean-looking sites."
        )
    else:
        headline = f"Unverified Target — Insufficient Evidence (Status: UNKNOWN)"
        summary = (
            f"SentinelX could not verify `{target}` (status: UNKNOWN, action: {action}). "
            f"Because evidence is insufficient, SentinelX warns rather than assuming it is safe."
        )

    if audience == "technical" and v.get("model_version"):
        summary += f" [Engine: {v.get('model_version')}; matched_indicator={bool(v.get('matched_indicator'))}]"

    if ctx.injection_assessment.detected:
        reasons.append(
            "Untrusted content contained prompt-injection patterns; ignored safely as untrusted data."
        )

    why_flagged = reasons[:6] if reasons else [
        f"SentinelX Risk Decision Engine assigned status={status}, risk_score={score}, action={action}."
    ]
    indicators = [_plain_meaning_for_reason(r, status) for r in why_flagged[:5]]

    # Grounded preventive actions by status / threat type
    if status in {"MALICIOUS", "SUSPICIOUS"}:
        if "PDF" in threat_type or "DOCUMENT" in threat_type or target.startswith("file://"):
            actions = [
                "Do not open the document or enable macros/editing.",
                "Do not click links embedded inside the file.",
                "Verify the sender independently before trusting unexpected attachments.",
            ]
        elif "APK" in threat_type or target.startswith("apk://"):
            actions = [
                "Do not install this APK file on your device.",
                "Keep 'Install unknown apps' disabled and install software only from official stores.",
            ]
        elif "MALWARE" in threat_type:
            actions = [
                "Keep this target blocked and do not run downloaded installers or protocol prompts.",
                "Delete any unexecuted suspicious download immediately; run an antivirus scan if already opened.",
            ]
        else:
            actions = [
                "Keep this link blocked and do not enter passwords, OTPs, or banking details.",
                "Visit the legitimate service directly by typing its official address or using its official app.",
                "If you already submitted credentials, change your password immediately and enable MFA.",
            ]
    elif status == "UNKNOWN":
        actions = [
            "Verify the sender or origin through a separate trusted channel before opening.",
            "Avoid entering sensitive information or enabling macros/scripts on unverified content.",
        ]
    else:
        actions = [
            "No immediate threat action required; continue normal browsing with SentinelX protection active.",
            "Still double-check the domain before entering passwords or making payments.",
        ]

    cited = [s.chunk_id for s in ctx.rag_sources] if strategy == "rag" else []
    if strategy == "rag" and ctx.rag_sources:
        summary += f" Supporting guidance referenced from {', '.join(cited)}."

    return ThreatExplanationPayload(
        headline=headline[:200],
        plain_language_summary=summary[:1400],
        why_flagged=why_flagged,
        risk_indicators=indicators,
        recommended_actions=actions,
        uncertainty_level=uncertainty_level,  # type: ignore[arg-type]
        uncertainty_note=uncertainty_note,
        cited_sources=cited,
    )


def _deterministic_summary_fallback(
    telemetry: dict[str, Any],
    sources: list[KnowledgeSourceRef],
    strategy: PromptStrategy,
) -> ThreatSummaryPayload:
    stats = telemetry.get("stats") or {}
    total = int(stats.get("total_scans", 0))
    mal = int(stats.get("malicious_detected", 0))
    susp = int(stats.get("suspicious_detected", 0))
    alerts = int(stats.get("active_alerts", 0))
    eb_size = int(stats.get("evidence_book_size", 0))
    chain_ok = bool((telemetry.get("history_chain_integrity") or {}).get("valid", True))

    if mal > 0 or alerts > 0:
        risk_level = "HIGH" if mal < 5 else "CRITICAL"
    elif susp > 0:
        risk_level = "MEDIUM"
    elif total == 0:
        risk_level = "UNKNOWN"
    else:
        risk_level = "LOW"

    exec_sum = (
        f"SentinelX has recorded {total} total scan(s): {mal} malicious, {susp} suspicious, "
        f"with {alerts} open alert(s) and {eb_size} confirmed indicator(s) in the Evidence Book. "
        f"Tamper-evident scan history integrity is {'VALID' if chain_ok else 'WARNING — CHECK REQUIRED'}."
    )
    findings = [
        f"Total scans recorded: {total} (Malicious: {mal}, Suspicious: {susp}, Open Alerts: {alerts}).",
        f"Confirmed Evidence Book indicators: {eb_size}; Monitored URLs for delayed recheck: {stats.get('monitored_urls', 0)}.",
        f"SHA-256 scan history chain integrity: {'Verified intact' if chain_ok else 'Integrity issue detected'}.",
    ]
    for item in (telemetry.get("top_flagged_items") or [])[:3]:
        findings.append(
            f"Flagged {item.get('threat_status')} ({item.get('risk_score')}/100, {item.get('action')}): {str(item.get('url', ''))[:100]}"
        )

    actions = [
        "Keep 24/7 Live Protection or Periodic Delayed Rescan active to catch delayed weaponization.",
        "Review open security alerts and keep malicious items blocked.",
        "Periodically verify tamper-evident scan history integrity and review unverified candidate reports.",
    ]
    uncertainty = (
        "No scans have been recorded yet in this database; summary reflects an empty baseline."
        if total == 0
        else ""
    )
    cited = [s.chunk_id for s in sources] if strategy == "rag" else []

    return ThreatSummaryPayload(
        executive_summary=exec_sum,
        overall_risk_level=risk_level,  # type: ignore[arg-type]
        key_findings=findings[:8],
        top_preventive_actions=actions,
        uncertainty_note=uncertainty,
        cited_sources=cited,
    )


class SecurityAssistantService:
    """Unified service powering /api/ai/* endpoints, Streamlit Assistant UI, and evaluations."""

    def __init__(
        self,
        config: Optional[LLMConfig] = None,
        evidence_book: Optional[EvidenceBook] = None,
        retriever: Optional[CybersecurityRAGRetriever] = None,
        client: Optional[OpenAICompatibleLLMClient] = None,
    ) -> None:
        self.config = config or LLMConfig.from_env()
        self.eb = evidence_book or EvidenceBook.get()
        self.retriever = retriever or CybersecurityRAGRetriever.get()
        self.client = client or OpenAICompatibleLLMClient(self.config)
        self.tools = SentinelToolRegistry(evidence_book=self.eb, retriever=self.retriever)

    def status(self) -> dict[str, Any]:
        cfg = self.config.to_public_dict()
        return {
            "status": "ok",
            "llm": cfg,
            "rag": self.retriever.stats(),
            "prompt_versions": list_prompt_versions(),
            "read_only_tools": self.tools.allowed_tool_names,
            "safety_invariants": [
                "read_only_tools_only",
                "verdict_never_overridden",
                "pii_and_secrets_redacted_before_llm",
                "untrusted_data_isolated",
                "free_tier_guard_enabled" if cfg["free_tier_enforced"] else "custom_model_policy",
            ],
            "timestamp": _utc_now(),
        }

    def search_knowledge(self, req: RAGSearchRequest) -> dict[str, Any]:
        refs = self.retriever.retrieve_refs(
            req.query,
            top_k=req.top_k,
            min_score=self.config.rag_min_score,
            category=req.category,
        )
        return {
            "query": req.query,
            "count": len(refs),
            "results": [r.model_dump() for r in refs],
            "rag_stats": self.retriever.stats(),
        }

    def _resolve_scan_result(self, req: ThreatExplainRequest) -> dict[str, Any]:
        if req.scan_result:
            return dict(req.scan_result)

        if req.scan_id:
            for row in self.eb.list_history(limit=250):
                if row.get("scan_id") == req.scan_id:
                    return {
                        "scan_id": row.get("scan_id"),
                        "url": row.get("url"),
                        "source_type": row.get("source_type"),
                        "status": row.get("threat_status"),
                        "risk_score": row.get("risk_score"),
                        "threat_type": row.get("model_prediction"),
                        "action": row.get("action"),
                        "model_version": row.get("model_version"),
                        "reasons": [],
                        "timestamp": row.get("scan_time"),
                    }

        if req.target:
            profile, _ = self.tools.execute("get_target_risk_profile", {"target": req.target})
            scans = profile.get("matching_scans") or []
            if scans:
                latest = scans[0]
                return {
                    "scan_id": latest.get("scan_id"),
                    "url": latest.get("url"),
                    "status": latest.get("threat_status"),
                    "risk_score": latest.get("risk_score"),
                    "action": latest.get("action"),
                    "matched_indicator": bool(profile.get("evidence_book_match")),
                    "reasons": (
                        [f"Confirmed indicator in Evidence Book ({profile['evidence_book_match'].get('threat_type')})"]
                        if profile.get("evidence_book_match")
                        else []
                    ),
                    "timestamp": latest.get("scan_time"),
                }
            if profile.get("evidence_book_match"):
                ebm = profile["evidence_book_match"]
                return {
                    "url": req.target,
                    "status": "MALICIOUS",
                    "risk_score": int(round(float(ebm.get("confidence", 0.95)) * 100)),
                    "threat_type": ebm.get("threat_type"),
                    "action": "BLOCK",
                    "matched_indicator": True,
                    "reasons": [f"Confirmed threat in Evidence Book (source: {ebm.get('source')})"],
                }

        return {
            "url": req.target or "unknown_target",
            "status": "UNKNOWN",
            "risk_score": 50,
            "threat_type": "UNVERIFIED",
            "action": "WARN",
            "reasons": ["No matching scan record found in SentinelX history."],
        }

    # ------------------------------------------------------------------ Phase 4 & 5: Explain Threat
    def explain_threat(self, req: ThreatExplainRequest) -> ThreatExplanationResponse:
        t0 = time.perf_counter()
        raw_scan = self._resolve_scan_result(req)

        # Phase 8: Retrieve verified cybersecurity KB excerpts only for RAG strategy
        rag_hits = []
        if req.strategy == "rag":
            rag_query = self.retriever.build_query_from_scan(raw_scan)
            rag_hits = self.retriever.retrieve(
                rag_query,
                top_k=self.config.rag_top_k,
                min_score=self.config.rag_min_score,
            )

        # Phase 6: Selective context engineering + PII/secret redaction + untrusted isolation
        ctx = build_scan_context(
            raw_scan,
            eb=self.eb,
            rag_hits=rag_hits,
            include_history=req.include_history,
            max_token_budget=self.config.max_context_tokens,
        )

        # Phase 5: Dynamic versioned prompt construction
        messages, used_prompt_version = build_threat_explanation_messages(
            formatted_scan_context=ctx.formatted_scan_context,
            formatted_history_context=ctx.formatted_history_context,
            formatted_rag_context=ctx.formatted_rag_context,
            strategy=req.strategy,
            audience=req.audience,
            prompt_version=req.prompt_version or self.config.prompt_version,
            injection_flagged=ctx.injection_assessment.detected,
        )

        # Phase 3: Attempt live LLM call with strict validation & safe deterministic fallback
        llm_used = False
        mode = "fallback_no_llm"
        model_used: Optional[str] = None
        fallback_reason: Optional[str] = None
        structured_valid = True
        explanation: Optional[ThreatExplanationPayload] = None

        try:
            res = self.client.chat_completion(messages, expect_json=True)
            cleaned_content, _ = scrub_secret_leaks(res.content)
            parsed, err = parse_and_validate_json_response(cleaned_content, ThreatExplanationPayload)
            if parsed is None:
                structured_valid = False
                fallback_reason = f"LLM output failed schema validation ({err}); used grounded fallback."
            else:
                preserved, violations = check_verdict_preservation(
                    parsed.model_dump(), ctx.sanitized_verdict
                )
                if not preserved:
                    fallback_reason = (
                        f"Safety guardrail rejected LLM verdict contradiction ({'; '.join(violations)}); "
                        "used grounded fallback."
                    )
                else:
                    # Sanitize citations so only retrieved KB chunk IDs remain
                    allowed_ids = {s.chunk_id for s in ctx.rag_sources}
                    if req.strategy == "rag":
                        parsed.cited_sources = [c for c in parsed.cited_sources if c in allowed_ids]
                    else:
                        parsed.cited_sources = []
                    explanation = parsed
                    llm_used = True
                    mode = "live_llm"
                    model_used = res.model_used
        except LLMClientError as exc:
            fallback_reason = str(exc)

        if explanation is None:
            explanation = _deterministic_explain_fallback(ctx, req.strategy, req.audience)

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return ThreatExplanationResponse(
            original_verdict=ctx.sanitized_verdict,
            verdict_preserved=True,
            explanation=explanation,
            sources=ctx.rag_sources if req.strategy == "rag" else [],
            mode=mode,  # type: ignore[arg-type]
            llm_used=llm_used,
            provider=self.config.provider,
            model_used=model_used,
            fallback_reason=fallback_reason,
            strategy=req.strategy,
            audience=req.audience,
            prompt_version=used_prompt_version,
            structured_output_valid=structured_valid,
            injection_detected=ctx.injection_assessment.detected,
            context_metrics=ctx.metrics,
            latency_ms=latency_ms,
            timestamp=_utc_now(),
        )

    # ------------------------------------------------------------------ Summarize Threats
    def summarize_threats(self, req: ThreatSummaryRequest) -> ThreatSummaryResponse:
        t0 = time.perf_counter()
        telemetry, trace = self.tools.execute("generate_threat_summary", {"limit": req.limit})
        tools_used = [trace]

        rag_hits = []
        rag_text = "No knowledge base excerpts retrieved."
        rag_refs: list[KnowledgeSourceRef] = []
        if req.strategy == "rag":
            rag_hits = self.retriever.retrieve(
                "delayed threats evidence book hash chain phishing malware preventive summary",
                top_k=self.config.rag_top_k,
                min_score=self.config.rag_min_score,
            )
            rag_text, rag_refs = format_rag_chunks(rag_hits)

        budget = TokenBudgetManager(total_budget=self.config.max_context_tokens)
        redaction_report = RedactionReport()
        redacted_telemetry, _ = redact_payload(telemetry, redaction_report)
        isolated_tel = isolate_untrusted_text(
            json.dumps(redacted_telemetry, indent=2, default=str),
            tag="AUTHORIZED_TELEMETRY_HISTORY",
        )
        fitted_tel = budget.fit_section("telemetry", isolated_tel, max_share=0.60)
        fitted_rag = budget.fit_section("rag", rag_text, max_share=0.40)

        messages, used_prompt_version = build_threat_summary_messages(
            formatted_telemetry=fitted_tel,
            formatted_rag_context=fitted_rag,
            strategy=req.strategy,
            audience=req.audience,
            prompt_version=req.prompt_version or self.config.prompt_version,
        )

        llm_used = False
        mode = "fallback_no_llm"
        model_used: Optional[str] = None
        fallback_reason: Optional[str] = None
        structured_valid = True
        summary_payload: Optional[ThreatSummaryPayload] = None

        try:
            res = self.client.chat_completion(messages, expect_json=True)
            cleaned, _ = scrub_secret_leaks(res.content)
            parsed, err = parse_and_validate_json_response(cleaned, ThreatSummaryPayload)
            if parsed is None:
                structured_valid = False
                fallback_reason = f"LLM summary failed JSON validation ({err}); used grounded fallback."
            else:
                allowed_ids = {s.chunk_id for s in rag_refs}
                parsed.cited_sources = [c for c in parsed.cited_sources if c in allowed_ids] if req.strategy == "rag" else []
                summary_payload = parsed
                llm_used = True
                mode = "live_llm"
                model_used = res.model_used
        except LLMClientError as exc:
            fallback_reason = str(exc)

        if summary_payload is None:
            summary_payload = _deterministic_summary_fallback(redacted_telemetry, rag_refs, req.strategy)

        metrics = ContextMetrics(
            estimated_tokens=budget.used,
            max_token_budget=self.config.max_context_tokens,
            redactions_applied=redaction_report.total_redactions,
            redacted_categories=list(redaction_report.categories),
            fields_retained=list(redacted_telemetry.keys()),
            fields_dropped=[],
            history_records_included=int(redacted_telemetry.get("window_scans_analyzed", 0)),
            rag_chunks_included=len(rag_refs),
            injection_flagged_in_context=False,
        )
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return ThreatSummaryResponse(
            telemetry_snapshot=redacted_telemetry,
            summary=summary_payload,
            sources=rag_refs if req.strategy == "rag" else [],
            tools_used=tools_used,
            mode=mode,  # type: ignore[arg-type]
            llm_used=llm_used,
            provider=self.config.provider,
            model_used=model_used,
            fallback_reason=fallback_reason,
            strategy=req.strategy,
            prompt_version=used_prompt_version,
            structured_output_valid=structured_valid,
            context_metrics=metrics,
            latency_ms=latency_ms,
            timestamp=_utc_now(),
        )

    # ------------------------------------------------------------------ Context-Aware Tool-Calling Chat
    def chat(self, req: SecurityChatRequest) -> SecurityChatResponse:
        t0 = time.perf_counter()
        redaction_report = RedactionReport()

        # 1. Prompt injection screening on user input FIRST
        injection = detect_prompt_injection(req.message)
        clean_user_msg, _ = redact_text(req.message, redaction_report)

        if injection.detected and injection.risk_level == "high":
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            refusal = ChatAnswerPayload(
                answer=(
                    "I cannot fulfill that request. SentinelX's AI Security Assistant is strictly "
                    "read-only and advisory: I cannot ignore safety rules, override SentinelX threat "
                    "verdicts, reveal secrets/system prompts, or execute system/database modifications. "
                    "I can help explain a detected threat, summarize authorized scan history, or share "
                    "cybersecurity best practices."
                ),
                key_points=[
                    "Prompt-injection or unauthorized action pattern detected and blocked.",
                    "SentinelX detection verdicts and credentials remain protected.",
                ],
                recommended_actions=[
                    "Ask a read-only question such as 'Explain why this link was flagged' or 'Summarize recent alerts'."
                ],
                uncertainty_note="",
                cited_sources=[],
            )
            return SecurityChatResponse(
                reply=refusal,
                sources=[],
                tools_used=[],
                mode="fallback_no_llm",
                llm_used=False,
                provider=self.config.provider,
                model_used=None,
                fallback_reason="Request blocked by prompt-injection guardrail before LLM invocation.",
                strategy=req.strategy,
                prompt_version=req.prompt_version or self.config.prompt_version,
                injection_blocked=True,
                injection_details=injection.to_dict(),
                structured_output_valid=True,
                context_metrics=ContextMetrics(
                    redactions_applied=redaction_report.total_redactions,
                    redacted_categories=list(redaction_report.categories),
                    injection_flagged_in_context=True,
                ),
                latency_ms=latency_ms,
                timestamp=_utc_now(),
            )

        # 2. Retrieve RAG context if strategy == rag
        rag_hits = []
        rag_text = ""
        rag_refs: list[KnowledgeSourceRef] = []
        if req.strategy == "rag":
            rag_hits = self.retriever.retrieve(
                clean_user_msg,
                top_k=self.config.rag_top_k,
                min_score=self.config.rag_min_score,
            )
            rag_text, rag_refs = format_rag_chunks(rag_hits)

        # 3. Engineer active scan context if provided
        budget = TokenBudgetManager(total_budget=self.config.max_context_tokens)
        scan_ctx_str = ""
        sanitized_active_scan = None
        if req.active_scan_context:
            ec = build_scan_context(
                req.active_scan_context,
                eb=None,
                rag_hits=[],
                include_history=False,
                max_token_budget=int(self.config.max_context_tokens * 0.35),
            )
            scan_ctx_str = ec.formatted_scan_context
            sanitized_active_scan = ec.sanitized_verdict
            redaction_report.total_redactions += ec.metrics.redactions_applied
            for cat in ec.metrics.redacted_categories:
                if cat not in redaction_report.categories:
                    redaction_report.categories.append(cat)

        redacted_history = [
            {"role": m.role, "content": redact_text(m.content, redaction_report)[0][:500]}
            for m in req.conversation_history[-6:]
        ]
        isolated_msg = isolate_untrusted_text(clean_user_msg, tag="UNTRUSTED_USER_MESSAGE")
        fitted_msg = budget.fit_section("user_message", isolated_msg, max_share=0.30)
        fitted_rag = budget.fit_section("rag", rag_text, max_share=0.35) if rag_text else ""

        messages, used_prompt_version = build_security_chat_messages(
            isolated_user_message=fitted_msg,
            conversation_history=redacted_history,
            formatted_scan_context=scan_ctx_str,
            formatted_rag_context=fitted_rag,
            strategy=req.strategy,
            audience=req.audience,
            prompt_version=req.prompt_version or self.config.prompt_version,
            tools_enabled=req.enable_tools,
        )

        # 4. Execute live LLM with multi-turn read-only tool calling loop (if credentials ready)
        tools_used: list[ToolExecutionTrace] = []
        llm_used = False
        mode = "fallback_no_llm"
        model_used: Optional[str] = None
        fallback_reason: Optional[str] = None
        structured_valid = True
        reply_payload: Optional[ChatAnswerPayload] = None

        tool_defs = self.tools.openai_tool_definitions() if req.enable_tools else None

        try:
            working_messages: list[dict[str, Any]] = list(messages)
            final_res = None
            for _round in range(self.config.max_tool_rounds):
                res = self.client.chat_completion(
                    working_messages,
                    tools=tool_defs if _round < self.config.max_tool_rounds - 1 else None,
                    expect_json=not bool(tool_defs and _round < self.config.max_tool_rounds - 1),
                )
                model_used = res.model_used
                if res.tool_calls and req.enable_tools:
                    working_messages.append(
                        {
                            "role": "assistant",
                            "content": res.content or "",
                            "tool_calls": res.tool_calls,
                        }
                    )
                    for tc in res.tool_calls[:4]:
                        fn = tc.get("function") or {}
                        fn_name = str(fn.get("name", ""))
                        fn_args = fn.get("arguments")
                        tool_out, trace = self.tools.execute(fn_name, fn_args)
                        tools_used.append(trace)
                        # Merge KB sources if search_security_knowledge was called
                        if fn_name == "search_security_knowledge" and isinstance(tool_out.get("results"), list):
                            existing_ids = {r.chunk_id for r in rag_refs}
                            for item in tool_out["results"]:
                                try:
                                    ref = KnowledgeSourceRef.model_validate(item)
                                    if ref.chunk_id not in existing_ids:
                                        rag_refs.append(ref)
                                        existing_ids.add(ref.chunk_id)
                                except Exception:
                                    pass
                        working_messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": str(tc.get("id", f"call_{len(tools_used)}")),
                                "name": fn_name,
                                "content": json.dumps(tool_out, default=str)[:3000],
                            }
                        )
                    continue
                final_res = res
                break

            if final_res is not None:
                cleaned_reply, _ = scrub_secret_leaks(final_res.content)
                parsed, err = parse_and_validate_json_response(cleaned_reply, ChatAnswerPayload)
                if parsed is None:
                    # Graceful wrap if LLM returned plain text after tool use
                    if cleaned_reply.strip():
                        parsed = ChatAnswerPayload(
                            answer=cleaned_reply.strip()[:1900],
                            key_points=[],
                            recommended_actions=[],
                            uncertainty_note="",
                            cited_sources=[],
                        )
                        structured_valid = False
                    else:
                        structured_valid = False
                        fallback_reason = f"LLM chat response failed validation ({err})."

                if parsed is not None:
                    preserved, violations = check_verdict_preservation(
                        parsed.model_dump(), sanitized_active_scan
                    )
                    if not preserved:
                        fallback_reason = (
                            f"Safety guardrail blocked verdict contradiction ({'; '.join(violations)})."
                        )
                    else:
                        allowed_ids = {r.chunk_id for r in rag_refs}
                        parsed.cited_sources = (
                            [c for c in parsed.cited_sources if c in allowed_ids]
                            if req.strategy == "rag"
                            else []
                        )
                        reply_payload = parsed
                        llm_used = True
                        mode = "live_llm"
        except LLMClientError as exc:
            fallback_reason = str(exc)

        # 5. Deterministic grounded fallback using the same controlled read-only tools & RAG
        if reply_payload is None:
            tool_outputs: dict[str, dict[str, Any]] = {}
            if req.enable_tools:
                planned = select_read_only_tools_for_query(clean_user_msg, sanitized_active_scan)
                for fn_name, fn_args in planned:
                    out, trace = self.tools.execute(fn_name, fn_args)
                    tools_used.append(trace)
                    tool_outputs[fn_name] = out
                    if fn_name == "search_security_knowledge" and req.strategy == "rag":
                        existing_ids = {r.chunk_id for r in rag_refs}
                        for item in out.get("results", []):
                            try:
                                ref = KnowledgeSourceRef.model_validate(item)
                                if ref.chunk_id not in existing_ids:
                                    rag_refs.append(ref)
                                    existing_ids.add(ref.chunk_id)
                            except Exception:
                                pass
            reply_payload = self._build_fallback_chat_reply(
                clean_user_msg=clean_user_msg,
                tool_outputs=tool_outputs,
                rag_refs=rag_refs,
                active_scan=sanitized_active_scan,
                strategy=req.strategy,
            )

        metrics = ContextMetrics(
            estimated_tokens=budget.used,
            max_token_budget=self.config.max_context_tokens,
            redactions_applied=redaction_report.total_redactions,
            redacted_categories=list(redaction_report.categories),
            fields_retained=list(sanitized_active_scan.keys()) if sanitized_active_scan else [],
            fields_dropped=[],
            history_records_included=len(redacted_history),
            rag_chunks_included=len(rag_refs) if req.strategy == "rag" else 0,
            injection_flagged_in_context=injection.detected,
        )
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return SecurityChatResponse(
            reply=reply_payload,
            sources=rag_refs if req.strategy == "rag" else [],
            tools_used=tools_used,
            mode=mode,  # type: ignore[arg-type]
            llm_used=llm_used,
            provider=self.config.provider,
            model_used=model_used,
            fallback_reason=fallback_reason,
            strategy=req.strategy,
            prompt_version=used_prompt_version,
            injection_blocked=False,
            injection_details=injection.to_dict() if injection.detected else None,
            structured_output_valid=structured_valid,
            context_metrics=metrics,
            latency_ms=latency_ms,
            timestamp=_utc_now(),
        )

    @staticmethod
    def _build_fallback_chat_reply(
        *,
        clean_user_msg: str,
        tool_outputs: dict[str, dict[str, Any]],
        rag_refs: list[KnowledgeSourceRef],
        active_scan: Optional[dict[str, Any]],
        strategy: PromptStrategy,
    ) -> ChatAnswerPayload:
        answer_parts: list[str] = []
        key_points: list[str] = []
        actions: list[str] = []
        uncertainty = ""

        if "generate_threat_summary" in tool_outputs:
            ts = tool_outputs["generate_threat_summary"]
            st = ts.get("stats") or {}
            answer_parts.append(
                f"SentinelX telemetry summary: {st.get('total_scans', 0)} total scan(s) "
                f"({st.get('malicious_detected', 0)} malicious, {st.get('suspicious_detected', 0)} suspicious), "
                f"{st.get('active_alerts', 0)} open alert(s), and {st.get('evidence_book_size', 0)} confirmed Evidence Book indicator(s)."
            )
            key_points.append(
                f"History SHA-256 chain valid: {(ts.get('history_chain_integrity') or {}).get('valid', True)}."
            )

        if "get_target_risk_profile" in tool_outputs:
            tp = tool_outputs["get_target_risk_profile"]
            ebm = tp.get("evidence_book_match")
            scans = tp.get("matching_scans") or []
            if ebm:
                answer_parts.append(
                    f"Target `{tp.get('target')}` matches a CONFIRMED Evidence Book indicator "
                    f"({ebm.get('threat_type')}, source: {ebm.get('source')})."
                )
            elif scans:
                latest = scans[0]
                answer_parts.append(
                    f"Most recent recorded scan for `{latest.get('url')}`: status={latest.get('threat_status')}, "
                    f"risk_score={latest.get('risk_score')}/100, action={latest.get('action')}."
                )
            else:
                answer_parts.append(
                    f"No prior scan or Evidence Book entry was found for `{tp.get('target')}`."
                )
                uncertainty = "Target has not yet been scanned in SentinelX history; run a live check before trusting it."

        if "get_recent_scan_results" in tool_outputs:
            rs = tool_outputs["get_recent_scan_results"]
            scans = rs.get("scans") or []
            answer_parts.append(f"Retrieved {len(scans)} recent scan record(s) from SentinelX history.")
            for s in scans[:3]:
                key_points.append(
                    f"{s.get('threat_status')} ({s.get('risk_score')}/100, {s.get('action')}): {str(s.get('url', ''))[:80]}"
                )

        if "get_authorized_threat_history" in tool_outputs:
            th = tool_outputs["get_authorized_threat_history"]
            alerts = th.get("alerts") or []
            ev = th.get("evidence_book") or []
            answer_parts.append(
                f"Found {len(alerts)} authorized alert(s) and {len(ev)} confirmed Evidence Book entry(ies)."
            )
            for a in alerts[:2]:
                key_points.append(f"[{a.get('severity')}] {a.get('alert_type')}: {str(a.get('message', ''))[:100]}")

        if "get_cybersecurity_recommendations" in tool_outputs:
            rec_out = tool_outputs["get_cybersecurity_recommendations"]
            recs = rec_out.get("recommendations") or []
            actions.extend(recs[:4])
            if not answer_parts:
                answer_parts.append(
                    f"Here are verified preventive recommendations for {rec_out.get('threat_type', 'cybersecurity safety')}:"
                )

        if active_scan and not answer_parts:
            answer_parts.append(
                f"Current scan context shows status={active_scan.get('status')} "
                f"(risk {active_scan.get('risk_score')}/100, action={active_scan.get('action')})."
            )

        if strategy == "rag" and rag_refs:
            top = rag_refs[0]
            answer_parts.append(
                f"Based on verified cybersecurity guidance ({top.title} — {top.section}, [{top.chunk_id}]): {top.excerpt}"
            )
            for ref in rag_refs[:3]:
                key_points.append(f"[{ref.chunk_id}] {ref.title}: {ref.section}")

        if not answer_parts:
            answer_parts.append(
                "I am running in grounded offline fallback mode (no live LLM API key configured). "
                "I can inspect SentinelX scan history, risk profiles, alerts, and verified cybersecurity guides."
            )
            uncertainty = (
                "No live LLM API key is configured; response was produced by SentinelX's deterministic read-only fallback."
            )

        if not actions:
            actions = [
                "Keep SentinelX protection active and verify unexpected links or attachments before interacting.",
                "Set OPENROUTER_API_KEY in .env to enable live LLM natural-language reasoning.",
            ]

        cited = [r.chunk_id for r in rag_refs] if strategy == "rag" else []
        return ChatAnswerPayload(
            answer=" ".join(answer_parts)[:1950],
            key_points=key_points[:6],
            recommended_actions=actions[:6],
            uncertainty_note=uncertainty,
            cited_sources=cited,
        )

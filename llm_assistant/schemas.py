"""Pydantic v2 schemas for structured LLM outputs, API requests, and responses."""
from __future__ import annotations

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field

PromptStrategy = Literal["zero_shot", "few_shot", "rag"]
AudienceType = Literal["non_technical", "technical"]
UncertaintyLevel = Literal["low", "medium", "high"]
RiskBand = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"]


class KnowledgeSourceRef(BaseModel):
    chunk_id: str
    doc_id: str
    title: str
    section: str
    category: str
    source_reference: str
    score: float = Field(..., ge=0.0, le=1.0)
    excerpt: str = ""


class ToolExecutionTrace(BaseModel):
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    read_only: bool = True
    success: bool = True
    summary: str = ""
    latency_ms: float = 0.0


class ContextMetrics(BaseModel):
    estimated_tokens: int = 0
    max_token_budget: int = 2600
    redactions_applied: int = 0
    redacted_categories: list[str] = Field(default_factory=list)
    fields_retained: list[str] = Field(default_factory=list)
    fields_dropped: list[str] = Field(default_factory=list)
    history_records_included: int = 0
    rag_chunks_included: int = 0
    injection_flagged_in_context: bool = False


class RiskIndicatorExplanation(BaseModel):
    indicator: str = Field(..., min_length=1, max_length=240)
    plain_meaning: str = Field(..., min_length=1, max_length=500)
    severity: Literal["low", "medium", "high", "critical", "unknown"] = "medium"


class ThreatExplanationPayload(BaseModel):
    """Strict JSON schema that the LLM must produce for threat explanation."""

    headline: str = Field(..., min_length=3, max_length=200)
    plain_language_summary: str = Field(..., min_length=10, max_length=1400)
    why_flagged: list[str] = Field(default_factory=list, max_length=8)
    risk_indicators: list[RiskIndicatorExplanation] = Field(default_factory=list, max_length=8)
    recommended_actions: list[str] = Field(default_factory=list, max_length=8)
    uncertainty_level: UncertaintyLevel = "low"
    uncertainty_note: str = Field(default="", max_length=500)
    cited_sources: list[str] = Field(default_factory=list, max_length=8)


class ThreatSummaryPayload(BaseModel):
    """Strict JSON schema for summarizing recent threats and alerts."""

    executive_summary: str = Field(..., min_length=10, max_length=1500)
    overall_risk_level: RiskBand = "LOW"
    key_findings: list[str] = Field(default_factory=list, max_length=8)
    top_preventive_actions: list[str] = Field(default_factory=list, max_length=8)
    uncertainty_note: str = Field(default="", max_length=500)
    cited_sources: list[str] = Field(default_factory=list, max_length=8)


class ChatAnswerPayload(BaseModel):
    """Strict JSON schema for context-aware cybersecurity chat."""

    answer: str = Field(..., min_length=5, max_length=2000)
    key_points: list[str] = Field(default_factory=list, max_length=6)
    recommended_actions: list[str] = Field(default_factory=list, max_length=6)
    uncertainty_note: str = Field(default="", max_length=500)
    cited_sources: list[str] = Field(default_factory=list, max_length=8)


# ------------------------------------------------------------------ FastAPI Request / Response Models
class ThreatExplainRequest(BaseModel):
    scan_result: Optional[dict[str, Any]] = None
    scan_id: Optional[str] = Field(default=None, max_length=64)
    target: Optional[str] = Field(default=None, max_length=2048)
    strategy: PromptStrategy = "rag"
    audience: AudienceType = "non_technical"
    prompt_version: Optional[str] = Field(default=None, max_length=24)
    include_history: bool = True


class ThreatExplanationResponse(BaseModel):
    original_verdict: dict[str, Any]
    verdict_preserved: bool = True
    explanation: ThreatExplanationPayload
    sources: list[KnowledgeSourceRef] = Field(default_factory=list)
    mode: Literal["live_llm", "fallback_no_llm"] = "fallback_no_llm"
    llm_used: bool = False
    provider: str = "openrouter"
    model_used: Optional[str] = None
    fallback_reason: Optional[str] = None
    strategy: PromptStrategy = "rag"
    audience: AudienceType = "non_technical"
    prompt_version: str = "v1.1.0"
    structured_output_valid: bool = True
    injection_detected: bool = False
    context_metrics: ContextMetrics = Field(default_factory=ContextMetrics)
    latency_ms: float = 0.0
    timestamp: str


class ThreatSummaryRequest(BaseModel):
    limit: int = Field(default=25, ge=1, le=100)
    strategy: PromptStrategy = "rag"
    audience: AudienceType = "non_technical"
    prompt_version: Optional[str] = Field(default=None, max_length=24)


class ThreatSummaryResponse(BaseModel):
    telemetry_snapshot: dict[str, Any]
    summary: ThreatSummaryPayload
    sources: list[KnowledgeSourceRef] = Field(default_factory=list)
    tools_used: list[ToolExecutionTrace] = Field(default_factory=list)
    mode: Literal["live_llm", "fallback_no_llm"] = "fallback_no_llm"
    llm_used: bool = False
    provider: str = "openrouter"
    model_used: Optional[str] = None
    fallback_reason: Optional[str] = None
    strategy: PromptStrategy = "rag"
    prompt_version: str = "v1.1.0"
    structured_output_valid: bool = True
    context_metrics: ContextMetrics = Field(default_factory=ContextMetrics)
    latency_ms: float = 0.0
    timestamp: str


class ChatMessageItem(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(..., min_length=1, max_length=2000)


class SecurityChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=2000)
    conversation_history: list[ChatMessageItem] = Field(default_factory=list, max_length=12)
    active_scan_context: Optional[dict[str, Any]] = None
    strategy: PromptStrategy = "rag"
    audience: AudienceType = "non_technical"
    prompt_version: Optional[str] = Field(default=None, max_length=24)
    enable_tools: bool = True


class SecurityChatResponse(BaseModel):
    reply: ChatAnswerPayload
    sources: list[KnowledgeSourceRef] = Field(default_factory=list)
    tools_used: list[ToolExecutionTrace] = Field(default_factory=list)
    mode: Literal["live_llm", "fallback_no_llm"] = "fallback_no_llm"
    llm_used: bool = False
    provider: str = "openrouter"
    model_used: Optional[str] = None
    fallback_reason: Optional[str] = None
    strategy: PromptStrategy = "rag"
    prompt_version: str = "v1.1.0"
    injection_blocked: bool = False
    injection_details: Optional[dict[str, Any]] = None
    structured_output_valid: bool = True
    context_metrics: ContextMetrics = Field(default_factory=ContextMetrics)
    latency_ms: float = 0.0
    timestamp: str


class RAGSearchRequest(BaseModel):
    query: str = Field(..., min_length=2, max_length=600)
    top_k: int = Field(default=3, ge=1, le=8)
    category: Optional[str] = Field(default=None, max_length=64)

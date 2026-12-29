"""FastAPI router exposing SentinelX AI Security Assistant endpoints (`/api/ai/*`).

Strictly additive & read-only: never modifies detection verdicts, Evidence Book
records, user accounts, or existing `/api/*` endpoints.
"""
from __future__ import annotations

from fastapi import APIRouter

from llm_assistant.schemas import (
    RAGSearchRequest,
    SecurityChatRequest,
    SecurityChatResponse,
    ThreatExplainRequest,
    ThreatExplanationResponse,
    ThreatSummaryRequest,
    ThreatSummaryResponse,
)
from llm_assistant.service import SecurityAssistantService

router = APIRouter(prefix="/api/ai", tags=["AI Security Assistant"])


def _get_service() -> SecurityAssistantService:
    return SecurityAssistantService()


@router.get("/status")
def api_ai_status():
    """Return LLM configuration (redacted), RAG KB stats, prompt versions, and read-only tools."""
    return _get_service().status()


@router.get("/tools")
def api_ai_tools():
    """List controlled read-only LLM tools and their JSON schemas."""
    svc = _get_service()
    return {
        "read_only": True,
        "count": len(svc.tools.allowed_tool_names),
        "tools": svc.tools.list_tools_metadata(),
    }


@router.post("/rag/search")
def api_ai_rag_search(req: RAGSearchRequest):
    """Search the verified local cybersecurity knowledge base and return cited chunks."""
    return _get_service().search_knowledge(req)


@router.post("/explain", response_model=ThreatExplanationResponse)
def api_ai_explain_threat(req: ThreatExplainRequest):
    """Explain why a URL, document, QR, APK, or alert was flagged (never overrides verdict)."""
    return _get_service().explain_threat(req)


@router.post("/summary", response_model=ThreatSummaryResponse)
def api_ai_threat_summary(req: ThreatSummaryRequest):
    """Generate a grounded summary of recent SentinelX detections, alerts, and Evidence Book status."""
    return _get_service().summarize_threats(req)


@router.post("/chat", response_model=SecurityChatResponse)
def api_ai_chat(req: SecurityChatRequest):
    """Context-aware cybersecurity assistant with controlled read-only tool calling and RAG."""
    return _get_service().chat(req)

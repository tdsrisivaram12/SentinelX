"""Configuration for the SentinelX LLM Security Assistant.

Supports OpenRouter (default, verified free-tier auto-router `openrouter/free` and
`:free` models) as well as any OpenAI-compatible provider (Groq, Ollama, OpenAI,
Gemini OpenAI-compatible endpoint).

Paid services are NEVER enabled automatically: when using OpenRouter, non-free
models are blocked unless the user explicitly sets `LLM_ALLOW_PAID_MODELS=true`.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - optional fallback if python-dotenv absent
    load_dotenv = None

PROJECT_ROOT = Path(__file__).resolve().parent.parent
_ENV_LOADED = False

PROVIDER_BASE_URLS: dict[str, str] = {
    "openrouter": "https://openrouter.ai/api/v1",
    "openai_compatible": "https://api.openai.com/v1",
    "groq": "https://api.groq.com/openai/v1",
    "ollama": "http://127.0.0.1:11434/v1",
    "gemini_compatible": "https://generativelanguage.googleapis.com/v1beta/openai",
}

DEFAULT_FREE_OPENROUTER_MODEL = "openrouter/free"
DEFAULT_FREE_FALLBACK_MODELS: tuple[str, ...] = (
    "meta-llama/llama-3.3-70b-instruct:free",
    "mistralai/mistral-small-3.1-24b-instruct:free",
    "google/gemma-3-12b-it:free",
)


def load_project_env() -> None:
    """Load `.env` from the enhanced project root once (never overrides real OS env vars)."""
    global _ENV_LOADED
    if _ENV_LOADED:
        return
    if load_dotenv is not None:
        env_path = PROJECT_ROOT / ".env"
        if env_path.is_file():
            load_dotenv(dotenv_path=env_path, override=False)
    _ENV_LOADED = True


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_csv(value: str | None, default: tuple[str, ...]) -> list[str]:
    if not value or not value.strip():
        return list(default)
    return [item.strip() for item in value.split(",") if item.strip()]


def is_openrouter_free_model(model_name: str) -> bool:
    """Return True if the OpenRouter model identifier is guaranteed $0 free tier."""
    m = (model_name or "").strip().lower()
    return m == "openrouter/free" or m.endswith(":free")


@dataclass(frozen=True)
class LLMConfig:
    provider: str = "openrouter"
    api_base_url: str = PROVIDER_BASE_URLS["openrouter"]
    api_key: str = ""
    model: str = DEFAULT_FREE_OPENROUTER_MODEL
    fallback_models: list[str] = field(default_factory=lambda: list(DEFAULT_FREE_FALLBACK_MODELS))
    allow_paid_models: bool = False
    enabled: bool = True
    temperature: float = 0.2
    max_tokens: int = 750
    timeout_seconds: float = 25.0
    max_retries: int = 2
    max_context_tokens: int = 2600
    max_tool_rounds: int = 3
    prompt_version: str = "v1.1.0"
    app_url: str = "http://127.0.0.1:8501"
    app_title: str = "SentinelX-LLM-Enhanced"
    rag_top_k: int = 3
    rag_min_score: float = 0.10

    @classmethod
    def from_env(cls) -> "LLMConfig":
        load_project_env()
        provider = os.getenv("LLM_PROVIDER", "openrouter").strip().lower()
        if provider not in PROVIDER_BASE_URLS:
            provider = "openrouter"

        base_url = os.getenv("LLM_API_BASE_URL", "").strip() or PROVIDER_BASE_URLS[provider]
        base_url = base_url.rstrip("/")

        # Resolve provider-appropriate credential without ever logging or returning it
        if provider == "openrouter":
            api_key = os.getenv("OPENROUTER_API_KEY", "").strip() or os.getenv("LLM_API_KEY", "").strip()
        elif provider == "groq":
            api_key = os.getenv("GROQ_API_KEY", "").strip() or os.getenv("LLM_API_KEY", "").strip()
        elif provider == "gemini_compatible":
            api_key = os.getenv("GEMINI_API_KEY", "").strip() or os.getenv("LLM_API_KEY", "").strip()
        elif provider == "ollama":
            api_key = os.getenv("OLLAMA_API_KEY", "").strip() or "ollama-local"
        else:
            api_key = os.getenv("LLM_API_KEY", "").strip() or os.getenv("OPENAI_API_KEY", "").strip()

        default_model = (
            DEFAULT_FREE_OPENROUTER_MODEL
            if provider == "openrouter"
            else ("llama3.2" if provider == "ollama" else "llama-3.3-70b-versatile")
        )
        model = os.getenv("LLM_MODEL", "").strip() or default_model
        fallback_models = _parse_csv(
            os.getenv("LLM_FALLBACK_MODELS"),
            DEFAULT_FREE_FALLBACK_MODELS if provider == "openrouter" else (),
        )
        allow_paid = _parse_bool(os.getenv("LLM_ALLOW_PAID_MODELS"), default=False)
        enabled = _parse_bool(os.getenv("LLM_ENABLED"), default=True)

        return cls(
            provider=provider,
            api_base_url=base_url,
            api_key=api_key,
            model=model,
            fallback_models=fallback_models,
            allow_paid_models=allow_paid,
            enabled=enabled,
            temperature=max(0.0, min(1.0, float(os.getenv("LLM_TEMPERATURE", "0.2")))),
            max_tokens=max(128, min(2048, int(os.getenv("LLM_MAX_TOKENS", "750")))),
            timeout_seconds=max(3.0, min(120.0, float(os.getenv("LLM_TIMEOUT_SECONDS", "25.0")))),
            max_retries=max(0, min(4, int(os.getenv("LLM_MAX_RETRIES", "2")))),
            max_context_tokens=max(800, min(8000, int(os.getenv("LLM_MAX_CONTEXT_TOKENS", "2600")))),
            max_tool_rounds=max(1, min(5, int(os.getenv("LLM_MAX_TOOL_ROUNDS", "3")))),
            prompt_version=os.getenv("LLM_PROMPT_VERSION", "v1.1.0").strip() or "v1.1.0",
            app_url=os.getenv("OPENROUTER_APP_URL", "http://127.0.0.1:8501").strip(),
            app_title=os.getenv("OPENROUTER_APP_TITLE", "SentinelX-LLM-Enhanced").strip(),
            rag_top_k=max(1, min(8, int(os.getenv("RAG_TOP_K", "3")))),
            rag_min_score=max(0.0, min(1.0, float(os.getenv("RAG_MIN_SCORE", "0.10")))),
        )

    @property
    def credentials_configured(self) -> bool:
        if self.provider == "ollama":
            return True
        return bool(self.api_key and not self.api_key.lower().startswith("your_"))

    @property
    def is_live_ready(self) -> bool:
        return self.enabled and self.credentials_configured and self.model_policy_ok

    @property
    def model_policy_ok(self) -> bool:
        if self.provider != "openrouter" or self.allow_paid_models:
            return True
        return is_openrouter_free_model(self.model)

    def candidate_models(self) -> list[str]:
        """Ordered deduplicated list of permitted models (enforcing free-tier guard)."""
        raw = [self.model, *self.fallback_models]
        seen: set[str] = set()
        allowed: list[str] = []
        for m in raw:
            if not m or m in seen:
                continue
            if self.provider == "openrouter" and not self.allow_paid_models and not is_openrouter_free_model(m):
                continue
            seen.add(m)
            allowed.append(m)
        if not allowed and self.provider == "openrouter":
            allowed.append(DEFAULT_FREE_OPENROUTER_MODEL)
        return allowed

    def to_public_dict(self) -> dict[str, Any]:
        """Safe status representation that NEVER exposes credentials or secret material."""
        return {
            "provider": self.provider,
            "api_base_url": self.api_base_url,
            "model": self.model,
            "fallback_models": self.candidate_models()[1:],
            "free_tier_enforced": self.provider == "openrouter" and not self.allow_paid_models,
            "allow_paid_models": self.allow_paid_models,
            "enabled": self.enabled,
            "credentials_configured": self.credentials_configured,
            "live_llm_ready": self.is_live_ready,
            "prompt_version": self.prompt_version,
            "timeout_seconds": self.timeout_seconds,
            "max_context_tokens": self.max_context_tokens,
            "rag_top_k": self.rag_top_k,
        }

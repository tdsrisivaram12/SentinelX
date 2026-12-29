"""Lightweight, configurable LLM client (OpenRouter free tier + OpenAI-compatible providers).

Uses `httpx` (already a dependency of SentinelX) instead of heavy LLM frameworks.
Features:
  - Verified free-tier OpenRouter defaults (`openrouter/free` + `:free` fallback pool)
  - Paid-model safety guard (`allow_paid_models=False` by default)
  - Tool-calling (`tools`, `tool_choice="auto"`) and structured JSON mode
  - Strict timeout management, exponential backoff retries, and clean error reporting
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Optional

import httpx

from .config import LLMConfig


class LLMClientError(RuntimeError):
    """Raised when the remote LLM cannot be invoked (missing key, policy block, timeout, HTTP error)."""


@dataclass
class LLMCallResult:
    content: str = ""
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    model_used: str = ""
    provider: str = ""
    latency_ms: float = 0.0
    usage: dict[str, Any] = field(default_factory=dict)
    raw_finish_reason: str = ""


class OpenAICompatibleLLMClient:
    """Thin, resilient HTTP client for OpenRouter and OpenAI-compatible chat completion APIs."""

    def __init__(self, config: Optional[LLMConfig] = None) -> None:
        self.config = config or LLMConfig.from_env()

    def _build_headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"
        if self.config.provider == "openrouter":
            headers["HTTP-Referer"] = self.config.app_url
            headers["X-Title"] = self.config.app_title
        return headers

    def chat_completion(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: Optional[list[dict[str, Any]]] = None,
        expect_json: bool = True,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
    ) -> LLMCallResult:
        if not self.config.enabled:
            raise LLMClientError("LLM integration is disabled (LLM_ENABLED=false).")
        if not self.config.credentials_configured:
            raise LLMClientError(
                f"No API credentials configured for provider '{self.config.provider}'. "
                "Set OPENROUTER_API_KEY in .env to enable live LLM responses."
            )
        if not self.config.model_policy_ok:
            raise LLMClientError(
                f"Model '{self.config.model}' is blocked because LLM_ALLOW_PAID_MODELS=false. "
                "Use 'openrouter/free', a ':free' model, or explicitly enable LLM_ALLOW_PAID_MODELS=true."
            )

        endpoint = f"{self.config.api_base_url}/chat/completions"
        headers = self._build_headers()
        timeout = httpx.Timeout(
            connect=5.0,
            read=self.config.timeout_seconds,
            write=10.0,
            pool=5.0,
        )
        candidates = self.config.candidate_models()
        last_error = "No candidate LLM models available."

        start_total = time.perf_counter()
        with httpx.Client(timeout=timeout) as client:
            for model_name in candidates:
                use_response_format = expect_json and not tools
                for attempt in range(self.config.max_retries + 1):
                    payload: dict[str, Any] = {
                        "model": model_name,
                        "messages": messages,
                        "temperature": self.config.temperature if temperature is None else temperature,
                        "max_tokens": self.config.max_tokens if max_tokens is None else max_tokens,
                    }
                    if tools:
                        payload["tools"] = tools
                        payload["tool_choice"] = "auto"
                    if use_response_format:
                        payload["response_format"] = {"type": "json_object"}

                    try:
                        resp = client.post(endpoint, headers=headers, json=payload)
                    except httpx.TimeoutException:
                        last_error = f"Request timed out after {self.config.timeout_seconds}s on model {model_name}."
                        if attempt < self.config.max_retries:
                            time.sleep(0.5 * (2**attempt))
                            continue
                        break
                    except httpx.RequestError as exc:
                        last_error = f"Network error contacting {self.config.provider}: {type(exc).__name__}"
                        if attempt < self.config.max_retries:
                            time.sleep(0.5 * (2**attempt))
                            continue
                        break

                    if resp.status_code == 200:
                        data = resp.json()
                        choices = data.get("choices") or []
                        if not choices:
                            last_error = f"Empty choices returned by {model_name}."
                            break
                        choice = choices[0]
                        msg = choice.get("message") or {}
                        content = msg.get("content") or ""
                        if isinstance(content, list):
                            content = "".join(
                                str(part.get("text", ""))
                                for part in content
                                if isinstance(part, dict)
                            )
                        tool_calls = msg.get("tool_calls") or []
                        latency_ms = round((time.perf_counter() - start_total) * 1000.0, 2)
                        return LLMCallResult(
                            content=str(content),
                            tool_calls=list(tool_calls),
                            model_used=str(data.get("model") or model_name),
                            provider=self.config.provider,
                            latency_ms=latency_ms,
                            usage=dict(data.get("usage") or {}),
                            raw_finish_reason=str(choice.get("finish_reason") or ""),
                        )

                    # Some free-tier endpoints reject `response_format` or `tools`; retry gracefully without response_format
                    if resp.status_code == 400 and use_response_format:
                        use_response_format = False
                        continue

                    if resp.status_code in {401, 403}:
                        raise LLMClientError(
                            f"Authentication failed ({resp.status_code}) with provider '{self.config.provider}'."
                        )

                    if resp.status_code == 402:
                        last_error = f"Provider rejected model '{model_name}' (HTTP 402 payment required)."
                        break

                    if resp.status_code in {429, 500, 502, 503, 504}:
                        last_error = f"Transient HTTP {resp.status_code} from {self.config.provider} ({model_name})."
                        if attempt < self.config.max_retries:
                            time.sleep(0.6 * (2**attempt))
                            continue
                        break

                    # Other client/provider errors -> try next fallback candidate model
                    last_error = f"HTTP {resp.status_code} from {self.config.provider} ({model_name})."
                    break

        raise LLMClientError(last_error)

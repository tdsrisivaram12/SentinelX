"""Sensitive information & PII redaction layer applied BEFORE any external LLM call.

Protects user privacy and credentials by scrubbing:
  - API keys & tokens (OpenRouter, OpenAI, Google, GitHub, AWS, Bearer, JWTs)
  - Sensitive URL query parameters (token, pass, secret, key, otp, session, pin, etc.)
  - Email addresses, phone numbers, and credit-card / national-ID-like digit sequences
  - Local OS user profile paths (e.g. C:\\Users\\<name>\\... -> C:\\Users\\[REDACTED_USER]\\...)
  - Sensitive dictionary keys (password_hash, auth_token, api_key, session_token, etc.)
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_SENSITIVE_QUERY_KEY_RE = re.compile(
    r"(?i)(token|pass|pwd|secret|key|auth|session|sid|otp|code|card|cvv|pin|signature|cookie|credential)"
)
_SENSITIVE_DICT_KEY_RE = re.compile(
    r"(?i)(password|passwd|password_hash|api_key|secret|bearer|auth_token|session_token|access_token|refresh_token|private_key|credit_card|cvv|ssn|aadhaar)"
)

_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("api_key", re.compile(r"\bsk-or-v1-[A-Za-z0-9_\-]{12,}\b"), "[REDACTED_API_KEY]"),
    ("api_key", re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"), "[REDACTED_API_KEY]"),
    ("api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"), "[REDACTED_API_KEY]"),
    ("api_key", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED_TOKEN]"),
    ("api_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*\b"), "Bearer [REDACTED_TOKEN]"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), "[REDACTED_JWT]"),
    ("email", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    (
        "local_user_path",
        re.compile(r"(?i)([A-Za-z]:\\Users\\)([^\\/\s\"']+)"),
        r"\1[REDACTED_USER]",
    ),
    (
        "local_user_path",
        re.compile(r"(/(?:home|Users)/)([^/\s\"']+)"),
        r"\1[REDACTED_USER]",
    ),
    (
        "payment_or_id_number",
        re.compile(r"(?<!\d)(?:\d{4}[\s\-]?){3}\d{4}(?!\d)"),
        "[REDACTED_NUMBER]",
    ),
    (
        "phone_number",
        re.compile(r"(?<!\d)(?:\+\d{1,3}[\s\-]?)?\(?\d{3}\)?[\s\-]\d{3}[\s\-]\d{4}(?!\d)"),
        "[REDACTED_PHONE]",
    ),
)

_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)


@dataclass
class RedactionReport:
    total_redactions: int = 0
    categories: list[str] = field(default_factory=list)

    def record(self, category: str, count: int = 1) -> None:
        if count <= 0:
            return
        self.total_redactions += count
        if category not in self.categories:
            self.categories.append(category)


def _redact_url_query(url: str, report: RedactionReport) -> str:
    try:
        parts = urlsplit(url)
        if not parts.query:
            return url
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        changed = False
        cleaned: list[tuple[str, str]] = []
        for k, v in pairs:
            if _SENSITIVE_QUERY_KEY_RE.search(k) and v != "[REDACTED]":
                cleaned.append((k, "[REDACTED]"))
                changed = True
                report.record("url_sensitive_param", 1)
            else:
                cleaned.append((k, v))
        if not changed:
            return url
        return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(cleaned), ""))
    except Exception:
        return url


def redact_text(text: str, report: RedactionReport | None = None) -> tuple[str, RedactionReport]:
    """Redact credentials, tokens, emails, phone numbers, and local user paths from text."""
    rep = report if report is not None else RedactionReport()
    if not text:
        return text, rep

    # 1. Scrub sensitive query parameters inside embedded URLs first
    def _url_sub(match: re.Match[str]) -> str:
        return _redact_url_query(match.group(0), rep)

    cleaned = _URL_RE.sub(_url_sub, text)

    # 2. Scrub tokens, API keys, JWTs, emails, local paths, card numbers, phone numbers
    for category, pattern, replacement in _PATTERNS:
        cleaned, count = pattern.subn(replacement, cleaned)
        if count:
            rep.record(category, count)

    return cleaned, rep


def redact_payload(obj: Any, report: RedactionReport | None = None) -> tuple[Any, RedactionReport]:
    """Recursively redact a dict/list/string payload prior to external LLM transmission."""
    rep = report if report is not None else RedactionReport()

    if isinstance(obj, str):
        return redact_text(obj, rep)

    if isinstance(obj, list):
        return [redact_payload(item, rep)[0] for item in obj], rep

    if isinstance(obj, tuple):
        return [redact_payload(item, rep)[0] for item in obj], rep

    if isinstance(obj, dict):
        sanitized: dict[str, Any] = {}
        for k, v in obj.items():
            key_str = str(k)
            if _SENSITIVE_DICT_KEY_RE.search(key_str):
                sanitized[key_str] = "[REDACTED_SECRET]"
                rep.record("sensitive_field", 1)
            else:
                sanitized[key_str] = redact_payload(v, rep)[0]
        return sanitized, rep

    return obj, rep

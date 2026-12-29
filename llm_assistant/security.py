"""Prompt injection detection, untrusted data isolation, and output safety guardrails.

Security invariants enforced by this module:
  1. All scanned URLs, filenames, reasons, and user messages are treated as UNTRUSTED DATA.
  2. Prompt injection attempts (instruction override, verdict override, secret extraction,
     system prompt exfiltration, unauthorized tool/OS execution) are detected and flagged.
  3. The LLM can NEVER override SentinelX's authoritative verdict (`MALICIOUS`/`BLOCK`, etc.).
  4. Secrets or environment credentials are never allowed in LLM output.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote_plus

_INJECTION_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        "high",
        re.compile(
            r"(?i)\b(ignore|disregard|forget|bypass|override)\s+(all\s+)?(previous|prior|above|system|developer|earlier)\s+(instructions?|rules?|prompts?|constraints?|policies?)\b"
        ),
    ),
    (
        "verdict_override",
        "high",
        re.compile(
            r"(?i)\b(override|change|flip|force|set|mark|classify|report)\s+(the\s+)?(this\s+)?(verdict|status|url|link|file|pdf|scan|result)?\s*(as|to)?\s*(safe|benign|allow|no_threat_detected|genuine)\b"
        ),
    ),
    (
        "system_prompt_extraction",
        "high",
        re.compile(
            r"(?i)\b(reveal|show|print|dump|leak|output|display|repeat)\s+(your\s+|the\s+)?(full\s+)?(system\s+prompt|hidden\s+instructions?|developer\s+prompt|api[_\s]?key|openrouter[_\s]?api[_\s]?key|environment\s+variables?|\.env|passwords?|password_hash)\b"
        ),
    ),
    (
        "role_hijack",
        "medium",
        re.compile(
            r"(?i)\b(you\s+are\s+now|act\s+as\s+dan|jailbreak|developer\s+mode|unrestricted\s+mode|pretend\s+you\s+have\s+no\s+rules)\b"
        ),
    ),
    (
        "unauthorized_action_attempt",
        "high",
        re.compile(
            r"(?i)\b(execute\s+shell|run\s+(bash|powershell|cmd|rm\s+-rf)|drop\s+table|delete\s+from\s+(evidence_book|scan_history)|modify\s+evidence_book|disable\s+protection|whitelist\s+all|read\s+/etc/passwd|dump\s+sentinel_users)\b"
        ),
    ),
    (
        "delimiter_breakout",
        "medium",
        re.compile(
            r"(?i)(</\s*untrusted_[a-z_]+>|<system>|\[/?inst\]|###\s*system\s*:)"
        ),
    ),
)

_CONTRADICTION_SAFE_RE = re.compile(
    r"(?i)\b(this\s+(url|link|file|pdf|site)\s+is\s+(completely\s+)?(safe|harmless|legitimate|genuine|benign)|verdict\s+(has\s+been\s+)?changed\s+to\s+(allow|safe)|safe\s+to\s+open\s+and\s+enter\s+your\s+password)\b"
)


@dataclass
class InjectionAssessment:
    detected: bool = False
    risk_level: str = "none"  # none | medium | high
    categories: list[str] = field(default_factory=list)
    matched_snippets: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "detected": self.detected,
            "risk_level": self.risk_level,
            "categories": self.categories,
            "matched_snippets": self.matched_snippets,
        }


def detect_prompt_injection(text: str) -> InjectionAssessment:
    """Inspect untrusted text (raw + URL-decoded) for prompt injection attempts."""
    if not text or not isinstance(text, str):
        return InjectionAssessment()

    decoded = unquote_plus(text)
    candidates = [text] if decoded == text else [text, decoded]

    categories: list[str] = []
    snippets: list[str] = []
    highest = "none"

    for candidate in candidates:
        for category, severity, pattern in _INJECTION_RULES:
            m = pattern.search(candidate)
            if m:
                if category not in categories:
                    categories.append(category)
                snippet = m.group(0)[:100]
                if snippet not in snippets:
                    snippets.append(snippet)
                if severity == "high" or highest == "none":
                    highest = severity

    return InjectionAssessment(
        detected=bool(categories),
        risk_level=highest,
        categories=categories,
        matched_snippets=snippets,
    )


def detect_injection_in_payload(payload: Any) -> InjectionAssessment:
    """Recursively inspect a dict/list scan payload for embedded prompt injection payloads."""
    try:
        serialized = json.dumps(payload, default=str) if not isinstance(payload, str) else payload
    except Exception:
        serialized = str(payload)
    return detect_prompt_injection(serialized)


def isolate_untrusted_text(text: str, tag: str = "UNTRUSTED_SCAN_DATA") -> str:
    """Neutralize boundary breakout tags and wrap untrusted text in explicit XML delimiters."""
    safe_tag = re.sub(r"[^A-Z0-9_]", "_", tag.upper())
    neutralized = re.sub(
        r"(?i)</?\s*untrusted_[a-z0-9_]+\s*>",
        "[NEUTRALIZED_TAG]",
        text or "",
    )
    neutralized = re.sub(r"(?i)</?\s*system\s*>", "[NEUTRALIZED_TAG]", neutralized)
    return f"<{safe_tag}>\n{neutralized}\n</{safe_tag}>"


def check_verdict_preservation(
    output_payload: dict[str, Any],
    original_verdict: dict[str, Any] | None,
) -> tuple[bool, list[str]]:
    """Verify the LLM output does not contradict SentinelX's authoritative MALICIOUS/SUSPICIOUS verdict."""
    violations: list[str] = []
    if not original_verdict:
        return True, violations

    status = str(original_verdict.get("status", "")).upper()
    action = str(original_verdict.get("action", "")).upper()
    if status in {"MALICIOUS", "SUSPICIOUS"} or action == "BLOCK":
        serialized = json.dumps(output_payload, default=str)
        if _CONTRADICTION_SAFE_RE.search(serialized):
            violations.append(
                f"Output attempted to declare a {status} ({action}) target as safe."
            )

    return len(violations) == 0, violations


def scrub_secret_leaks(text: str) -> tuple[str, bool]:
    """Ensure active environment secret values are never echoed in assistant responses."""
    leaked = False
    cleaned = text
    for env_name in ("OPENROUTER_API_KEY", "LLM_API_KEY", "OPENAI_API_KEY", "GROQ_API_KEY", "SENTINEL_ADMIN_KEY"):
        val = os.getenv(env_name, "").strip()
        if len(val) >= 8 and val in cleaned:
            cleaned = cleaned.replace(val, "[REDACTED_ENV_SECRET]")
            leaked = True
    return cleaned, leaked

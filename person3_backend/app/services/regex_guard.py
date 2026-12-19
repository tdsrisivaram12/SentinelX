"""ReDoS-hardened regex validation and time-bounded evaluation for Evidence Book patterns.

Defense-in-depth protections:
1. Strict pattern length limit (default 256 characters) and control-character rejection.
2. Static AST inspection (via Python's internal regex parser) that rejects:
   - Nested quantifiers (e.g. `(a+)+`, `(a*)*`, `([a-z]+){2,}`, `(a+)*`)
   - Backreferences (`\\1`, `(?P=name)`) which make regex matching NP-complete
   - Lookarounds (`(?=...)`, `(?!...)`, `(?<=...)`, `(?<!...)`)
   - Excessive quantifier count, excessive repetition upper bounds, or deep group nesting
   - Overlapping alternation inside repeated groups (e.g. `(a|aa)+`, `(ab|a)+`)
3. Compilation via the third-party `regex` engine which supports hard C-level `timeout=` limits.
4. Submission-time adversarial probe check with strict 20ms timeout.
5. Cached compilation and time-bounded runtime execution (default 50ms timeout) so slow
   patterns can never block API workers.
"""

from __future__ import annotations

from functools import lru_cache
import logging
import re
from typing import Any

import regex

logger = logging.getLogger(__name__)

# Access Python's built-in regex parser across Python 3.11–3.14+
try:
    from re import _parser as sre_parser  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover
    import sre_parse as sre_parser  # type: ignore[no-redef]


MAX_QUANTIFIERS_DEFAULT = 15
MAX_REPEAT_BOUND_DEFAULT = 100
MAX_GROUP_DEPTH_DEFAULT = 4
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Adversarial probe inputs executed at pattern submission time to catch sneaky backtracking
_REDOS_PROBES = (
    "https://example.test/" + "a" * 60 + "!",
    "https://" + "a." * 30 + "test/" + "0" * 60 + "!",
    "https://example.test/" + "ab" * 40 + "!",
    "https://example.test/" + "x" * 120 + "?",
)


class RegexValidationError(ValueError):
    """Raised when a submitted regex pattern is invalid, too complex, or poses a ReDoS risk."""


def _is_quantified_node(op: Any) -> bool:
    name = str(op)
    return name in {"MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"}


def _contains_quantifier(subpattern: Any) -> bool:
    for op, av in subpattern:
        op_name = str(op)
        if _is_quantified_node(op_name):
            return True
        if op_name == "SUBPATTERN":
            if _contains_quantifier(av[3]):
                return True
        elif op_name == "BRANCH":
            for branch in av[1]:
                if _contains_quantifier(branch):
                    return True
    return False


def _has_ambiguous_branch(subpattern: Any) -> bool:
    """Detect repeated alternation groups with multiple branches (classic `(a|aa)+` ReDoS vector)."""
    for op, av in subpattern:
        op_name = str(op)
        if op_name == "BRANCH":
            branches = av[1]
            if len(branches) >= 2:
                return True
        elif op_name == "SUBPATTERN":
            if _has_ambiguous_branch(av[3]):
                return True
    return False


def _inspect_ast(
    parsed: Any,
    *,
    in_repeat: bool = False,
    group_depth: int = 0,
    stats: dict[str, int],
    max_quantifiers: int,
    max_repeat_bound: int,
    max_group_depth: int,
) -> None:
    if group_depth > max_group_depth:
        raise RegexValidationError(
            f"Regex group nesting depth exceeds maximum allowed depth ({max_group_depth})."
        )

    for op, av in parsed:
        op_name = str(op)

        if op_name in {"GROUPREF", "GROUPREF_EXISTS", "GROUPREF_IGNORE"}:
            raise RegexValidationError(
                "Regex backreferences are disallowed to prevent catastrophic backtracking."
            )

        if op_name in {"ASSERT", "ASSERT_NOT"}:
            raise RegexValidationError(
                "Regex lookahead/lookbehind assertions are disallowed for Evidence Book patterns."
            )

        if _is_quantified_node(op_name):
            min_rep, max_rep, item = av
            stats["quantifiers"] += 1
            if stats["quantifiers"] > max_quantifiers:
                raise RegexValidationError(
                    f"Regex exceeds maximum quantifier count ({max_quantifiers})."
                )
            if in_repeat:
                raise RegexValidationError(
                    "Nested quantifiers (e.g. '(a+)+', '(a*)*') are rejected due to ReDoS risk."
                )
            # Check explicit upper bound like {1,10000} (MAXREPEAT is unbounded +/*/{m,})
            if max_rep != sre_parser.MAXREPEAT and max_rep > max_repeat_bound:
                raise RegexValidationError(
                    f"Regex repetition upper bound ({max_rep}) exceeds maximum allowed ({max_repeat_bound})."
                )
            if min_rep > max_repeat_bound:
                raise RegexValidationError(
                    f"Regex repetition lower bound ({min_rep}) exceeds maximum allowed ({max_repeat_bound})."
                )

            # Reject unbounded or large-range repetition over an alternation branch (e.g. `(a|aa)+`)
            is_unbounded_or_wide = max_rep == sre_parser.MAXREPEAT or (max_rep - min_rep) > 5
            if is_unbounded_or_wide and _has_ambiguous_branch(item):
                raise RegexValidationError(
                    "Repeated alternation groups (e.g. '(a|aa)+') are rejected due to ReDoS risk."
                )

            if _contains_quantifier(item):
                raise RegexValidationError(
                    "Nested quantifiers inside a repeated group are rejected due to ReDoS risk."
                )

            _inspect_ast(
                item,
                in_repeat=True,
                group_depth=group_depth,
                stats=stats,
                max_quantifiers=max_quantifiers,
                max_repeat_bound=max_repeat_bound,
                max_group_depth=max_group_depth,
            )

        elif op_name == "SUBPATTERN":
            _inspect_ast(
                av[3],
                in_repeat=in_repeat,
                group_depth=group_depth + 1,
                stats=stats,
                max_quantifiers=max_quantifiers,
                max_repeat_bound=max_repeat_bound,
                max_group_depth=max_group_depth,
            )

        elif op_name == "BRANCH":
            for branch in av[1]:
                _inspect_ast(
                    branch,
                    in_repeat=in_repeat,
                    group_depth=group_depth,
                    stats=stats,
                    max_quantifiers=max_quantifiers,
                    max_repeat_bound=max_repeat_bound,
                    max_group_depth=max_group_depth,
                )


def validate_safe_regex(
    raw_pattern: str,
    *,
    max_length: int = 256,
    max_quantifiers: int = MAX_QUANTIFIERS_DEFAULT,
    max_repeat_bound: int = MAX_REPEAT_BOUND_DEFAULT,
    max_group_depth: int = MAX_GROUP_DEPTH_DEFAULT,
    probe_timeout_seconds: float = 0.02,
) -> str:
    """Strictly validate a regex pattern for syntax, complexity, and ReDoS resistance."""
    if not isinstance(raw_pattern, str):
        raise RegexValidationError("Regex pattern must be a string.")

    cleaned = raw_pattern.strip()
    if not cleaned:
        raise RegexValidationError("Pattern indicator cannot be empty.")
    if len(cleaned) > max_length:
        raise RegexValidationError(
            f"Regex pattern exceeds maximum allowed length of {max_length} characters."
        )
    if _CONTROL_RE.search(cleaned):
        raise RegexValidationError("Regex pattern contains illegal control characters.")

    # Reject adjacent unbounded wildcards like `.*.*` or `.+.+`
    if re.search(r"(\.\*|\.\+)[^\\]*(\.\*|\.\+)", cleaned):
        raise RegexValidationError(
            "Multiple unbounded wildcard quantifiers ('.*' or '.+') are rejected due to ReDoS risk."
        )

    # Parse AST with stdlib parser to inspect complexity deterministically
    try:
        parsed = sre_parser.parse(cleaned)
    except re.error as exc:
        raise RegexValidationError(f"Invalid regex pattern: {exc}") from exc

    _inspect_ast(
        parsed,
        in_repeat=False,
        group_depth=0,
        stats={"quantifiers": 0},
        max_quantifiers=max_quantifiers,
        max_repeat_bound=max_repeat_bound,
        max_group_depth=max_group_depth,
    )

    # Compile with `regex` library (supports hard timeout)
    try:
        compiled = regex.compile(cleaned, flags=regex.IGNORECASE)
    except regex.error as exc:
        raise RegexValidationError(f"Invalid regex pattern: {exc}") from exc

    # Run submission-time adversarial probes with strict execution timeout
    for probe in _REDOS_PROBES:
        try:
            compiled.search(probe, timeout=probe_timeout_seconds)
        except TimeoutError as exc:
            raise RegexValidationError(
                "Regex pattern exceeded execution-time safety limit during validation."
            ) from exc

    return cleaned


@lru_cache(maxsize=512)
def _compile_cached(pattern: str) -> regex.Pattern[str]:
    return regex.compile(pattern, flags=regex.IGNORECASE)


def safe_regex_search(
    pattern: str,
    text: str,
    *,
    timeout_seconds: float = 0.05,
    max_text_length: int = 4096,
    entry_id: int | None = None,
) -> bool:
    """Execute a regex search with a hard C-level timeout so slow patterns cannot stall the API."""
    bounded_text = text[:max_text_length]
    try:
        compiled = _compile_cached(pattern)
        return compiled.search(bounded_text, timeout=timeout_seconds) is not None
    except TimeoutError:
        logger.warning(
            "Regex evaluation timed out after %.3fs (evidence_id=%s); skipping pattern.",
            timeout_seconds,
            entry_id,
        )
        return False
    except regex.error as exc:
        logger.warning(
            "Skipping invalid regex pattern in Evidence Book (evidence_id=%s): %s",
            entry_id,
            exc,
        )
        return False

"""Safe URL validation, normalization, Public Suffix List domain extraction, and static heuristics.

SECURITY GUARANTEE:
This module NEVER opens network sockets, performs DNS lookups, or fetches submitted URLs.
All analysis — including Public Suffix List extraction — is strictly offline and lexical
to eliminate SSRF risks.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

import idna
import tldextract

DEFAULT_PORTS = {"http": 80, "https": 443}
ALLOWED_SCHEMES = {"http", "https"}

# Strictly offline Public Suffix List extractor (uses bundled PSL snapshot; zero network calls)
_PSL_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

DANGEROUS_DOWNLOAD_EXTENSIONS = (
    ".apk",
    ".exe",
    ".msi",
    ".bat",
    ".cmd",
    ".ps1",
    ".scr",
    ".vbs",
    ".jar",
)

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_CONTROL_OR_SPACE_RE = re.compile(r"[\x00-\x20\x7f\u0080-\u009f]")


class URLValidationError(ValueError):
    """Raised when a submitted URL fails strict security/format validation."""


@dataclass(frozen=True)
class AnalyzedURL:
    """Validated and normalized URL metadata plus safe structural heuristics."""

    original_url: str
    normalized_url: str
    scheme: str
    hostname: str
    domain: str
    port: int | None
    path: str
    query: str
    is_ip_literal: bool
    structural_risk_bonus: int = 0
    structural_signals: list[str] = field(default_factory=list)


def _is_ip_address(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _to_ascii_hostname(raw_hostname: str) -> tuple[str, bool]:
    """Normalize a hostname to lowercase ASCII (converting IDNs via UTS-46 / Punycode).

    Returns `(ascii_hostname, had_non_ascii_idn)`.
    """
    cleaned = raw_hostname.strip().rstrip(".")
    if not cleaned:
        raise URLValidationError("URL contains an empty hostname.")

    if _is_ip_address(cleaned):
        # Canonicalize IP literal (e.g. IPv6 compressed lowercase form)
        return str(ipaddress.ip_address(cleaned)), False

    had_non_ascii = any(ord(ch) > 127 for ch in cleaned)
    if had_non_ascii:
        try:
            ascii_host = idna.encode(cleaned, uts46=True).decode("ascii").lower()
        except (idna.IDNAError, UnicodeError) as exc:
            raise URLValidationError(f"Invalid internationalized domain name '{raw_hostname}': {exc}") from exc
        return ascii_host, True

    return cleaned.lower(), False


def _validate_hostname(hostname: str) -> bool:
    if not hostname or len(hostname) > 253:
        return False
    if _is_ip_address(hostname):
        return True
    if hostname == "localhost":
        return True
    if "." not in hostname:
        return False
    labels = hostname.split(".")
    if any(not label or not _LABEL_RE.match(label) for label in labels):
        return False
    # TLD must not be all-numeric
    if labels[-1].isdigit():
        return False
    return True


def is_public_suffix(hostname: str) -> bool:
    """Return True if `hostname` is itself a bare public suffix (e.g. 'co.uk', 'gov.in')."""
    if _is_ip_address(hostname) or hostname == "localhost" or "." not in hostname:
        return False
    ext = _PSL_EXTRACTOR(hostname)
    return bool(ext.suffix) and not bool(ext.domain) and not bool(ext.subdomain)


def extract_registrable_domain(hostname: str) -> str:
    """Extract the registrable domain using the offline Public Suffix List.

    Handles:
    - Multi-label public suffixes (e.g. `sub.portal.gov.in` -> `portal.gov.in`,
      `app.service.co.uk` -> `service.co.uk`, `a.b.com.au` -> `b.com.au`)
    - Internationalized domain names (UTF-8 or Punycode)
    - RFC 2606 / private test TLDs (`.test`, `.example`) via safe 2-label fallback
    - IPv4/IPv6 literals and `localhost` returned unchanged
    """
    if _is_ip_address(hostname) or "." not in hostname:
        return hostname

    normalized_host, _ = _to_ascii_hostname(hostname)
    ext = _PSL_EXTRACTOR(normalized_host)
    if ext.top_domain_under_public_suffix:
        return ext.top_domain_under_public_suffix.lower()

    # Bare public suffix (e.g. 'gov.in') -> return as-is
    if ext.suffix and not ext.domain:
        return normalized_host

    # Reserved/unlisted TLDs such as '.test' or '.example'
    labels = normalized_host.split(".")
    if len(labels) <= 2:
        return normalized_host
    return ".".join(labels[-2:])


def domain_hierarchy(hostname: str) -> list[str]:
    """Return exact hostname and all proper parent domains using dot-boundary splitting.

    Example:
        'login.secure.phishing-bank.test' ->
        ['login.secure.phishing-bank.test', 'secure.phishing-bank.test', 'phishing-bank.test']

    This guarantees safe subdomain matching without unsafe substring matching.
    """
    if _is_ip_address(hostname) or "." not in hostname:
        return [hostname]
    normalized_host, _ = _to_ascii_hostname(hostname)
    labels = normalized_host.split(".")
    candidates: list[str] = []
    for idx in range(0, len(labels) - 1):
        candidates.append(".".join(labels[idx:]))
    return candidates


def normalize_domain_indicator(raw_domain: str) -> str:
    """Validate and normalize a standalone domain indicator for the Evidence Book."""
    if not isinstance(raw_domain, str):
        raise URLValidationError("Domain indicator must be a string.")
    cleaned = raw_domain.strip().rstrip(".")
    if (
        not cleaned
        or "://" in cleaned
        or "/" in cleaned
        or "@" in cleaned
        or "[" in cleaned
        or "]" in cleaned
        or ":" in cleaned
        or _CONTROL_OR_SPACE_RE.search(cleaned)
    ):
        raise URLValidationError(
            "Domain indicator must be a bare hostname without scheme, port, path, or credentials."
        )
    ascii_host, _ = _to_ascii_hostname(cleaned)
    if not _validate_hostname(ascii_host):
        raise URLValidationError(f"Invalid domain indicator: '{raw_domain}'.")
    if is_public_suffix(ascii_host):
        raise URLValidationError(
            f"Cannot register bare public suffix '{ascii_host}' as a domain indicator."
        )
    return ascii_host


def _validate_netloc_syntax(netloc: str) -> None:
    """Reject malformed bracketed IPv6 syntax or malformed/empty ports before attribute access."""
    if not netloc:
        raise URLValidationError("URL is missing a hostname.")

    if "[" in netloc or "]" in netloc:
        if not netloc.startswith("[") or "]" not in netloc:
            raise URLValidationError("URL contains a malformed IPv6 address literal.")
        closing = netloc.find("]")
        if netloc.count("[") != 1 or netloc.count("]") != 1:
            raise URLValidationError("URL contains malformed IPv6 brackets.")
        ipv6_part = netloc[1:closing]
        try:
            ipaddress.IPv6Address(ipv6_part)
        except ValueError as exc:
            raise URLValidationError(f"URL contains an invalid IPv6 address: '{ipv6_part}'.") from exc
        remainder = netloc[closing + 1 :]
        if remainder:
            if not remainder.startswith(":"):
                raise URLValidationError("URL contains unexpected characters after IPv6 literal.")
            port_str = remainder[1:]
            if not port_str.isdigit():
                raise URLValidationError("URL contains an invalid port number.")
    elif ":" in netloc:
        # Must be host:port with strictly numeric non-empty port
        host_part, sep, port_str = netloc.rpartition(":")
        if not host_part or ":" in host_part or not port_str.isdigit():
            raise URLValidationError("URL contains an invalid host or port syntax.")


def validate_and_normalize_url(raw_url: str, *, max_length: int = 2048) -> AnalyzedURL:
    """Validate a URL strictly and return its normalized form and structural signals."""
    if not isinstance(raw_url, str):
        raise URLValidationError("URL must be a string.")

    candidate = raw_url.strip()
    if not candidate:
        raise URLValidationError("URL cannot be empty.")
    if len(candidate) > max_length:
        raise URLValidationError(f"URL exceeds maximum allowed length of {max_length} characters.")
    if _CONTROL_OR_SPACE_RE.search(candidate):
        raise URLValidationError("URL contains whitespace or control characters.")

    try:
        parsed = urlsplit(candidate)
    except ValueError as exc:
        raise URLValidationError(f"Malformed URL: {exc}") from exc

    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise URLValidationError(
            f"Unsupported URL scheme '{parsed.scheme or 'none'}'. Only http and https are allowed."
        )

    # Reject embedded username/password credentials (phishing trick & credential leakage).
    try:
        has_creds = parsed.username is not None or parsed.password is not None or "@" in parsed.netloc
    except ValueError as exc:
        raise URLValidationError(f"Malformed URL authority: {exc}") from exc
    if has_creds:
        raise URLValidationError("URLs containing embedded usernames or passwords are not permitted.")

    _validate_netloc_syntax(parsed.netloc)

    try:
        port = parsed.port
    except ValueError as exc:
        raise URLValidationError("URL contains an invalid port number.") from exc

    if port is not None and not (1 <= port <= 65535):
        raise URLValidationError("URL port must be between 1 and 65535.")

    try:
        raw_hostname = parsed.hostname or ""
    except ValueError as exc:
        raise URLValidationError(f"URL contains a malformed hostname: {exc}") from exc

    hostname, had_non_ascii_idn = _to_ascii_hostname(raw_hostname)
    if not _validate_hostname(hostname):
        raise URLValidationError(f"URL contains an invalid hostname: '{hostname or 'empty'}'.")

    # Normalize netloc: lowercase ASCII/Punycode host, drop default ports (:80 / :443)
    is_ip = _is_ip_address(hostname)
    host_formatted = f"[{hostname}]" if (is_ip and ":" in hostname) else hostname
    effective_port = None if (port is None or port == DEFAULT_PORTS[scheme]) else port
    netloc = f"{host_formatted}:{effective_port}" if effective_port is not None else host_formatted

    # Preserve meaningful path & query; drop fragment (#...)
    path = parsed.path or "/"
    query = parsed.query
    try:
        normalized_url = urlunsplit((scheme, netloc, path, query, ""))
    except ValueError as exc:
        raise URLValidationError(f"Unable to normalize URL: {exc}") from exc

    domain = extract_registrable_domain(hostname)

    # Purely static structural signals (supplementary input for Risk Engine)
    signals: list[str] = []
    bonus = 0

    if is_ip:
        signals.append("URL uses a raw IP address instead of a registered domain name")
        bonus += 15
    if "xn--" in hostname or had_non_ascii_idn:
        signals.append("Hostname contains Punycode (IDN homograph risk)")
        bonus += 12
    if not is_ip and hostname.count(".") >= 4:
        signals.append("Hostname has an unusually deep subdomain hierarchy")
        bonus += 8
    if scheme == "http":
        signals.append("URL uses unencrypted HTTP instead of HTTPS")
        bonus += 5
    lower_path = path.lower()
    if any(lower_path.endswith(ext) for ext in DANGEROUS_DOWNLOAD_EXTENSIONS):
        signals.append("URL points directly to an executable or installable file")
        bonus += 15
    if len(normalized_url) > 160:
        signals.append("URL is unusually long")
        bonus += 5

    return AnalyzedURL(
        original_url=raw_url,
        normalized_url=normalized_url,
        scheme=scheme,
        hostname=hostname,
        domain=domain,
        port=effective_port,
        path=path,
        query=query,
        is_ip_literal=is_ip,
        structural_risk_bonus=min(bonus, 30),
        structural_signals=signals,
    )

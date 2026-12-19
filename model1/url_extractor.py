"""URL extraction from arbitrary text, HTML/browser links, and defanged IOCs (Feature 1).

QR-code URL extraction lives in :mod:`qr_detector` and delegates raw decoded
payloads here so every input source (text, browser DOM, QR codes) passes through
the same extraction + normalization pipeline.
"""
from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import Iterable

from .url_normalizer import normalize_url, refang

# Matches standard URLs (http/https/ftp), defanged URLs (hxxps://...), and bare domains with optional path.
_SCHEME_URL_RE = re.compile(
    r"(?i)\b(?:https?|hxxps?|h\*\*ps?|ftp)://[^\s<>\"'`)\]}]+",
)
_BARE_DOMAIN_RE = re.compile(
    r"(?i)(?<![@\w.-])(?:www\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|org|net|edu|gov|mil|int|io|co|ai|app|dev|xyz|top|tk|ml|ga|cf|gq|ru|cn|in|uk|de|fr|jp|au|ca|br|nl|it|es|"
    r"info|biz|me|tv|cc|pw|su|site|online|shop|store|club|live|pro|link|click|icu|buzz|cyou|work|vip|page|ly|to|gg|us|ca|eu)"
    r"(?::\d{1,5})?(?:/[^\s<>\"'`)\]}]*)?",
)
_TRAILING_PUNCT = ".,;:!?)]}>\"'`"


class _HrefParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.urls: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        for key in ("href", "src", "action", "formaction"):
            val = attr_map.get(key)
            if val and not val.startswith(("#", "mailto:", "tel:", "javascript:")):
                self.urls.append(val)


def _strip_trailing(url: str) -> str:
    u = url.strip()
    while u and u[-1] in _TRAILING_PUNCT:
        if u[-1] == ")" and u.count("(") >= u.count(")"):
            break
        u = u[:-1]
    return u


def extract_urls_from_text(text: str, deduplicate: bool = True) -> list[str]:
    """Extract and refang URLs from plain text (emails, messages, logs, QR text)."""
    if not text:
        return []
    cleaned = refang(text)
    found: list[str] = []

    for m in _SCHEME_URL_RE.finditer(cleaned):
        u = _strip_trailing(m.group(0))
        if u:
            found.append(u)

    # Remove spans already matched with schemes before scanning for bare domains.
    masked = _SCHEME_URL_RE.sub(" ", cleaned)
    for m in _BARE_DOMAIN_RE.finditer(masked):
        u = _strip_trailing(m.group(0))
        if u:
            found.append(u)

    if not deduplicate:
        return found
    seen: set[str] = set()
    unique: list[str] = []
    for u in found:
        n = normalize_url(u)
        key = n.normalized if n.valid else u
        if key not in seen:
            seen.add(key)
            unique.append(u)
    return unique


def extract_urls_from_html(html: str, deduplicate: bool = True) -> list[str]:
    """Extract URLs from HTML markup (anchor hrefs, forms, scripts, and inline text)."""
    if not html:
        return []
    parser = _HrefParser()
    try:
        parser.feed(html)
    except Exception:
        pass
    combined = list(parser.urls) + extract_urls_from_text(html, deduplicate=False)
    if not deduplicate:
        return combined
    seen: set[str] = set()
    out: list[str] = []
    for u in combined:
        n = normalize_url(u)
        if not n.valid:
            continue
        if n.normalized not in seen:
            seen.add(n.normalized)
            out.append(u)
    return out


def extract_urls(source: str | Iterable[str], is_html: bool = False) -> list[str]:
    """Convenience dispatcher accepting a string or iterable of strings."""
    if isinstance(source, str):
        return extract_urls_from_html(source) if is_html else extract_urls_from_text(source)
    out: list[str] = []
    seen: set[str] = set()
    for item in source:
        for u in extract_urls_from_text(str(item), deduplicate=False):
            n = normalize_url(u)
            k = n.normalized if n.valid else u
            if k not in seen:
                seen.add(k)
                out.append(u)
    return out


if __name__ == "__main__":
    sample = (
        "Check hxxps://paypal-verify[.]xyz/login?id=1 or visit www.example.com/docs "
        "and https://github.com/openai/openai-python."
    )
    print(extract_urls_from_text(sample))

"""Plain text (.txt) static security feature extractor for SentinelX Model 2.

Detects suspicious URLs, obfuscated/defanged links (hxxp, [.], IP URLs,
shorteners), phishing-related social engineering patterns, and suspicious
command or script references (PowerShell, cmd.exe, certutil, curl|sh, etc.).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Set

_URL_REGEX = re.compile(
    r"(?:https?|ftp)://[^\s<>\"'()\[\]{}\x00-\x1f\x7f]+",
    re.IGNORECASE,
)
_OBFUSCATED_LINK_REGEX = re.compile(
    r"(?:hxxps?://|h\[t\]tp|\[\.\]|\[dot\]|(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/|"
    r"(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|rebrand\.ly)/)",
    re.IGNORECASE,
)
_PHISHING_PATTERN_REGEX = re.compile(
    r"(?:verify your account|urgent action required|suspend(?:ed)? account|"
    r"confirm your (?:password|identity|banking)|click here to login|"
    r"wire transfer|reset your password immediately|security alert)",
    re.IGNORECASE,
)
_SUSPICIOUS_CMD_REGEX = re.compile(
    r"(?:powershell(?:\.exe)?|cmd\.exe|/bin/(?:ba)?sh|invoke-expression|\biex\b|"
    r"-encodedcommand|\b-enc\b|certutil\s+-urlcache|bitsadmin|mshta|wscript|cscript|"
    r"regsvr32|rundll32|curl\s+[^|\n]+\|\s*(?:ba)?sh|wget\s+[^|\n]+\|\s*(?:ba)?sh|"
    r"chmod\s+\+x|frombase64string)",
    re.IGNORECASE,
)
_MAX_TXT_READ_BYTES = 5 * 1024 * 1024


def extract_text_features(file_path: str | Path) -> Dict[str, Any]:
    """Extract static security features from a plain text (.txt) document."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Text file not found: {path}")

    file_size_bytes = path.stat().st_size
    raw = path.read_bytes()[:_MAX_TXT_READ_BYTES]
    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()

    urls: Set[str] = {m.rstrip(").,;]>\"'") for m in _URL_REGEX.findall(text)}
    obfuscated_hits = len(_OBFUSCATED_LINK_REGEX.findall(text))
    phishing_hits = len(_PHISHING_PATTERN_REGEX.findall(text))
    cmd_hits = len(_SUSPICIOUS_CMD_REGEX.findall(text))

    indicators: List[str] = []
    if cmd_hits > 0:
        indicators.append("Suspicious command or script execution reference")
    if obfuscated_hits > 0:
        indicators.append("Obfuscated or shortened link pattern")
    if phishing_hits > 0:
        indicators.append("Phishing social-engineering pattern")
    if urls:
        indicators.append("External URLs present in text document")

    return {
        "format_family": "text",
        "file_name": path.name,
        "file_size_bytes": float(file_size_bytes),
        "line_count": float(len(lines)),
        "char_count": float(len(text)),
        "embedded_url_count": float(len(urls)),
        "obfuscated_link_count": float(obfuscated_hits),
        "phishing_pattern_count": float(phishing_hits),
        "suspicious_command_count": float(cmd_hits),
        "suspicious_indicator_count": float(len(indicators)),
        "suspicious_indicators": indicators,
        "extracted_urls": sorted(urls)[:50],
    }

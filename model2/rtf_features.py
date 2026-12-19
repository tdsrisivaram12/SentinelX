r"""Rich Text Format (.rtf) static security feature extractor for SentinelX Model 2.

Detects embedded objects (\object, \objdata, \objemb, \objocx), object linking
indicators (\objlink, \objautlink, \objupdate, Equation.3 / CVE-2017-11882),
suspicious URLs, and script/control-word indicators (\datastore, \field,
INCLUDEPICTURE, long hex streams).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Set

_URL_REGEX = re.compile(
    r"(?:https?|ftp)://[^\s<>\"'()\[\]{}\\\x00-\x1f\x7f]+",
    re.IGNORECASE,
)
_LONG_HEX_STREAM_REGEX = re.compile(r"[0-9a-fA-F]{256,}")
_EQUATION_OR_EXPLOIT_REGEX = re.compile(
    r"(?:Equation\.3|4571756174696f6e2e33|d0cf11e0a1b11ae1|4d5a9000)",
    re.IGNORECASE,
)
_MAX_RTF_READ_BYTES = 10 * 1024 * 1024


def extract_rtf_features(file_path: str | Path) -> Dict[str, Any]:
    """Extract static security features from an RTF (.rtf) document."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"RTF file not found: {path}")

    file_size_bytes = path.stat().st_size
    raw = path.read_bytes()[:_MAX_RTF_READ_BYTES]
    text = raw.decode("latin-1", errors="ignore")

    object_count = len(re.findall(r"\\object\b", text, re.IGNORECASE))
    objdata_count = len(re.findall(r"\\objdata\b", text, re.IGNORECASE))
    objemb_count = len(re.findall(r"\\objemb\b", text, re.IGNORECASE))
    objocx_count = len(re.findall(r"\\objocx\b", text, re.IGNORECASE))
    objlink_count = len(re.findall(r"\\(?:objlink|objautlink|objupdate)\b", text, re.IGNORECASE))
    datastore_count = len(re.findall(r"\\datastore\b", text, re.IGNORECASE))
    field_count = len(re.findall(r"\\field\b", text, re.IGNORECASE))
    includepicture_count = len(re.findall(r"\bINCLUDEPICTURE\b", text, re.IGNORECASE))
    exploit_marker_count = len(_EQUATION_OR_EXPLOIT_REGEX.findall(text))
    long_hex_count = len(_LONG_HEX_STREAM_REGEX.findall(text))

    urls: Set[str] = {m.rstrip(").,;]>\"'}") for m in _URL_REGEX.findall(text)}

    indicators: List[str] = []
    if object_count > 0 or objdata_count > 0 or objemb_count > 0:
        indicators.append("RTF embedded object (\\object / \\objdata)")
    if objocx_count > 0:
        indicators.append("RTF ActiveX/OCX control (\\objocx)")
    if objlink_count > 0:
        indicators.append("RTF object linking indicator (\\objlink / \\objautlink)")
    if exploit_marker_count > 0:
        indicators.append("High-risk RTF OLE/Equation or PE hex signature detected")
    if datastore_count > 0 or includepicture_count > 0:
        indicators.append("RTF datastore or external INCLUDEPICTURE control word")
    if long_hex_count > 0:
        indicators.append("Large obfuscated hexadecimal payload stream")
    if urls:
        indicators.append("External URLs present in RTF document")

    return {
        "format_family": "rtf",
        "file_name": path.name,
        "file_size_bytes": float(file_size_bytes),
        "embedded_url_count": float(len(urls)),
        "object_count": float(object_count),
        "objdata_count": float(objdata_count),
        "objemb_count": float(objemb_count),
        "objocx_count": float(objocx_count),
        "objlink_count": float(objlink_count),
        "datastore_count": float(datastore_count),
        "field_count": float(field_count),
        "includepicture_count": float(includepicture_count),
        "exploit_marker_count": float(exploit_marker_count),
        "long_hex_stream_count": float(long_hex_count),
        "suspicious_indicator_count": float(len(indicators)),
        "suspicious_indicators": indicators,
        "extracted_urls": sorted(urls)[:50],
    }

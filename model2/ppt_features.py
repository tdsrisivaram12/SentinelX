"""Microsoft PowerPoint (.ppt, .pptx, .pptm) static security feature extractor.

Inspects OOXML presentations and legacy OLE2 PowerPoint files for embedded
URLs, macros, external relationships, embedded objects, suspicious hyperlinks,
and automatic slide actions (e.g. ppaction://, mouseover triggers).
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Set

_URL_REGEX = re.compile(
    r"(?:https?|ftp)://[^\s<>\"'()\[\]{}\x00-\x1f\x7f]+",
    re.IGNORECASE,
)
_SUSPICIOUS_HYPERLINK_REGEX = re.compile(
    r"(?:login|verify|secure|account|password|update|\.exe\b|\.ps1\b|\.bat\b|powershell|cmd\.exe|(?:\d{1,3}\.){3}\d{1,3})",
    re.IGNORECASE,
)
_AUTO_ACTION_REGEX = re.compile(
    r"(?:ppaction://|hlinkHover|hlinkClick[^>]+action=)",
    re.IGNORECASE,
)
_MAX_MEMBER_READ = 2 * 1024 * 1024


def _extract_ooxml_ppt(path: Path) -> Dict[str, Any]:
    urls: Set[str] = set()
    external_rels = 0
    has_vba_macro = 0
    embedded_object_count = 0
    activex_count = 0
    auto_action_count = 0
    slide_count = 0
    parse_error = 0
    is_encrypted = 0

    try:
        with zipfile.ZipFile(path, "r") as zf:
            for zinfo in zf.infolist():
                name_low = zinfo.filename.lower()

                if name_low.endswith("vbaproject.bin"):
                    has_vba_macro = 1

                if "ppt/embeddings/" in name_low or "embeddings/" in name_low:
                    embedded_object_count += 1

                if "activex/" in name_low:
                    activex_count += 1

                if re.match(r"^ppt/slides/slide\d+\.xml$", name_low):
                    slide_count += 1
                    raw_xml = zf.read(zinfo.filename)[:_MAX_MEMBER_READ]
                    text = raw_xml.decode("utf-8", errors="ignore")
                    auto_action_count += len(_AUTO_ACTION_REGEX.findall(text))
                    for m in _URL_REGEX.findall(text):
                        if not m.lower().startswith(("http://schemas.", "http://www.w3.org/", "http://purl.org/")):
                            urls.add(m.rstrip(").,;]>"))

                if name_low.endswith(".rels"):
                    raw_xml = zf.read(zinfo.filename)[:_MAX_MEMBER_READ]
                    try:
                        root = ET.fromstring(raw_xml)
                        for elem in root:
                            if elem.attrib.get("TargetMode", "").lower() == "external":
                                target = elem.attrib.get("Target", "").strip()
                                if target:
                                    external_rels += 1
                                    if target.lower().startswith(("http://", "https://", "ftp://")):
                                        urls.add(target)
                    except ET.ParseError:
                        parse_error = 1
    except Exception:
        parse_error = 1

    return {
        "is_ooxml": 1,
        "slide_count": slide_count,
        "has_vba_macro": has_vba_macro,
        "external_relationship_count": external_rels,
        "embedded_object_count": embedded_object_count,
        "activex_count": activex_count,
        "auto_action_count": auto_action_count,
        "is_encrypted": is_encrypted,
        "parse_error": parse_error,
        "extracted_urls": sorted(urls)[:50],
    }


def _extract_ole2_ppt(path: Path) -> Dict[str, Any]:
    raw = path.read_bytes()[: 10 * 1024 * 1024]
    low = raw.lower()
    text = raw.decode("latin-1", errors="ignore")
    urls = sorted({m.rstrip(").,;]>") for m in _URL_REGEX.findall(text)})

    return {
        "is_ooxml": 0,
        "slide_count": 0,
        "has_vba_macro": int(b"_vba_project" in low or b"vba_project" in low),
        "external_relationship_count": len(urls),
        "embedded_object_count": len(re.findall(rb"(?:ObjectPool|Ole10Native)", raw, re.IGNORECASE)),
        "activex_count": int(b"activex" in low),
        "auto_action_count": len(_AUTO_ACTION_REGEX.findall(text)),
        "is_encrypted": int(b"encryptedpackage" in low or b"encryptioninfo" in low),
        "parse_error": 0,
        "extracted_urls": urls[:50],
    }


def extract_ppt_features(file_path: str | Path) -> Dict[str, Any]:
    """Extract static security features from a PowerPoint file (.ppt, .pptx, .pptm)."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"PowerPoint file not found: {path}")

    file_size_bytes = path.stat().st_size
    with path.open("rb") as f:
        magic = f.read(8)

    if magic.startswith(b"PK\x03\x04"):
        parsed = _extract_ooxml_ppt(path)
    else:
        parsed = _extract_ole2_ppt(path)

    urls = parsed["extracted_urls"]
    suspicious_hyperlinks = [u for u in urls if _SUSPICIOUS_HYPERLINK_REGEX.search(u)]

    indicators: List[str] = []
    if parsed["has_vba_macro"]:
        indicators.append("VBA macro project detected")
    if parsed["auto_action_count"] > 0:
        indicators.append("Automatic or hover slide action detected")
    if parsed["external_relationship_count"] > 0:
        indicators.append("External relationship or hyperlink")
    if parsed["embedded_object_count"] > 0:
        indicators.append("Embedded object detected")
    if parsed["activex_count"] > 0:
        indicators.append("ActiveX control detected")
    if suspicious_hyperlinks:
        indicators.append("Suspicious hyperlink pattern")
    if parsed["is_encrypted"]:
        indicators.append("Encrypted PowerPoint presentation")

    return {
        "format_family": "ppt",
        "file_name": path.name,
        "file_size_bytes": float(file_size_bytes),
        "is_ooxml": float(parsed["is_ooxml"]),
        "slide_count": float(parsed["slide_count"]),
        "embedded_url_count": float(len(urls)),
        "suspicious_hyperlink_count": float(len(suspicious_hyperlinks)),
        "has_vba_macro": float(parsed["has_vba_macro"]),
        "external_relationship_count": float(parsed["external_relationship_count"]),
        "embedded_object_count": float(parsed["embedded_object_count"]),
        "activex_count": float(parsed["activex_count"]),
        "auto_action_count": float(parsed["auto_action_count"]),
        "is_encrypted": float(parsed["is_encrypted"]),
        "parse_error": float(parsed["parse_error"]),
        "suspicious_indicator_count": float(len(indicators)),
        "suspicious_indicators": indicators,
        "extracted_urls": urls,
    }

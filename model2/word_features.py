"""Microsoft Word (.doc, .docx, .docm) static security feature extractor.

Safely inspects OOXML ZIP/XML packages and legacy OLE2 binary Word documents
without ever executing macros, scripts, or external links.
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
_VBA_AUTOEXEC_REGEX = re.compile(
    rb"(?:AutoOpen|AutoExec|AutoClose|Document_Open|DocumentOpen|Auto_Open)",
    re.IGNORECASE,
)
_VBA_SUSPICIOUS_API_REGEX = re.compile(
    rb"(?:WScript\.Shell|CreateObject|Shell\.Application|PowerShell|cmd\.exe|"
    rb"URLDownloadToFile|MSXML2\.XMLHTTP|ADODB\.Stream|CallByName|ChrW?\s*\()",
    re.IGNORECASE,
)
_SUSPICIOUS_HYPERLINK_REGEX = re.compile(
    r"(?:login|verify|secure|account|password|update|invoice|confirm|\.exe\b|\.ps1\b|\.bat\b|\.scr\b|(?:\d{1,3}\.){3}\d{1,3})",
    re.IGNORECASE,
)
_MAX_MEMBER_READ = 2 * 1024 * 1024  # 2 MB cap per XML/stream member


def _extract_ooxml_word(path: Path) -> Dict[str, Any]:
    urls: Set[str] = set()
    external_rels: List[str] = []
    remote_template_count = 0
    embedded_objects: List[str] = []
    activex_count = 0
    has_vba_macro = 0
    vba_autoexec_hits = 0
    vba_suspicious_api_hits = 0
    metadata_fields = 0
    has_author = 0
    parse_error = 0
    is_encrypted = 0

    try:
        with zipfile.ZipFile(path, "r") as zf:
            for zinfo in zf.infolist():
                name_low = zinfo.filename.lower()

                if name_low.endswith("vbaproject.bin"):
                    has_vba_macro = 1
                    raw_vba = zf.read(zinfo.filename)[:_MAX_MEMBER_READ]
                    vba_autoexec_hits += len(_VBA_AUTOEXEC_REGEX.findall(raw_vba))
                    vba_suspicious_api_hits += len(_VBA_SUSPICIOUS_API_REGEX.findall(raw_vba))

                if "word/embeddings/" in name_low or "embeddings/" in name_low:
                    embedded_objects.append(zinfo.filename)

                if "activex/" in name_low:
                    activex_count += 1

                if name_low.endswith(".rels"):
                    raw_xml = zf.read(zinfo.filename)[:_MAX_MEMBER_READ]
                    try:
                        root = ET.fromstring(raw_xml)
                        for elem in root:
                            target_mode = elem.attrib.get("TargetMode", "")
                            target = elem.attrib.get("Target", "").strip()
                            rel_type = elem.attrib.get("Type", "").lower()
                            if target_mode.lower() == "external" and target:
                                external_rels.append(target)
                                if target.lower().startswith(("http://", "https://", "ftp://")):
                                    urls.add(target)
                                if "attachedtemplate" in rel_type or "oleobject" in rel_type:
                                    remote_template_count += 1
                    except ET.ParseError:
                        parse_error = 1

                if name_low == "docprops/core.xml":
                    raw_xml = zf.read(zinfo.filename)[:_MAX_MEMBER_READ]
                    try:
                        root = ET.fromstring(raw_xml)
                        for child in root:
                            if child.text and child.text.strip():
                                metadata_fields += 1
                                if child.tag.lower().endswith("creator"):
                                    has_author = 1
                    except ET.ParseError:
                        parse_error = 1

                if name_low.endswith(".xml") and name_low.startswith("word/"):
                    raw_xml = zf.read(zinfo.filename)[:_MAX_MEMBER_READ]
                    text = raw_xml.decode("utf-8", errors="ignore")
                    for m in _URL_REGEX.findall(text):
                        if not m.lower().startswith(("http://schemas.", "http://www.w3.org/", "http://purl.org/")):
                            urls.add(m.rstrip(").,;]>"))
                    if "ddeauto" in text.lower() or "w:instrtext" in text.lower() and "dde" in text.lower():
                        vba_suspicious_api_hits += 1
    except Exception:
        parse_error = 1

    return {
        "is_ooxml": 1,
        "has_vba_macro": has_vba_macro,
        "vba_autoexec_count": vba_autoexec_hits,
        "vba_suspicious_api_count": vba_suspicious_api_hits,
        "external_relationship_count": len(external_rels),
        "remote_template_count": remote_template_count,
        "embedded_object_count": len(embedded_objects),
        "activex_count": activex_count,
        "metadata_field_count": metadata_fields,
        "has_author": has_author,
        "is_encrypted": is_encrypted,
        "parse_error": parse_error,
        "extracted_urls": sorted(urls)[:50],
        "external_relationships": external_rels[:30],
    }


def _extract_ole2_word(path: Path) -> Dict[str, Any]:
    raw = path.read_bytes()[: 10 * 1024 * 1024]
    low = raw.lower()

    has_vba_macro = int(
        b"_vba_project" in low or b"vba_project" in low or b"macros" in low
    )
    vba_autoexec_hits = len(_VBA_AUTOEXEC_REGEX.findall(raw))
    vba_suspicious_api_hits = len(_VBA_SUSPICIOUS_API_REGEX.findall(raw))
    embedded_obj_count = len(re.findall(rb"(?:ObjectPool|Ole10Native|Equation\.3)", raw, re.IGNORECASE))
    is_encrypted = int(b"encryptedpackage" in low or b"encryptioninfo" in low)

    text = raw.decode("latin-1", errors="ignore")
    urls = sorted({m.rstrip(").,;]>") for m in _URL_REGEX.findall(text)})
    external_rels = [u for u in urls if u.lower().startswith(("http://", "https://", "ftp://"))]

    return {
        "is_ooxml": 0,
        "has_vba_macro": has_vba_macro,
        "vba_autoexec_count": vba_autoexec_hits,
        "vba_suspicious_api_count": vba_suspicious_api_hits,
        "external_relationship_count": len(external_rels),
        "remote_template_count": int(b"attachedtemplate" in low),
        "embedded_object_count": embedded_obj_count,
        "activex_count": int(b"activex" in low),
        "metadata_field_count": int(b"summaryinformation" in low),
        "has_author": 0,
        "is_encrypted": is_encrypted,
        "parse_error": 0,
        "extracted_urls": urls[:50],
        "external_relationships": external_rels[:30],
    }


def extract_word_features(file_path: str | Path) -> Dict[str, Any]:
    """Extract static security features from a Word document (.doc, .docx, .docm)."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Word document not found: {path}")

    file_size_bytes = path.stat().st_size
    with path.open("rb") as f:
        magic = f.read(8)

    if magic.startswith(b"PK\x03\x04"):
        parsed = _extract_ooxml_word(path)
    else:
        parsed = _extract_ole2_word(path)

    urls = parsed["extracted_urls"]
    suspicious_hyperlinks = [u for u in urls if _SUSPICIOUS_HYPERLINK_REGEX.search(u)]

    indicators: List[str] = []
    if parsed["has_vba_macro"]:
        indicators.append("VBA macro project detected")
    if parsed["vba_autoexec_count"] > 0:
        indicators.append("Auto-execution macro trigger detected")
    if parsed["vba_suspicious_api_count"] > 0:
        indicators.append("Suspicious macro/DDE execution API indicators")
    if parsed["remote_template_count"] > 0:
        indicators.append("External remote template or OLE link")
    if parsed["external_relationship_count"] > 0:
        indicators.append("External hyperlink or relationship")
    if parsed["embedded_object_count"] > 0:
        indicators.append("Embedded object detected")
    if parsed["activex_count"] > 0:
        indicators.append("ActiveX control detected")
    if suspicious_hyperlinks:
        indicators.append("Suspicious hyperlink pattern")
    if parsed["is_encrypted"]:
        indicators.append("Encrypted Word document")

    return {
        "format_family": "word",
        "file_name": path.name,
        "file_size_bytes": float(file_size_bytes),
        "is_ooxml": float(parsed["is_ooxml"]),
        "embedded_url_count": float(len(urls)),
        "suspicious_hyperlink_count": float(len(suspicious_hyperlinks)),
        "has_vba_macro": float(parsed["has_vba_macro"]),
        "vba_autoexec_count": float(parsed["vba_autoexec_count"]),
        "vba_suspicious_api_count": float(parsed["vba_suspicious_api_count"]),
        "external_relationship_count": float(parsed["external_relationship_count"]),
        "remote_template_count": float(parsed["remote_template_count"]),
        "embedded_object_count": float(parsed["embedded_object_count"]),
        "activex_count": float(parsed["activex_count"]),
        "metadata_field_count": float(parsed["metadata_field_count"]),
        "has_author": float(parsed["has_author"]),
        "is_encrypted": float(parsed["is_encrypted"]),
        "parse_error": float(parsed["parse_error"]),
        "suspicious_indicator_count": float(len(indicators)),
        "suspicious_indicators": indicators,
        "extracted_urls": urls,
    }

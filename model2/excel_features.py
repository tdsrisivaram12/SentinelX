"""Microsoft Excel (.xls, .xlsx, .xlsm) static security feature extractor.

Inspects OOXML workbooks and legacy OLE2 Excel binaries for external links,
VBA/XLM macros, dangerous formulas, hidden/veryHidden sheets, embedded objects,
and suspicious external data connections without ever executing workbook logic.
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
_DANGEROUS_FORMULA_REGEX = re.compile(
    r"\b(?:EXEC|CALL|REGISTER|WEBSERVICE|HYPERLINK|CMD|POWERSHELL|SHELL|SYSTEM|IMPORTXML|DDE)\b",
    re.IGNORECASE,
)
_VBA_AUTOEXEC_REGEX = re.compile(
    rb"(?:Auto_Open|Workbook_Open|AutoOpen|AutoExec)",
    re.IGNORECASE,
)
_MAX_MEMBER_READ = 2 * 1024 * 1024


def _extract_ooxml_excel(path: Path) -> Dict[str, Any]:
    urls: Set[str] = set()
    external_links = 0
    external_connections = 0
    has_vba_macro = 0
    has_xlm_macro = 0
    vba_autoexec_count = 0
    formula_count = 0
    dangerous_formula_count = 0
    hidden_sheet_count = 0
    very_hidden_sheet_count = 0
    embedded_object_count = 0
    activex_count = 0
    parse_error = 0
    is_encrypted = 0

    try:
        with zipfile.ZipFile(path, "r") as zf:
            for zinfo in zf.infolist():
                name_low = zinfo.filename.lower()

                if name_low.endswith("vbaproject.bin"):
                    has_vba_macro = 1
                    raw_vba = zf.read(zinfo.filename)[:_MAX_MEMBER_READ]
                    vba_autoexec_count += len(_VBA_AUTOEXEC_REGEX.findall(raw_vba))

                if "xl/macrosheets/" in name_low:
                    has_xlm_macro = 1

                if "xl/externallinks/" in name_low:
                    external_links += 1

                if name_low == "xl/connections.xml":
                    raw_xml = zf.read(zinfo.filename)[:_MAX_MEMBER_READ]
                    try:
                        root = ET.fromstring(raw_xml)
                        external_connections += len(list(root))
                    except ET.ParseError:
                        external_connections += 1

                if "xl/embeddings/" in name_low or "embeddings/" in name_low:
                    embedded_object_count += 1

                if "activex/" in name_low:
                    activex_count += 1

                if name_low == "xl/workbook.xml":
                    raw_xml = zf.read(zinfo.filename)[:_MAX_MEMBER_READ]
                    try:
                        root = ET.fromstring(raw_xml)
                        for elem in root.iter():
                            if elem.tag.lower().endswith("sheet"):
                                state = elem.attrib.get("state", "").lower()
                                if state == "hidden":
                                    hidden_sheet_count += 1
                                elif state == "veryhidden":
                                    very_hidden_sheet_count += 1
                    except ET.ParseError:
                        parse_error = 1

                if name_low.startswith("xl/worksheets/") and name_low.endswith(".xml"):
                    raw_xml = zf.read(zinfo.filename)[:_MAX_MEMBER_READ]
                    try:
                        root = ET.fromstring(raw_xml)
                        for elem in root.iter():
                            if elem.tag.lower().endswith("}f") or elem.tag.lower() == "f":
                                ftext = (elem.text or "").strip()
                                if ftext:
                                    formula_count += 1
                                    if _DANGEROUS_FORMULA_REGEX.search(ftext) or "|" in ftext:
                                        dangerous_formula_count += 1
                    except ET.ParseError:
                        parse_error = 1

                if name_low.endswith(".rels"):
                    raw_xml = zf.read(zinfo.filename)[:_MAX_MEMBER_READ]
                    try:
                        root = ET.fromstring(raw_xml)
                        for elem in root:
                            if elem.attrib.get("TargetMode", "").lower() == "external":
                                target = elem.attrib.get("Target", "").strip()
                                if target:
                                    external_links += 1
                                    if target.lower().startswith(("http://", "https://", "ftp://")):
                                        urls.add(target)
                    except ET.ParseError:
                        parse_error = 1

                if name_low.endswith(".xml") and name_low.startswith("xl/"):
                    raw_xml = zf.read(zinfo.filename)[:_MAX_MEMBER_READ]
                    text = raw_xml.decode("utf-8", errors="ignore")
                    for m in _URL_REGEX.findall(text):
                        if not m.lower().startswith(("http://schemas.", "http://www.w3.org/", "http://purl.org/")):
                            urls.add(m.rstrip(").,;]>"))
    except Exception:
        parse_error = 1

    return {
        "is_ooxml": 1,
        "external_link_count": external_links,
        "external_connection_count": external_connections,
        "has_vba_macro": has_vba_macro,
        "has_xlm_macro": has_xlm_macro,
        "vba_autoexec_count": vba_autoexec_count,
        "formula_count": formula_count,
        "dangerous_formula_count": dangerous_formula_count,
        "hidden_sheet_count": hidden_sheet_count,
        "very_hidden_sheet_count": very_hidden_sheet_count,
        "embedded_object_count": embedded_object_count,
        "activex_count": activex_count,
        "is_encrypted": is_encrypted,
        "parse_error": parse_error,
        "extracted_urls": sorted(urls)[:50],
    }


def _extract_ole2_excel(path: Path) -> Dict[str, Any]:
    raw = path.read_bytes()[: 10 * 1024 * 1024]
    low = raw.lower()
    text = raw.decode("latin-1", errors="ignore")
    urls = sorted({m.rstrip(").,;]>") for m in _URL_REGEX.findall(text)})

    return {
        "is_ooxml": 0,
        "external_link_count": len(urls),
        "external_connection_count": int(b"webquery" in low or b"odbc" in low),
        "has_vba_macro": int(b"_vba_project" in low or b"vba_project" in low),
        "has_xlm_macro": int(b"auto_open" in low and b"exec" in low),
        "vba_autoexec_count": len(_VBA_AUTOEXEC_REGEX.findall(raw)),
        "formula_count": len(re.findall(r"=[A-Z_]+\(", text)),
        "dangerous_formula_count": len(_DANGEROUS_FORMULA_REGEX.findall(text)),
        "hidden_sheet_count": 0,
        "very_hidden_sheet_count": 0,
        "embedded_object_count": len(re.findall(rb"(?:ObjectPool|Ole10Native)", raw, re.IGNORECASE)),
        "activex_count": int(b"activex" in low),
        "is_encrypted": int(b"encryptedpackage" in low or b"encryptioninfo" in low),
        "parse_error": 0,
        "extracted_urls": urls[:50],
    }


def extract_excel_features(file_path: str | Path) -> Dict[str, Any]:
    """Extract static security features from an Excel workbook (.xls, .xlsx, .xlsm)."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Excel file not found: {path}")

    file_size_bytes = path.stat().st_size
    with path.open("rb") as f:
        magic = f.read(8)

    if magic.startswith(b"PK\x03\x04"):
        parsed = _extract_ooxml_excel(path)
    else:
        parsed = _extract_ole2_excel(path)

    indicators: List[str] = []
    if parsed["has_vba_macro"]:
        indicators.append("VBA macro project detected")
    if parsed["has_xlm_macro"]:
        indicators.append("Excel 4.0 (XLM) macro sheet detected")
    if parsed["vba_autoexec_count"] > 0:
        indicators.append("Auto-open macro trigger detected")
    if parsed["dangerous_formula_count"] > 0:
        indicators.append("Dangerous or external-execution formula detected")
    if parsed["hidden_sheet_count"] > 0 or parsed["very_hidden_sheet_count"] > 0:
        indicators.append("Hidden or veryHidden worksheet detected")
    if parsed["external_connection_count"] > 0:
        indicators.append("External data connection detected")
    if parsed["external_link_count"] > 0:
        indicators.append("External link detected")
    if parsed["embedded_object_count"] > 0:
        indicators.append("Embedded object detected")
    if parsed["activex_count"] > 0:
        indicators.append("ActiveX control detected")
    if parsed["is_encrypted"]:
        indicators.append("Encrypted Excel workbook")

    return {
        "format_family": "excel",
        "file_name": path.name,
        "file_size_bytes": float(file_size_bytes),
        "is_ooxml": float(parsed["is_ooxml"]),
        "embedded_url_count": float(len(parsed["extracted_urls"])),
        "external_link_count": float(parsed["external_link_count"]),
        "external_connection_count": float(parsed["external_connection_count"]),
        "has_vba_macro": float(parsed["has_vba_macro"]),
        "has_xlm_macro": float(parsed["has_xlm_macro"]),
        "vba_autoexec_count": float(parsed["vba_autoexec_count"]),
        "formula_count": float(parsed["formula_count"]),
        "dangerous_formula_count": float(parsed["dangerous_formula_count"]),
        "hidden_sheet_count": float(parsed["hidden_sheet_count"]),
        "very_hidden_sheet_count": float(parsed["very_hidden_sheet_count"]),
        "embedded_object_count": float(parsed["embedded_object_count"]),
        "activex_count": float(parsed["activex_count"]),
        "is_encrypted": float(parsed["is_encrypted"]),
        "parse_error": float(parsed["parse_error"]),
        "suspicious_indicator_count": float(len(indicators)),
        "suspicious_indicators": indicators,
        "extracted_urls": parsed["extracted_urls"],
    }

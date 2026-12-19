"""PDF-specific static security feature extractor for SentinelX Model 2.

Preserves the exact CIC-Evasive-PDFMal2022 aligned ML feature schema plus
SentinelX PDF security indicators (embedded URLs, JavaScript, OpenAction,
Additional Actions, Launch actions, embedded files, metadata inconsistencies,
and suspicious PDF object indicators).
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from pypdf import PdfReader
from pypdf.errors import PdfReadError

# Canonical 31 base features from CIC-Evasive-PDFMal2022 (excluding File name & Class)
CIC_BASE_FEATURES: List[str] = [
    "pdfsize",
    "metadata size",
    "pages",
    "xref Length",
    "title characters",
    "isEncrypted",
    "embedded files",
    "images",
    "text",
    "header",
    "obj",
    "endobj",
    "stream",
    "endstream",
    "xref",
    "trailer",
    "startxref",
    "pageno",
    "encrypt",
    "ObjStm",
    "JS",
    "Javascript",
    "AA",
    "OpenAction",
    "Acroform",
    "JBIG2Decode",
    "RichMedia",
    "launch",
    "EmbeddedFile",
    "XFA",
    "Colors",
]

_URL_REGEX = re.compile(
    rb"(?:https?|ftp)://[^\s<>\"'()\[\]{}\x00-\x1f\x7f]+",
    re.IGNORECASE,
)
_HEADER_REGEX = re.compile(rb"%PDF-\d+\.\d+")
_PDF_DATE_REGEX = re.compile(
    r"D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?"
)
_HEX_ESCAPE_REGEX = re.compile(rb"#([0-9A-Fa-f]{2})")


def _decode_pdf_name_obfuscation(raw: bytes) -> bytes:
    """Decode hex-escaped PDF name tokens like /J#61vaScript -> /JavaScript."""
    return _HEX_ESCAPE_REGEX.sub(lambda m: bytes([int(m.group(1), 16)]), raw)


def _count_keyword(raw: bytes, pattern: bytes) -> int:
    return len(re.findall(pattern, raw))


def _parse_pdf_date(date_str: Optional[str]) -> Optional[datetime]:
    if not date_str or not isinstance(date_str, str):
        return None
    m = _PDF_DATE_REGEX.search(date_str)
    if not m:
        return None
    try:
        return datetime(
            int(m.group(1)),
            int(m.group(2) or 1),
            int(m.group(3) or 1),
            int(m.group(4) or 0),
            int(m.group(5) or 0),
            int(m.group(6) or 0),
        )
    except ValueError:
        return None


def _normalize_header(raw_header: str) -> str:
    h = (raw_header or "").strip()
    m = re.match(r"^%PDF-(\d+\.\d+)$", h)
    if m:
        ver = m.group(1)
        if ver in {"1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "2.0"}:
            return f"%PDF-{ver}"
        return "unusual_version"
    if h.startswith("%PDF-"):
        return "malformed_header"
    return "missing_or_invalid"


def _extract_urls_from_reader(reader: PdfReader) -> Tuple[List[str], int]:
    urls: set[str] = set()
    uri_action_count = 0
    try:
        for page in reader.pages:
            annots = page.get("/Annots")
            if not annots:
                continue
            try:
                annot_list = annots.get_object()
            except Exception:
                annot_list = annots
            if not isinstance(annot_list, list):
                continue
            for annot_ref in annot_list:
                try:
                    annot = annot_ref.get_object()
                    action = annot.get("/A")
                    if action:
                        action_obj = action.get_object()
                        if action_obj.get("/S") == "/URI" or "/URI" in action_obj:
                            uri_action_count += 1
                            uri_val = action_obj.get("/URI")
                            if uri_val:
                                urls.add(str(uri_val).strip())
                except Exception:
                    continue
    except Exception:
        pass
    return sorted(urls), uri_action_count


def _check_metadata_inconsistencies(
    raw_header: str,
    reader: Optional[PdfReader],
    obj_count: int,
    endobj_count: int,
    stream_count: int,
    endstream_count: int,
    parse_error: bool,
) -> Tuple[List[str], int]:
    issues: List[str] = []
    if parse_error:
        issues.append("pdf_parser_error")
    if not re.match(r"^%PDF-(1\.[0-7]|2\.0)$", raw_header.strip()):
        issues.append("invalid_or_nonstandard_header")
    if obj_count != endobj_count:
        issues.append("mismatched_obj_endobj_counts")
    if stream_count != endstream_count:
        issues.append("mismatched_stream_endstream_counts")

    if reader is not None:
        try:
            meta = reader.metadata or {}
            creation_raw = meta.get("/CreationDate")
            mod_raw = meta.get("/ModDate")
            creation_dt = _parse_pdf_date(str(creation_raw)) if creation_raw else None
            mod_dt = _parse_pdf_date(str(mod_raw)) if mod_raw else None

            if creation_raw and creation_dt is None:
                issues.append("malformed_creation_date")
            if mod_raw and mod_dt is None:
                issues.append("malformed_mod_date")
            if creation_dt and mod_dt and mod_dt < creation_dt:
                issues.append("mod_date_before_creation_date")

            now = datetime.now()
            if creation_dt and creation_dt.year > now.year + 1:
                issues.append("future_creation_date")
            if mod_dt and mod_dt.year > now.year + 1:
                issues.append("future_mod_date")

            if len(meta) == 0:
                issues.append("missing_metadata_dictionary")
        except Exception:
            issues.append("unreadable_metadata")

    return issues, len(issues)


def extract_pdf_features(pdf_path: str | Path) -> Dict[str, Any]:
    """Extract all ML and static security features from a PDF file."""
    path = Path(pdf_path)
    if not path.is_file():
        raise FileNotFoundError(f"PDF file not found: {path}")

    raw_bytes = path.read_bytes()
    file_size_bytes = len(raw_bytes)
    pdfsize_kb = round(file_size_bytes / 1024.0, 2)
    decoded_bytes = _decode_pdf_name_obfuscation(raw_bytes)

    header_match = _HEADER_REGEX.search(raw_bytes[:1024])
    raw_header = header_match.group(0).decode("ascii", errors="ignore") if header_match else ""

    obj_count = _count_keyword(raw_bytes, rb"\b\d+\s+\d+\s+obj\b")
    endobj_count = _count_keyword(raw_bytes, rb"\bendobj\b")
    stream_count = _count_keyword(raw_bytes, rb"(?<!end)\bstream\b")
    endstream_count = _count_keyword(raw_bytes, rb"\bendstream\b")
    xref_count = _count_keyword(raw_bytes, rb"(?<!start)\bxref\b")
    trailer_count = _count_keyword(raw_bytes, rb"\btrailer\b")
    startxref_count = _count_keyword(raw_bytes, rb"\bstartxref\b")
    pageno_count = _count_keyword(decoded_bytes, rb"/Page\b(?!s)")
    encrypt_count = _count_keyword(decoded_bytes, rb"/Encrypt\b")
    objstm_count = _count_keyword(decoded_bytes, rb"/ObjStm\b")
    js_count = _count_keyword(decoded_bytes, rb"/JS\b")
    javascript_count = _count_keyword(decoded_bytes, rb"/JavaScript\b")
    aa_count = _count_keyword(decoded_bytes, rb"/AA\b")
    openaction_count = _count_keyword(decoded_bytes, rb"/OpenAction\b")
    acroform_count = _count_keyword(decoded_bytes, rb"/AcroForm\b")
    jbig2_count = _count_keyword(decoded_bytes, rb"/JBIG2Decode\b")
    richmedia_count = _count_keyword(decoded_bytes, rb"/RichMedia\b")
    launch_count = _count_keyword(decoded_bytes, rb"/Launch\b")
    embeddedfile_count = _count_keyword(decoded_bytes, rb"/EmbeddedFile\b")
    xfa_count = _count_keyword(decoded_bytes, rb"/XFA\b")
    colors_count = _count_keyword(decoded_bytes, rb"/Colors\s*>\s*2\^24")
    uri_raw_count = _count_keyword(decoded_bytes, rb"/URI\b")

    raw_urls = {
        m.decode("utf-8", errors="ignore").rstrip(").,;]>")
        for m in _URL_REGEX.findall(raw_bytes)
    }

    xref_length = 0
    for m in re.finditer(rb"xref\s+\d+\s+(\d+)", raw_bytes):
        try:
            xref_length += int(m.group(1))
        except ValueError:
            pass

    pages_count = pageno_count
    metadata_size = 0
    title_chars = 0
    is_encrypted = 1 if encrypt_count > 0 else 0
    embedded_files_struct = embeddedfile_count
    images_count = _count_keyword(decoded_bytes, rb"/Subtype\s*/Image\b")
    text_status = "No"
    parsed_urls: List[str] = []
    uri_annot_count = 0
    parse_error = False
    reader: Optional[PdfReader] = None

    try:
        reader = PdfReader(str(path), strict=False)
        is_encrypted = 1 if reader.is_encrypted else is_encrypted
        if not reader.is_encrypted:
            pages_count = len(reader.pages)
            meta = reader.metadata
            if meta:
                meta_str = " ".join(f"{k}:{v}" for k, v in meta.items() if v is not None)
                metadata_size = len(meta_str.encode("utf-8", errors="ignore"))
                title = meta.get("/Title")
                if title:
                    title_chars = len(str(title))
            try:
                if hasattr(reader, "attachments") and reader.attachments:
                    embedded_files_struct = max(embedded_files_struct, len(reader.attachments))
            except Exception:
                pass

            extracted_chars = 0
            text_urls: set[str] = set()
            for idx, page in enumerate(reader.pages):
                if idx >= 50:
                    break
                try:
                    txt = page.extract_text() or ""
                    extracted_chars += len(txt.strip())
                    for m in _URL_REGEX.findall(txt.encode("utf-8", errors="ignore")):
                        text_urls.add(m.decode("utf-8", errors="ignore").rstrip(").,;]>\"'"))
                except Exception:
                    continue
            if extracted_chars >= 20:
                text_status = "Yes"
            elif extracted_chars > 0:
                text_status = "unclear"
            else:
                text_status = "No"

            annot_urls, uri_annot_count = _extract_urls_from_reader(reader)
            parsed_urls = sorted(text_urls.union(annot_urls))
        else:
            text_status = "unclear"
    except (PdfReadError, Exception):
        parse_error = True
        text_status = "unclear"

    all_urls = sorted(raw_urls.union(parsed_urls))
    uri_action_count = max(uri_raw_count, uri_annot_count)

    inconsistency_list, inconsistency_count = _check_metadata_inconsistencies(
        raw_header=raw_header,
        reader=reader,
        obj_count=obj_count,
        endobj_count=endobj_count,
        stream_count=stream_count,
        endstream_count=endstream_count,
        parse_error=parse_error,
    )

    suspicious_indicators: List[str] = []
    if js_count > 0 or javascript_count > 0:
        suspicious_indicators.append("javascript_objects")
    if openaction_count > 0:
        suspicious_indicators.append("open_action")
    if aa_count > 0:
        suspicious_indicators.append("additional_actions")
    if launch_count > 0:
        suspicious_indicators.append("launch_action")
    if embeddedfile_count > 0 or embedded_files_struct > 0:
        suspicious_indicators.append("embedded_files")
    if objstm_count > 0:
        suspicious_indicators.append("object_streams")
    if jbig2_count > 0:
        suspicious_indicators.append("jbig2_decode")
    if richmedia_count > 0:
        suspicious_indicators.append("rich_media")
    if xfa_count > 0:
        suspicious_indicators.append("xfa_forms")
    if is_encrypted:
        suspicious_indicators.append("encrypted_pdf")

    return {
        "format_family": "pdf",
        "pdfsize": float(pdfsize_kb),
        "metadata size": float(metadata_size),
        "pages": float(pages_count),
        "xref Length": float(xref_length),
        "title characters": float(title_chars),
        "isEncrypted": float(is_encrypted),
        "embedded files": float(embedded_files_struct),
        "images": float(images_count),
        "text": text_status,
        "header": raw_header if raw_header else "invalid",
        "obj": float(obj_count),
        "endobj": float(endobj_count),
        "stream": float(stream_count),
        "endstream": float(endstream_count),
        "xref": float(xref_count),
        "trailer": float(trailer_count),
        "startxref": float(startxref_count),
        "pageno": float(pageno_count),
        "encrypt": float(encrypt_count),
        "ObjStm": float(objstm_count),
        "JS": float(js_count),
        "Javascript": float(javascript_count),
        "AA": float(aa_count),
        "OpenAction": float(openaction_count),
        "Acroform": float(acroform_count),
        "JBIG2Decode": float(jbig2_count),
        "RichMedia": float(richmedia_count),
        "launch": float(launch_count),
        "EmbeddedFile": float(embeddedfile_count),
        "XFA": float(xfa_count),
        "Colors": float(colors_count),
        "file_name": path.name,
        "file_size_bytes": file_size_bytes,
        "embedded_url_count": len(all_urls),
        "uri_action_count": uri_action_count,
        "extracted_urls": all_urls[:50],
        "has_open_action": int(openaction_count > 0),
        "has_additional_actions": int(aa_count > 0),
        "has_launch_action": int(launch_count > 0),
        "metadata_inconsistency_count": inconsistency_count,
        "metadata_inconsistencies": inconsistency_list,
        "suspicious_indicator_count": len(suspicious_indicators),
        "suspicious_indicators": suspicious_indicators,
        "normalized_header": _normalize_header(raw_header),
    }

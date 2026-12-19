"""Automatic document format detection, magic-byte verification & safety checks.

Identifies supported document formats by inspecting BOTH file extension and
actual binary signature/internal content. Detects extension mismatches,
corrupted files, unsupported formats, and renamed executables (PE/ELF/Mach-O/
scripts) so they are never treated as benign documents.
"""

from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Security resource limits
MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024  # 50 MB hard cap for static analysis
MAX_ZIP_MEMBERS = 2000
MAX_ZIP_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MB zip-bomb cap

# Supported extensions -> canonical format family & type
SUPPORTED_EXTENSIONS: Dict[str, Tuple[str, str]] = {
    ".pdf": ("pdf", "PDF"),
    ".doc": ("word", "DOC"),
    ".docx": ("word", "DOCX"),
    ".docm": ("word", "DOCM"),
    ".xls": ("excel", "XLS"),
    ".xlsx": ("excel", "XLSX"),
    ".xlsm": ("excel", "XLSM"),
    ".csv": ("csv", "CSV"),
    ".ppt": ("ppt", "PPT"),
    ".pptx": ("ppt", "PPTX"),
    ".pptm": ("ppt", "PPTM"),
    ".txt": ("text", "TXT"),
    ".rtf": ("rtf", "RTF"),
}

# Known executable / binary signatures that must NEVER be treated as documents
EXECUTABLE_SIGNATURES: List[Tuple[bytes, str]] = [
    (b"MZ", "Windows PE executable/DLL (MZ)"),
    (b"\x7fELF", "Linux ELF executable"),
    (b"\xfe\xed\xfa\xce", "Mach-O 32-bit executable"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit executable"),
    (b"\xce\xfa\xed\xfe", "Mach-O 32-bit LE executable"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit LE executable"),
    (b"\xca\xfe\xba\xbe", "Java class / Mach-O universal binary"),
    (b"#!/", "Shell/script executable shebang"),
    (b"#!", "Script executable shebang"),
    (b"MSCF", "Windows CAB archive"),
]

OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
ZIP_MAGIC = b"PK\x03\x04"
PDF_MAGIC = b"%PDF-"
RTF_MAGIC = b"{\\rtf"


def _compute_sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def validate_safe_path(file_path: str | Path) -> Path:
    """Validate path against null-byte injection and ensure it resolves to a regular file."""
    raw_str = str(file_path)
    if "\x00" in raw_str:
        raise ValueError("Invalid file path containing null byte.")
    path = Path(raw_str).resolve()
    if not path.exists():
        raise FileNotFoundError(f"Document not found: {path}")
    if not path.is_file():
        raise ValueError(f"Target path is not a regular file: {path}")
    return path


def _inspect_zip_ooxml(path: Path) -> Dict[str, Any]:
    """Safely inspect a ZIP container to determine OOXML format and check zip safety."""
    info: Dict[str, Any] = {
        "valid_zip": False,
        "detected_type": "ZIP",
        "detected_family": "unsupported",
        "has_vba_macro": False,
        "corrupted": False,
        "zip_bomb_suspected": False,
        "path_traversal_in_zip": False,
        "error": None,
    }
    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = zf.namelist()
            if len(names) > MAX_ZIP_MEMBERS:
                info["zip_bomb_suspected"] = True
                info["error"] = f"ZIP exceeds member limit ({len(names)} > {MAX_ZIP_MEMBERS})"
                return info

            total_uncompressed = 0
            for zinfo in zf.infolist():
                total_uncompressed += zinfo.file_size
                if ".." in zinfo.filename.replace("\\", "/").split("/") or zinfo.filename.startswith(("/", "\\")):
                    info["path_traversal_in_zip"] = True
                if total_uncompressed > MAX_ZIP_UNCOMPRESSED_BYTES:
                    info["zip_bomb_suspected"] = True
                    info["error"] = "ZIP uncompressed size exceeds safety limit (potential zip bomb)"
                    return info

            info["valid_zip"] = True
            lower_names = {n.lower() for n in names}

            has_word = any(n.startswith("word/") for n in lower_names)
            has_excel = any(n.startswith("xl/") for n in lower_names)
            has_ppt = any(n.startswith("ppt/") for n in lower_names)
            has_vba = any(n.endswith("vbaproject.bin") for n in lower_names)
            info["has_vba_macro"] = has_vba

            if has_word:
                info["detected_family"] = "word"
                info["detected_type"] = "DOCM" if has_vba else "DOCX"
            elif has_excel:
                info["detected_family"] = "excel"
                info["detected_type"] = "XLSM" if has_vba else "XLSX"
            elif has_ppt:
                info["detected_family"] = "ppt"
                info["detected_type"] = "PPTM" if has_vba else "PPTX"
            else:
                info["detected_family"] = "unsupported"
                info["detected_type"] = "ZIP_ARCHIVE"
    except zipfile.BadZipFile as exc:
        info["corrupted"] = True
        info["error"] = f"Corrupted ZIP/OOXML container: {exc}"
    except Exception as exc:
        info["corrupted"] = True
        info["error"] = f"Error inspecting ZIP container: {exc}"
    return info


def _inspect_ole2_format(raw_head: bytes, claimed_ext: str) -> Tuple[str, str]:
    """Identify legacy OLE2 binary Office format (DOC / XLS / PPT) from stream markers."""
    lower = raw_head.lower()
    if b"w\x00o\x00r\x00d\x00d\x00o\x00c\x00u\x00m\x00e\x00n\x00t" in lower or b"worddocument" in lower:
        return "word", "DOC"
    if b"w\x00o\x00r\x00k\x00b\x00o\x00o\x00k" in lower or b"b\x00o\x00o\x00k" in lower or b"workbook" in lower:
        return "excel", "XLS"
    if b"p\x00o\x00w\x00e\x00r\x00p\x00o\x00i\x00n\x00t" in lower or b"powerpoint document" in lower:
        return "ppt", "PPT"
    # Fallback to claimed legacy Office extension if valid OLE2 container
    if claimed_ext == ".doc":
        return "word", "DOC"
    if claimed_ext == ".xls":
        return "excel", "XLS"
    if claimed_ext == ".ppt":
        return "ppt", "PPT"
    return "unsupported", "OLE2_UNKNOWN"


def _looks_like_text(sample: bytes) -> bool:
    """Heuristically determine whether a byte sample is valid plain text."""
    if not sample:
        return False
    if b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError:
        printable = sum(
            1 for b in sample if b in (9, 10, 13) or 32 <= b <= 126 or b >= 160
        )
        return (printable / len(sample)) >= 0.90


def _looks_like_csv(sample: bytes) -> bool:
    """Check if text content appears structured as delimiter-separated values."""
    try:
        text = sample.decode("utf-8", errors="ignore")
    except Exception:
        return False
    lines = [ln for ln in text.splitlines() if ln.strip()][:10]
    if not lines:
        return False
    return any("," in ln or ";" in ln or "\t" in ln for ln in lines)


def detect_file(file_path: str | Path) -> Dict[str, Any]:
    """Automatically identify document type, verify signature, and detect anomalies.

    Returns a structured inspection dictionary containing:
      - filename, path, sha256, file_size_bytes
      - claimed_extension, claimed_type, claimed_family
      - detected_type, detected_family
      - is_supported, is_corrupted, is_executable, extension_mismatch
      - security_flags (list of human-readable issues)
      - rejection_reason (if unsupported, corrupted, oversized, or disguised executable)
    """
    path = validate_safe_path(file_path)
    file_size = path.stat().st_size
    sha256 = _compute_sha256(path)
    claimed_ext = path.suffix.lower()
    claimed_family, claimed_type = SUPPORTED_EXTENSIONS.get(
        claimed_ext, ("unsupported", claimed_ext.lstrip(".").upper() or "UNKNOWN")
    )

    security_flags: List[str] = []
    result: Dict[str, Any] = {
        "filename": path.name,
        "path": str(path),
        "sha256": sha256,
        "file_size_bytes": file_size,
        "claimed_extension": claimed_ext,
        "claimed_type": claimed_type,
        "claimed_family": claimed_family,
        "detected_type": "UNKNOWN",
        "detected_family": "unsupported",
        "is_supported": False,
        "is_corrupted": False,
        "is_executable": False,
        "extension_mismatch": False,
        "security_flags": security_flags,
        "rejection_reason": None,
    }

    # 1. File size limits & empty file check
    if file_size == 0:
        result["is_corrupted"] = True
        result["rejection_reason"] = "File is empty (0 bytes)."
        security_flags.append("Empty or truncated file")
        return result

    if file_size > MAX_FILE_SIZE_BYTES:
        result["rejection_reason"] = (
            f"File exceeds maximum analysis size limit "
            f"({file_size:,} > {MAX_FILE_SIZE_BYTES:,} bytes)."
        )
        security_flags.append("File exceeds static analysis size limit")
        return result

    # 2. Read header & sample bytes
    with path.open("rb") as f:
        head = f.read(65536)

    # 3. Block renamed executables immediately
    for sig, desc in EXECUTABLE_SIGNATURES:
        if head.startswith(sig):
            result["is_executable"] = True
            result["detected_type"] = "EXECUTABLE"
            result["detected_family"] = "executable"
            result["extension_mismatch"] = claimed_ext in SUPPORTED_EXTENSIONS
            security_flags.append(f"Renamed or disguised executable detected: {desc}")
            if result["extension_mismatch"]:
                security_flags.append(
                    f"Extension mismatch: claimed {claimed_ext} but binary header is {desc}"
                )
            result["rejection_reason"] = (
                f"Executable binary ({desc}) rejected; executables cannot be treated as documents."
            )
            return result

    # 4. Identify actual content format by signature
    if PDF_MAGIC in head[:1024]:
        result["detected_family"] = "pdf"
        result["detected_type"] = "PDF"
    elif head.lstrip().startswith(RTF_MAGIC):
        result["detected_family"] = "rtf"
        result["detected_type"] = "RTF"
    elif head.startswith(ZIP_MAGIC):
        zip_info = _inspect_zip_ooxml(path)
        if zip_info["zip_bomb_suspected"]:
            result["is_corrupted"] = True
            security_flags.append("Potential ZIP bomb detected in OOXML container")
            result["rejection_reason"] = zip_info["error"]
            return result
        if zip_info["path_traversal_in_zip"]:
            security_flags.append("Path traversal entry detected inside ZIP container")
        if zip_info["corrupted"]:
            result["is_corrupted"] = True
            security_flags.append(zip_info["error"] or "Corrupted OOXML/ZIP file")
            result["rejection_reason"] = zip_info["error"]
            return result
        result["detected_family"] = zip_info["detected_family"]
        result["detected_type"] = zip_info["detected_type"]
        if zip_info["has_vba_macro"] and claimed_ext in {".docx", ".xlsx", ".pptx"}:
            security_flags.append(
                f"Macro-enabled content (vbaProject.bin) hidden inside non-macro extension {claimed_ext}"
            )
    elif head.startswith(OLE2_MAGIC):
        fam, ftype = _inspect_ole2_format(head, claimed_ext)
        result["detected_family"] = fam
        result["detected_type"] = ftype
    elif _looks_like_text(head[:4096]):
        if claimed_ext == ".csv":
            result["detected_family"] = "csv"
            result["detected_type"] = "CSV"
        elif claimed_ext == ".txt":
            result["detected_family"] = "text"
            result["detected_type"] = "TXT"
        elif _looks_like_csv(head[:4096]) and claimed_ext not in SUPPORTED_EXTENSIONS:
            result["detected_family"] = "csv"
            result["detected_type"] = "CSV"
        else:
            result["detected_family"] = "text"
            result["detected_type"] = "TXT"
    else:
        # Unknown binary content
        if claimed_ext in SUPPORTED_EXTENSIONS:
            result["is_corrupted"] = True
            result["detected_type"] = "CORRUPTED_OR_UNKNOWN"
            security_flags.append(
                f"File content does not match expected {claimed_type} signature (corrupted or invalid)"
            )
            result["rejection_reason"] = (
                f"Corrupted or unrecognized binary content for claimed {claimed_ext} file."
            )
        else:
            result["detected_type"] = "UNSUPPORTED"
            security_flags.append(f"Unsupported file format: {claimed_ext or 'no extension'}")
            result["rejection_reason"] = f"Unsupported file format: {claimed_ext or 'unknown'}"
        return result

    # 5. Check extension vs detected content mismatch
    if claimed_ext in SUPPORTED_EXTENSIONS:
        # Allow DOCX vs DOCM mismatch to be flagged explicitly (macro smuggling!)
        if result["detected_family"] != claimed_family:
            result["extension_mismatch"] = True
            security_flags.append(
                f"Extension mismatch: claimed {claimed_type} ({claimed_ext}) "
                f"but actual content is {result['detected_type']}"
            )
        elif (
            claimed_type in {"DOCX", "XLSX", "PPTX"}
            and result["detected_type"] in {"DOCM", "XLSM", "PPTM"}
        ):
            result["extension_mismatch"] = True
            security_flags.append(
                f"Extension mismatch: claimed macro-free {claimed_type} but contains macros ({result['detected_type']})"
            )
        elif (
            claimed_type in {"DOC", "XLS", "PPT"}
            and result["detected_type"] in {"DOCX", "DOCM", "XLSX", "XLSM", "PPTX", "PPTM"}
        ) or (
            claimed_type in {"DOCX", "DOCM", "XLSX", "XLSM", "PPTX", "PPTM"}
            and result["detected_type"] in {"DOC", "XLS", "PPT"}
        ):
            result["extension_mismatch"] = True
            security_flags.append(
                f"Extension mismatch: claimed {claimed_type} but actual container is {result['detected_type']}"
            )
    else:
        # Unsupported extension even if content looks like zip/text
        result["is_supported"] = False
        result["rejection_reason"] = (
            f"Unsupported file extension '{claimed_ext or '(none)'}' "
            f"(detected content: {result['detected_type']})."
        )
        security_flags.append(f"Unsupported file extension: {claimed_ext or '(none)'}")
        return result

    # 6. Final supported flag
    if result["detected_family"] in {"pdf", "word", "excel", "ppt", "csv", "text", "rtf"}:
        result["is_supported"] = True
    else:
        result["is_supported"] = False
        result["rejection_reason"] = (
            f"Unsupported detected content format: {result['detected_type']}"
        )

    return result


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) < 2:
        print("Usage: python -m model2.file_detector <path_to_file>")
        sys.exit(1)

    print(json.dumps(detect_file(sys.argv[1]), indent=2))

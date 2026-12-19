"""Downloaded file inspection (Feature 14, Member 2).

Inspects files for:
  * File type via magic-byte header signatures (PE/EXE/DLL, MSI/OLE2, ZIP/APK/JAR,
    PDF, ELF, Mach-O, LNK, scripts ...) and mismatch against filename extension
  * Double-extension masquerading (e.g. ``invoice.pdf.exe``)
  * Cryptographic hashes (MD5, SHA-1, SHA-256)
  * File Shannon entropy (flags packed/encrypted payloads > 7.2)
  * Windows PE static metadata via ``pefile`` (imports of high-risk APIs,
    suspicious section entropy, Authenticode security table presence)
  * Android APK structure check (``AndroidManifest.xml`` + ``classes.dex`` inside ZIP)
  * Windows Authenticode digital signature status (valid / unsigned / invalid)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import subprocess
import sys
import zipfile
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .lexicon import lexicon

try:
    import pefile as _pefile
except Exception:
    _pefile = None

MAGIC_SIGNATURES: list[tuple[bytes, str]] = [
    (b"MZ", "PE/Windows Executable (EXE/DLL/SYS)"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE2 Compound Document (MSI/DOC/XLS)"),
    (b"PK\x03\x04", "ZIP Archive (ZIP/APK/JAR/DOCX)"),
    (b"%PDF-", "PDF Document"),
    (b"\x7fELF", "ELF Executable (Linux)"),
    (b"\xca\xfe\xba\xbe", "Java Class / Universal Mach-O"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit Executable"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "Windows Shortcut (LNK)"),
    (b"Rar!\x1a\x07", "RAR Archive"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip Archive"),
    (b"\x1f\x8b", "GZIP Archive"),
]

SUSPICIOUS_PE_IMPORTS = {
    "VirtualAlloc", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
    "NtUnmapViewOfSection", "SetWindowsHookExA", "SetWindowsHookExW",
    "URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenUrlA", "InternetOpenUrlW",
    "ShellExecuteA", "ShellExecuteW", "WinExec", "IsDebuggerPresent", "CryptEncrypt",
}

TEXT_SCRIPT_EXTS = {"ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "hta", "wsf", "sh", "py", "reg"}


@dataclass
class FileInspectionReport:
    path: str
    filename: str
    size_bytes: int
    extension: str
    detected_type: str
    md5: str
    sha1: str
    sha256: str
    entropy: float
    risk_score: float
    decision: str               # allow | warn | block
    reasons: list[str] = field(default_factory=list)
    double_extension: bool = False
    extension_mismatch: bool = False
    signature: dict = field(default_factory=dict)
    pe_info: dict = field(default_factory=dict)
    archive_info: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def _file_hashes_and_entropy(path: Path) -> tuple[str, str, str, float, bytes]:
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    counts = Counter()
    total = 0
    header = b""
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1 << 16)
            if not chunk:
                break
            if not header:
                header = chunk[:64]
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
            counts.update(chunk)
            total += len(chunk)
    entropy = 0.0
    if total > 0:
        entropy = -sum((c / total) * math.log2(c / total) for c in counts.values())
    return md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest(), round(entropy, 4), header


def _detect_magic(header: bytes, ext: str) -> str:
    for sig, label in MAGIC_SIGNATURES:
        if header.startswith(sig):
            return label
    if ext in TEXT_SCRIPT_EXTS:
        return f"Script ({ext.upper()})"
    try:
        header.decode("utf-8")
        return "Text / Unknown"
    except UnicodeDecodeError:
        return "Binary / Unknown"


def _inspect_pe(path: Path) -> dict:
    if _pefile is None:
        return {}
    try:
        pe = _pefile.PE(str(path), fast_load=False)
        try:
            sections = [
                {
                    "name": s.Name.decode("ascii", errors="ignore").rstrip("\x00"),
                    "entropy": round(s.get_entropy(), 3),
                    "size": int(s.SizeOfRawData),
                }
                for s in pe.sections
            ]
            flagged_imports: list[str] = []
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    for imp in entry.imports:
                        name = imp.name.decode("ascii", errors="ignore") if imp.name else ""
                        if name in SUSPICIOUS_PE_IMPORTS:
                            flagged_imports.append(name)
            sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
                _pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
            ]
            return {
                "is_dll": bool(pe.is_dll()),
                "is_exe": bool(pe.is_exe()),
                "has_embedded_signature_table": bool(sec_dir.VirtualAddress and sec_dir.Size),
                "sections": sections[:10],
                "suspicious_imports": sorted(set(flagged_imports)),
            }
        finally:
            pe.close()
    except Exception as exc:
        return {"error": str(exc)}


def _inspect_zip(path: Path) -> dict:
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            is_apk = "AndroidManifest.xml" in names and any(n.endswith(".dex") for n in names)
            is_jar = "META-INF/MANIFEST.MF" in names and any(n.endswith(".class") for n in names)
            lex = lexicon()
            nested_exec = [
                n for n in names if "." in n and n.rsplit(".", 1)[-1].lower() in lex["executable_extensions"]
            ]
            return {
                "entry_count": len(names),
                "is_apk": is_apk,
                "is_jar": is_jar,
                "nested_executables": nested_exec[:20],
            }
    except Exception:
        return {}


def _check_authenticode(path: Path) -> dict:
    """Query Windows Authenticode signature status (only on Windows)."""
    if sys.platform != "win32":
        return {"status": "unavailable", "note": "Authenticode check is Windows-only"}
    escaped = str(path).replace("'", "''")
    ps = (
        f"$s = Get-AuthenticodeSignature -LiteralPath '{escaped}'; "
        "@{Status=$s.Status.ToString(); Subject=if($s.SignerCertificate){$s.SignerCertificate.Subject}else{$null}; "
        "Thumbprint=if($s.SignerCertificate){$s.SignerCertificate.Thumbprint}else{$null}} | ConvertTo-Json -Compress"
    )
    try:
        out = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command", ps],
            stderr=subprocess.DEVNULL,
            timeout=6,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return json.loads(out.decode("utf-8", errors="ignore").strip() or "{}")
    except Exception as exc:
        return {"status": "error", "error": str(exc)}


def inspect_file(path: str | Path, check_signature: bool = True) -> FileInspectionReport:
    p = Path(path)
    lex = lexicon()
    size = p.stat().st_size
    parts = p.name.lower().split(".")
    ext = parts[-1] if len(parts) > 1 else ""
    md5, sha1, sha256, entropy, header = _file_hashes_and_entropy(p)
    detected = _detect_magic(header, ext)

    reasons: list[str] = []
    risk = 0.05

    # Double extension check (e.g. report.pdf.exe, invoice.docx.scr)
    double_ext = False
    if len(parts) >= 3 and ext in lex["executable_extensions"]:
        prev_ext = parts[-2]
        if prev_ext in {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt", "zip", "mp3", "mp4"}:
            double_ext = True
            risk = max(risk, 0.92)
            reasons.append(f"Double-extension masquerading detected (.{prev_ext}.{ext})")

    # Extension vs magic mismatch
    mismatch = False
    if header.startswith(b"MZ") and ext not in {"exe", "dll", "sys", "scr", "com", "cpl", "ocx", "efi", "drv", "pyd"}:
        mismatch = True
        risk = max(risk, 0.90)
        reasons.append(f"Executable PE binary disguised with '.{ext or 'none'}' extension")

    pe_info: dict = {}
    archive_info: dict = {}
    sig_info: dict = {}

    if header.startswith(b"MZ"):
        pe_info = _inspect_pe(p)
        risk = max(risk, 0.55)
        reasons.append("Windows executable binary (PE) downloaded")
        if pe_info.get("suspicious_imports"):
            risk = max(risk, 0.78)
            reasons.append(f"Suspicious Windows API imports: {', '.join(pe_info['suspicious_imports'][:6])}")
        if entropy > 7.2:
            risk = max(risk, 0.80)
            reasons.append(f"High binary entropy ({entropy:.2f}) — likely packed or obfuscated")
    elif header.startswith(b"PK\x03\x04"):
        archive_info = _inspect_zip(p)
        if archive_info.get("is_apk"):
            detected = "Android Package (APK)"
            risk = max(risk, 0.65)
            reasons.append("Android APK installer package detected")
        elif archive_info.get("is_jar"):
            detected = "Java Archive (JAR)"
            risk = max(risk, 0.62)
            reasons.append("Executable Java JAR archive detected")
        elif archive_info.get("nested_executables"):
            risk = max(risk, 0.72)
            reasons.append(f"Archive contains executable payload(s): {', '.join(archive_info['nested_executables'][:3])}")
    elif ext == "msi" or (header.startswith(b"\xd0\xcf\x11\xe0") and ext == "msi"):
        detected = "Windows Installer (MSI)"
        risk = max(risk, 0.60)
        reasons.append("Windows MSI installer package detected")
    elif ext in lex["executable_extensions"]:
        risk = max(risk, 0.65)
        reasons.append(f"High-risk executable/script file extension (.{ext})")
    elif ext in lex["document_macro_extensions"]:
        risk = max(risk, 0.50)
        reasons.append(f"Macro-capable Office document (.{ext})")

    if check_signature and (header.startswith(b"MZ") or ext in {"exe", "msi", "dll", "ps1", "cab", "cat"}):
        sig_info = _check_authenticode(p)
        status = sig_info.get("Status") or sig_info.get("status", "")
        if status == "Valid":
            reasons.append(f"Valid Authenticode signature ({sig_info.get('Subject', 'verified publisher')})")
            if not double_ext and not mismatch and not pe_info.get("suspicious_imports"):
                risk = min(risk, 0.25)
        elif status == "NotSigned":
            risk = max(risk, 0.72)
            reasons.append("Executable is digitally unsigned (NotSigned)")
        elif status in ("HashMismatch", "NotTrusted", "UnknownError"):
            risk = max(risk, 0.95)
            reasons.append(f"Invalid/tampered digital signature ({status})")

    decision = "block" if risk >= 0.85 else ("warn" if risk >= 0.50 else "allow")
    if not reasons:
        reasons.append("Standard non-executable file; no suspicious static indicators")

    return FileInspectionReport(
        path=str(p.resolve()),
        filename=p.name,
        size_bytes=size,
        extension=ext,
        detected_type=detected,
        md5=md5,
        sha1=sha1,
        sha256=sha256,
        entropy=entropy,
        risk_score=round(risk, 4),
        decision=decision,
        reasons=reasons,
        double_extension=double_ext,
        extension_mismatch=mismatch,
        signature=sig_info,
        pe_info=pe_info,
        archive_info=archive_info,
    )


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description="Inspect a downloaded file for security risks")
    ap.add_argument("file", help="Path to file to inspect")
    ap.add_argument("--no-sig", action="store_true", help="Skip Authenticode signature lookup")
    args = ap.parse_args(argv)
    print(json.dumps(inspect_file(args.file, check_signature=not args.no_sig).to_dict(), indent=2))


if __name__ == "__main__":
    main()

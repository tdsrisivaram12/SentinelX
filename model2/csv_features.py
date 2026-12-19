"""CSV (.csv) static security feature extractor for SentinelX Model 2.

Detects suspicious external URLs, spreadsheet formula injection patterns
(=, +, -, @, tab/CR-prefixed formulas), dangerous spreadsheet functions
(CMD, POWERSHELL, WEBSERVICE, IMPORTXML, DDE, HYPERLINK), and external
workbook/UNC reference patterns.
"""

from __future__ import annotations

import csv
import io
import re
from pathlib import Path
from typing import Any, Dict, List, Set

_URL_REGEX = re.compile(
    r"(?:https?|ftp)://[^\s<>\"'()\[\]{}\x00-\x1f\x7f]+",
    re.IGNORECASE,
)
_FORMULA_PREFIX_REGEX = re.compile(r"^[\t\r\n]*[=+\-@]")
_DANGEROUS_FUNC_REGEX = re.compile(
    r"(?:CMD|POWERSHELL|WEBSERVICE|IMPORTXML|IMPORTDATA|IMPORTRANGE|HYPERLINK|"
    r"DDE|EXEC|SHELL|SYSTEM|CALL|REGISTER|MSHTA|WSCRIPT|CERTUTIL)",
    re.IGNORECASE,
)
_EXTERNAL_REF_REGEX = re.compile(
    r"(?:'\[[^\]]+\]|\\\\[a-zA-Z0-9_.-]+\\[a-zA-Z0-9_.$ -]+|file://)",
    re.IGNORECASE,
)
_MAX_CSV_READ_BYTES = 5 * 1024 * 1024  # 5 MB safety limit
_MAX_CSV_ROWS = 50000


def extract_csv_features(file_path: str | Path) -> Dict[str, Any]:
    """Extract static security features from a CSV file."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"CSV file not found: {path}")

    file_size_bytes = path.stat().st_size
    raw = path.read_bytes()[:_MAX_CSV_READ_BYTES]
    text = raw.decode("utf-8", errors="replace")

    urls: Set[str] = set()
    row_count = 0
    cell_count = 0
    formula_injection_count = 0
    dangerous_formula_count = 0
    external_ref_count = 0
    parse_error = 0

    try:
        reader = csv.reader(io.StringIO(text))
        for row in reader:
            row_count += 1
            if row_count > _MAX_CSV_ROWS:
                break
            for cell in row:
                cell_count += 1
                stripped = cell.strip()
                if not stripped:
                    continue

                for m in _URL_REGEX.findall(stripped):
                    urls.add(m.rstrip(").,;]>\"'"))

                is_formula_like = bool(_FORMULA_PREFIX_REGEX.match(cell))
                # Exclude plain negative numbers like "-12.5" or "+100" from formula injection
                if is_formula_like and re.match(r"^[+-]\d+(?:\.\d+)?$", stripped):
                    is_formula_like = False

                if is_formula_like:
                    formula_injection_count += 1
                    if _DANGEROUS_FUNC_REGEX.search(stripped) or "|" in stripped or "!" in stripped:
                        dangerous_formula_count += 1

                if _EXTERNAL_REF_REGEX.search(stripped):
                    external_ref_count += 1
    except Exception:
        parse_error = 1

    indicators: List[str] = []
    if dangerous_formula_count > 0:
        indicators.append("Dangerous spreadsheet formula injection pattern")
    elif formula_injection_count > 0:
        indicators.append("Spreadsheet formula injection prefix detected")
    if external_ref_count > 0:
        indicators.append("External workbook or UNC reference detected")
    if urls:
        indicators.append("External URLs present in CSV cells")

    return {
        "format_family": "csv",
        "file_name": path.name,
        "file_size_bytes": float(file_size_bytes),
        "row_count": float(row_count),
        "cell_count": float(cell_count),
        "embedded_url_count": float(len(urls)),
        "formula_injection_count": float(formula_injection_count),
        "dangerous_formula_count": float(dangerous_formula_count),
        "external_reference_count": float(external_ref_count),
        "parse_error": float(parse_error),
        "suspicious_indicator_count": float(len(indicators)),
        "suspicious_indicators": indicators,
        "extracted_urls": sorted(urls)[:50],
    }

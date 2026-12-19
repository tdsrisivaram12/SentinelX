"""Unified multi-format document feature extraction dispatcher for SentinelX Model 2.

Identifies the document format via `file_detector.py`, dispatches to the exact
format-specific extractor (PDF, Word, Excel, PowerPoint, CSV, TXT, RTF),
normalizes the structured feature vector via `preprocessing.py`, and preserves
100% backward compatibility for existing PDF callers (`extract_pdf_features`,
`CIC_BASE_FEATURES`, `extract_features_to_dataframe`).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, List

import pandas as pd

from model2.csv_features import extract_csv_features
from model2.excel_features import extract_excel_features
from model2.file_detector import detect_file
from model2.pdf_features import CIC_BASE_FEATURES, extract_pdf_features
from model2.ppt_features import extract_ppt_features
from model2.preprocessing import normalize_features_for_format
from model2.rtf_features import extract_rtf_features
from model2.text_features import extract_text_features
from model2.word_features import extract_word_features

FORMAT_EXTRACTORS: Dict[str, Callable[[str | Path], Dict[str, Any]]] = {
    "pdf": extract_pdf_features,
    "word": extract_word_features,
    "excel": extract_excel_features,
    "ppt": extract_ppt_features,
    "csv": extract_csv_features,
    "text": extract_text_features,
    "rtf": extract_rtf_features,
}


def extract_document_features(file_path: str | Path) -> Dict[str, Any]:
    """Identify a document's actual format and extract format-specific features.

    Never applies PDF features to Word, Excel, PowerPoint, CSV, TXT, or RTF files.
    Rejects unsupported, corrupted, or renamed executable files cleanly.
    """
    detection = detect_file(file_path)

    if not detection["is_supported"] or detection["is_corrupted"] or detection["is_executable"]:
        return {
            "detection": detection,
            "format_family": detection["detected_family"],
            "file_type": detection["detected_type"],
            "raw_features": None,
            "normalized_features_df": None,
            "detected_indicators": list(detection["security_flags"]),
            "extracted_urls": [],
            "extraction_ok": False,
        }

    family = detection["detected_family"]
    extractor = FORMAT_EXTRACTORS[family]
    raw_features = extractor(detection["path"])
    normalized_df = normalize_features_for_format(family, raw_features)

    # Combine file-detector security flags (e.g. extension mismatch) with format indicators
    indicators: List[str] = list(detection["security_flags"])
    for ind in raw_features.get("suspicious_indicators", []):
        if ind not in indicators:
            indicators.append(ind)

    return {
        "detection": detection,
        "format_family": family,
        "file_type": detection["detected_type"],
        "raw_features": raw_features,
        "normalized_features_df": normalized_df,
        "detected_indicators": indicators,
        "extracted_urls": raw_features.get("extracted_urls", []),
        "extraction_ok": True,
    }


def extract_features_to_dataframe(pdf_paths: List[str | Path]) -> pd.DataFrame:
    """Backward-compatible helper to extract PDF features into a DataFrame."""
    records = [extract_pdf_features(p) for p in pdf_paths]
    return pd.DataFrame(records)


__all__ = [
    "CIC_BASE_FEATURES",
    "FORMAT_EXTRACTORS",
    "extract_document_features",
    "extract_pdf_features",
    "extract_features_to_dataframe",
]


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) < 2:
        print("Usage: python -m model2.feature_extractor <path_to_document>")
        sys.exit(1)

    res = extract_document_features(sys.argv[1])
    serializable = {
        k: (v.to_dict(orient="records")[0] if isinstance(v, pd.DataFrame) else v)
        for k, v in res.items()
    }
    print(json.dumps(serializable, indent=2))

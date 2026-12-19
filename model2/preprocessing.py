"""Format-specific feature schemas and leakage-free preprocessing for SentinelX Model 2.

Maintains separate feature schemas for each document family (pdf, word, excel,
ppt, csv, text, rtf) so PDF features are never misapplied to Office/CSV/TXT/RTF
documents. Handles missing values and categorical encoding inside scikit-learn
ColumnTransformers fit strictly on training splits.
"""

from __future__ import annotations

from typing import Any, Dict, List

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

from model2.dataset_preparation import (
    CATEGORICAL_FEATURES as PDF_CATEGORICAL_FEATURES,
    MODEL_ALL_FEATURES as PDF_ALL_FEATURES,
    MODEL_NUMERIC_FEATURES as PDF_NUMERIC_FEATURES,
    add_derived_features as add_pdf_derived_features,
    build_preprocessor as build_pdf_preprocessor,
)

FORMAT_FEATURE_SCHEMAS: Dict[str, Dict[str, List[str]]] = {
    "pdf": {
        "numeric": list(PDF_NUMERIC_FEATURES),
        "categorical": list(PDF_CATEGORICAL_FEATURES),
    },
    "word": {
        "numeric": [
            "file_size_bytes",
            "is_ooxml",
            "embedded_url_count",
            "suspicious_hyperlink_count",
            "has_vba_macro",
            "vba_autoexec_count",
            "vba_suspicious_api_count",
            "external_relationship_count",
            "remote_template_count",
            "embedded_object_count",
            "activex_count",
            "metadata_field_count",
            "has_author",
            "is_encrypted",
            "parse_error",
            "suspicious_indicator_count",
        ],
        "categorical": [],
    },
    "excel": {
        "numeric": [
            "file_size_bytes",
            "is_ooxml",
            "embedded_url_count",
            "external_link_count",
            "external_connection_count",
            "has_vba_macro",
            "has_xlm_macro",
            "vba_autoexec_count",
            "formula_count",
            "dangerous_formula_count",
            "hidden_sheet_count",
            "very_hidden_sheet_count",
            "embedded_object_count",
            "activex_count",
            "is_encrypted",
            "parse_error",
            "suspicious_indicator_count",
        ],
        "categorical": [],
    },
    "ppt": {
        "numeric": [
            "file_size_bytes",
            "is_ooxml",
            "slide_count",
            "embedded_url_count",
            "suspicious_hyperlink_count",
            "has_vba_macro",
            "external_relationship_count",
            "embedded_object_count",
            "activex_count",
            "auto_action_count",
            "is_encrypted",
            "parse_error",
            "suspicious_indicator_count",
        ],
        "categorical": [],
    },
    "csv": {
        "numeric": [
            "file_size_bytes",
            "row_count",
            "cell_count",
            "embedded_url_count",
            "formula_injection_count",
            "dangerous_formula_count",
            "external_reference_count",
            "parse_error",
            "suspicious_indicator_count",
        ],
        "categorical": [],
    },
    "text": {
        "numeric": [
            "file_size_bytes",
            "line_count",
            "char_count",
            "embedded_url_count",
            "obfuscated_link_count",
            "phishing_pattern_count",
            "suspicious_command_count",
            "suspicious_indicator_count",
        ],
        "categorical": [],
    },
    "rtf": {
        "numeric": [
            "file_size_bytes",
            "embedded_url_count",
            "object_count",
            "objdata_count",
            "objemb_count",
            "objocx_count",
            "objlink_count",
            "datastore_count",
            "field_count",
            "includepicture_count",
            "exploit_marker_count",
            "long_hex_stream_count",
            "suspicious_indicator_count",
        ],
        "categorical": [],
    },
}


def get_schema_columns(format_family: str) -> List[str]:
    """Return ordered list of ML feature columns for a given document format family."""
    fam = format_family.lower()
    if fam not in FORMAT_FEATURE_SCHEMAS:
        raise ValueError(f"Unsupported format family for schema lookup: {format_family}")
    schema = FORMAT_FEATURE_SCHEMAS[fam]
    return schema["numeric"] + schema["categorical"]


def normalize_features_for_format(
    format_family: str, raw_features: Dict[str, Any]
) -> pd.DataFrame:
    """Convert raw extracted features into a normalized single-row DataFrame.

    Strictly follows the format-specific schema; handles missing columns cleanly
    with NaN (for numeric) or 'unknown' (for categorical) without ever mixing
    schemas across formats.
    """
    fam = format_family.lower()
    if fam not in FORMAT_FEATURE_SCHEMAS:
        raise ValueError(f"Unsupported format family: {format_family}")

    if fam == "pdf":
        df = pd.DataFrame([raw_features])
        processed = add_pdf_derived_features(df)
        return processed[PDF_ALL_FEATURES]

    schema = FORMAT_FEATURE_SCHEMAS[fam]
    row: Dict[str, Any] = {}
    for col in schema["numeric"]:
        val = raw_features.get(col, np.nan)
        try:
            row[col] = float(val) if val is not None else np.nan
        except (TypeError, ValueError):
            row[col] = np.nan
    for col in schema["categorical"]:
        val = raw_features.get(col)
        row[col] = str(val).strip() if val is not None else "unknown"

    return pd.DataFrame([row])[schema["numeric"] + schema["categorical"]]


def build_format_preprocessor(format_family: str) -> ColumnTransformer:
    """Build a leakage-free ColumnTransformer for the requested document format."""
    fam = format_family.lower()
    if fam == "pdf":
        return build_pdf_preprocessor()
    if fam not in FORMAT_FEATURE_SCHEMAS:
        raise ValueError(f"Unsupported format family: {format_family}")

    schema = FORMAT_FEATURE_SCHEMAS[fam]
    transformers = [
        (
            "num",
            Pipeline(steps=[("imputer", SimpleImputer(strategy="median"))]),
            schema["numeric"],
        )
    ]
    if schema["categorical"]:
        transformers.append(
            (
                "cat",
                Pipeline(
                    steps=[
                        ("imputer", SimpleImputer(strategy="most_frequent")),
                        ("onehot", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
                    ]
                ),
                schema["categorical"],
            )
        )
    return ColumnTransformer(transformers=transformers, remainder="drop")

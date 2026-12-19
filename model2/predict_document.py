"""Unified multi-format document threat prediction module for SentinelX Model 2.

Accepts any supported document format (PDF, Word, Excel, PowerPoint, CSV, TXT,
RTF), automatically identifies actual file type via signature inspection,
extracts format-specific security features, runs the format-specific trained ML
model when available (reusing the existing PDF XGBoost model and embedded URL
Random Forest model), and returns UNVERIFIED when a compatible format-specific
model does not exist or when a file is unsupported/corrupted/disguised.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib

from model2.feature_extractor import extract_document_features
from model2.train_model import ARTIFACTS_DIR
from model2.url_threat_model import URL_MODEL_PATH, URLThreatPredictor

_HIGH_RISK_INDICATOR_KEYWORDS = (
    "executable",
    "macro",
    "auto-exec",
    "auto-open",
    "dangerous",
    "exploit",
    "high-risk",
    "equation",
    "zip bomb",
    "path traversal",
    "command or script",
    "remote template",
    "launch_action",
)


def get_model_path_for_family(format_family: str) -> Path:
    """Return the expected joblib artifact path for a format-specific ML model."""
    return ARTIFACTS_DIR / f"best_{format_family.lower()}_threat_model.joblib"


def _recommended_action(
    prediction: str, indicators: List[str], is_executable: bool = False
) -> str:
    if is_executable:
        return "BLOCK_AND_QUARANTINE"
    if prediction == "MALICIOUS":
        return "BLOCK_AND_QUARANTINE"
    if prediction == "SUSPICIOUS":
        return "WARN"
    if prediction == "UNVERIFIED":
        joined = " ".join(indicators).lower()
        if any(kw in joined for kw in _HIGH_RISK_INDICATOR_KEYWORDS):
            return "BLOCK_AND_QUARANTINE"
        return "WARN"
    return "ALLOW"


class DocumentThreatPredictor:
    """Unified multi-format document threat predictor."""

    def __init__(
        self,
        artifacts_dir: str | Path = ARTIFACTS_DIR,
        url_model_path: Optional[str | Path] = URL_MODEL_PATH,
    ) -> None:
        self.artifacts_dir = Path(artifacts_dir)
        self._model_cache: Dict[str, Optional[Dict[str, Any]]] = {}
        self.url_predictor: Optional[URLThreatPredictor] = None
        if url_model_path is not None and Path(url_model_path).is_file():
            self.url_predictor = URLThreatPredictor(model_path=url_model_path)

    def _load_format_bundle(self, format_family: str) -> Optional[Dict[str, Any]]:
        fam = format_family.lower()
        if fam in self._model_cache:
            return self._model_cache[fam]

        model_path = self.artifacts_dir / f"best_{fam}_threat_model.joblib"
        if not model_path.is_file():
            self._model_cache[fam] = None
            return None

        bundle = joblib.load(model_path)
        self._model_cache[fam] = bundle
        return bundle

    def _map_ml_probabilities(
        self, p_benign: float, p_malicious: float, thresholds: Dict[str, float]
    ) -> tuple[str, float, str]:
        susp_t = thresholds.get("suspicious_threshold", 0.30)
        mal_t = thresholds.get("malicious_threshold", 0.50)
        crit_t = thresholds.get("critical_threshold", 0.85)

        if p_malicious >= mal_t:
            return "MALICIOUS", round(p_malicious, 4), (
                "CRITICAL" if p_malicious >= crit_t else "HIGH"
            )
        if p_malicious >= susp_t:
            return "SUSPICIOUS", round(p_malicious, 4), "MEDIUM"
        return "BENIGN", round(p_benign, 4), "LOW"

    def predict(
        self, file_path: str | Path, include_details: bool = True
    ) -> Dict[str, Any]:
        """Analyze any document and return a unified threat prediction dictionary."""
        extracted = extract_document_features(file_path)
        detection = extracted["detection"]
        family = extracted["format_family"]
        file_type = extracted["file_type"]
        indicators: List[str] = list(extracted["detected_indicators"])

        # 1. Handle rejected, corrupted, unsupported, or disguised executable files
        if not extracted["extraction_ok"]:
            action = _recommended_action(
                "UNVERIFIED", indicators, is_executable=detection["is_executable"]
            )
            result: Dict[str, Any] = {
                "filename": detection["filename"],
                "file_type": file_type,
                "format_family": family,
                "sha256": detection["sha256"],
                "prediction": "UNVERIFIED",
                "confidence": None,
                "risk_level": "CRITICAL" if detection["is_executable"] else "UNKNOWN",
                "detected_indicators": indicators,
                "recommended_action": action,
                "model": None,
                "reason": detection["rejection_reason"],
                "note": (
                    "File could not be verified by a compatible ML model; "
                    "never classified as BENIGN."
                ),
            }
            if include_details:
                result["file_detection"] = detection
            return result

        # 2. Score extracted embedded URLs with the trained URL ML model if available
        url_analysis: Optional[Dict[str, Any]] = None
        if self.url_predictor is not None and extracted["extracted_urls"]:
            url_analysis = self.url_predictor.predict_urls(extracted["extracted_urls"])

        # 3. Load format-specific trained ML model (if one exists)
        bundle = self._load_format_bundle(family)

        if bundle is None:
            # Honest UNVERIFIED response when no format-specific ML model exists yet
            action = _recommended_action("UNVERIFIED", indicators)
            result = {
                "filename": detection["filename"],
                "file_type": file_type,
                "format_family": family,
                "sha256": detection["sha256"],
                "prediction": "UNVERIFIED",
                "confidence": None,
                "risk_level": "HIGH" if action == "BLOCK_AND_QUARANTINE" else "MEDIUM" if indicators else "UNKNOWN",
                "detected_indicators": indicators,
                "recommended_action": action,
                "model": None,
                "reason": (
                    f"No trained format-specific ML model exists yet for '{family}' "
                    f"({file_type}). Static security features were extracted; train a "
                    f"compatible model with `python -m model2.train_model --format {family} --dataset <path>`."
                ),
                "note": (
                    "Returned UNVERIFIED rather than making an unreliable prediction "
                    "without a format-specific trained model."
                ),
            }
            if include_details:
                result["file_detection"] = detection
                result["security_summary"] = {
                    "file_size_bytes": detection["file_size_bytes"],
                    "embedded_url_count": len(extracted["extracted_urls"]),
                    "suspicious_indicators": indicators,
                    "extracted_urls": extracted["extracted_urls"],
                }
                if url_analysis is not None:
                    result["embedded_url_analysis"] = url_analysis
            return result

        # 4. Run format-specific trained ML classifier
        model = bundle["model"]
        feature_cols = bundle["feature_columns"]
        thresholds = bundle.get("thresholds", {})
        X = extracted["normalized_features_df"][feature_cols]

        probs = model.predict_proba(X)[0]
        p_benign = float(probs[0])
        p_malicious = float(probs[1])
        prediction, confidence, risk_level = self._map_ml_probabilities(
            p_benign, p_malicious, thresholds
        )

        # Guard against disguised extension mismatch on otherwise benign-looking PDFs
        if detection["extension_mismatch"] and prediction == "BENIGN":
            prediction = "SUSPICIOUS"
            risk_level = "MEDIUM"

        # Escalate structurally benign document on high-confidence non-root phishing/malware URLs
        if url_analysis is not None and prediction == "BENIGN":
            non_root_flagged = [
                u
                for u in url_analysis.get("flagged_urls", [])
                if u["prediction"] in {"PHISHING", "MALWARE"}
                and len(u["url"].split("://", 1)[-1].strip("/").split("/", 1)) > 1
            ]
            high_risk_urls = [
                u for u in non_root_flagged if u["threat_probability"] >= 0.85
            ]
            if high_risk_urls or len(non_root_flagged) >= 2:
                prediction = "SUSPICIOUS"
                risk_level = "MEDIUM"
                if "High-risk embedded phishing/malware URL" not in indicators:
                    indicators.append("High-risk embedded phishing/malware URL")

        action = _recommended_action(prediction, indicators)

        result = {
            "filename": detection["filename"],
            "file_type": file_type,
            "format_family": family,
            "sha256": detection["sha256"],
            "prediction": prediction,
            "confidence": confidence,
            "risk_level": risk_level,
            "probabilities": {
                "BENIGN": round(p_benign, 4),
                "MALICIOUS": round(p_malicious, 4),
            },
            "detected_indicators": indicators,
            "recommended_action": action,
            "model": bundle["model_name"],
            "note": (
                "Confidence represents the model's estimated class probability, "
                "not a guarantee of maliciousness."
            ),
        }

        if include_details:
            result["thresholds"] = thresholds
            result["file_detection"] = detection
            raw = extracted["raw_features"] or {}
            result["security_summary"] = {
                "file_size_bytes": detection["file_size_bytes"],
                "embedded_url_count": len(extracted["extracted_urls"]),
                "suspicious_indicators": indicators,
                "extracted_urls": extracted["extracted_urls"],
                "metadata_inconsistencies": raw.get("metadata_inconsistencies", []),
                "pages": int(raw["pages"]) if "pages" in raw else None,
                "javascript_objects": (
                    int(raw.get("JS", 0) + raw.get("Javascript", 0))
                    if family == "pdf"
                    else 0
                ),
                "has_open_action": bool(raw.get("has_open_action", False)),
                "has_launch_action": bool(raw.get("has_launch_action", False)),
                "embedded_files": int(
                    max(raw.get("embedded files", 0), raw.get("EmbeddedFile", 0))
                )
                if family == "pdf"
                else int(raw.get("embedded_object_count", 0)),
            }
            if url_analysis is not None:
                result["embedded_url_analysis"] = url_analysis

        return result


def predict_document(
    file_path: str | Path,
    include_details: bool = True,
) -> Dict[str, Any]:
    """Convenience function to predict threat level for any supported document."""
    predictor = DocumentThreatPredictor()
    return predictor.predict(file_path=file_path, include_details=include_details)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python -m model2.predict_document <path_to_document> [--compact | --interactive]")
        sys.exit(1)

    target_doc = sys.argv[1]
    flags = set(sys.argv[2:])
    if "--interactive" in flags or "-i" in flags:
        from model2.file_blocker import run_decision_workflow

        workflow_result = run_decision_workflow(target_doc)
        print("\n--- Recorded Decision JSON ---")
        print(json.dumps(workflow_result["decision"], indent=2))
    else:
        compact = "--compact" in flags
        output = predict_document(target_doc, include_details=not compact)
        print(json.dumps(output, indent=2))

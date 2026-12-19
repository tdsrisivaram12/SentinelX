"""PDF threat prediction module for SentinelX Model 2.

Loads the trained ML model bundle saved via joblib, extracts security features
from an input PDF file, applies the exact training preprocessing pipeline, and
classifies the PDF into BENIGN, SUSPICIOUS, or MALICIOUS with estimated class
probabilities and risk level.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional

import joblib
import pandas as pd

from model2.dataset_preparation import MODEL_ALL_FEATURES, add_derived_features
from model2.feature_extractor import extract_pdf_features
from model2.train_model import BEST_MODEL_PATH
from model2.url_threat_model import URL_MODEL_PATH, URLThreatPredictor


class PDFThreatPredictor:
    """Reusable predictor wrapping the trained SentinelX Model 2 ML pipeline."""

    def __init__(
        self,
        model_path: str | Path = BEST_MODEL_PATH,
        url_model_path: Optional[str | Path] = URL_MODEL_PATH,
    ) -> None:
        self.model_path = Path(model_path)
        if not self.model_path.is_file():
            raise FileNotFoundError(
                f"Trained model artifact not found at {self.model_path}. "
                "Run `python -m model2.train_model` first."
            )
        bundle = joblib.load(self.model_path)
        self.model = bundle["model"]
        self.model_name: str = bundle["model_name"]
        self.feature_columns = bundle["feature_columns"]
        self.thresholds: Dict[str, float] = bundle["thresholds"]

        self.url_predictor: Optional[URLThreatPredictor] = None
        if url_model_path is not None and Path(url_model_path).is_file():
            self.url_predictor = URLThreatPredictor(model_path=url_model_path)

    def _map_prediction_and_risk(
        self, p_benign: float, p_malicious: float
    ) -> tuple[str, float, str]:
        """Map calibrated class probabilities to (prediction, confidence, risk_level)."""
        susp_t = self.thresholds["suspicious_threshold"]
        mal_t = self.thresholds["malicious_threshold"]
        crit_t = self.thresholds.get("critical_threshold", 0.85)

        if p_malicious >= mal_t:
            prediction = "MALICIOUS"
            confidence = p_malicious
            risk_level = "CRITICAL" if p_malicious >= crit_t else "HIGH"
        elif p_malicious >= susp_t:
            prediction = "SUSPICIOUS"
            confidence = p_malicious
            risk_level = "MEDIUM"
        else:
            prediction = "BENIGN"
            confidence = p_benign
            risk_level = "LOW"

        return prediction, round(float(confidence), 4), risk_level

    def predict(
        self, pdf_path: str | Path, include_details: bool = True
    ) -> Dict[str, Any]:
        """Analyze a PDF file and return threat prediction & estimated probabilities."""
        raw_features = extract_pdf_features(pdf_path)

        # Build single-row DataFrame and apply identical deterministic derived features
        row_df = pd.DataFrame([raw_features])
        processed_df = add_derived_features(row_df)
        X = processed_df[self.feature_columns]

        probs = self.model.predict_proba(X)[0]
        p_benign = float(probs[0])
        p_malicious = float(probs[1])

        prediction, confidence, risk_level = self._map_prediction_and_risk(
            p_benign, p_malicious
        )

        # Score embedded hyperlinks using the trained URL Threat ML model if available
        url_analysis: Optional[Dict[str, Any]] = None
        if self.url_predictor is not None and raw_features.get("extracted_urls"):
            url_analysis = self.url_predictor.predict_urls(raw_features["extracted_urls"])
            # Escalate structurally benign PDF to SUSPICIOUS only on very-high-confidence
            # non-root phishing/malware URLs (avoids false escalation on bare root domains)
            high_risk_urls = [
                u
                for u in url_analysis.get("flagged_urls", [])
                if u["prediction"] in {"PHISHING", "MALWARE"}
                and u["threat_probability"] >= 0.90
                and len(u["url"].split("://", 1)[-1].strip("/").split("/", 1)) > 1
            ]
            if prediction == "BENIGN" and high_risk_urls:
                prediction = "SUSPICIOUS"
                risk_level = "MEDIUM"

        result: Dict[str, Any] = {
            "file": str(Path(pdf_path).name),
            "prediction": prediction,
            "confidence": confidence,
            "risk_level": risk_level,
            "probabilities": {
                "BENIGN": round(p_benign, 4),
                "MALICIOUS": round(p_malicious, 4),
            },
            "model": self.model_name,
            "note": (
                "Confidence represents the model's estimated class probability, "
                "not a guarantee of maliciousness."
            ),
        }

        if include_details:
            result["thresholds"] = self.thresholds
            result["security_summary"] = {
                "file_size_bytes": raw_features["file_size_bytes"],
                "pages": int(raw_features["pages"]),
                "embedded_url_count": raw_features["embedded_url_count"],
                "uri_action_count": raw_features["uri_action_count"],
                "javascript_objects": int(raw_features["JS"] + raw_features["Javascript"]),
                "has_open_action": bool(raw_features["has_open_action"]),
                "has_additional_actions": bool(raw_features["has_additional_actions"]),
                "has_launch_action": bool(raw_features["has_launch_action"]),
                "embedded_files": int(
                    max(raw_features["embedded files"], raw_features["EmbeddedFile"])
                ),
                "is_encrypted": bool(raw_features["isEncrypted"]),
                "metadata_inconsistencies": raw_features["metadata_inconsistencies"],
                "suspicious_indicators": raw_features["suspicious_indicators"],
                "extracted_urls": raw_features["extracted_urls"],
            }
            if url_analysis is not None:
                result["embedded_url_analysis"] = url_analysis

        return result


def predict_pdf(
    pdf_path: str | Path,
    model_path: str | Path = BEST_MODEL_PATH,
    include_details: bool = True,
) -> Dict[str, Any]:
    """Convenience function to predict threat level for a single PDF file."""
    predictor = PDFThreatPredictor(model_path=model_path)
    return predictor.predict(pdf_path=pdf_path, include_details=include_details)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python -m model2.predict_pdf <path_to_pdf> [--compact | --interactive]")
        sys.exit(1)

    target_pdf = sys.argv[1]
    flags = set(sys.argv[2:])
    if "--interactive" in flags or "-i" in flags:
        from model2.file_blocker import run_decision_workflow

        workflow_result = run_decision_workflow(target_pdf)
        print("\n--- Recorded Decision JSON ---")
        print(json.dumps(workflow_result["decision"], indent=2))
    else:
        compact = "--compact" in flags
        output = predict_pdf(target_pdf, include_details=not compact)
        print(json.dumps(output, indent=2))

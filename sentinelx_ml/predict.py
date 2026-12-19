"""Prediction API for backend integration (Member 1 imports from here).

    from sentinelx_ml import predict_url
    result = predict_url("http://paypal-verify.xyz/login")

Result (see contracts/ml_prediction.schema.json):
    label        SAFE | SUSPICIOUS | PHISHING | MALICIOUS | UNKNOWN
    confidence   0..1 probability backing the verdict
    risk_score   0..100 (= model threat probability * 100), None for UNKNOWN
"""
from __future__ import annotations

import json
import os
import sys
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib

from .features import (FEATURE_NAMES, InvalidURLError, describe_indicators,
                       extract_features, features_to_vector)
from .config import DEFAULT_MODEL_DIR, METADATA_FILENAME, MODEL_FILENAME

SAFE, SUSPICIOUS, PHISHING, MALICIOUS, UNKNOWN = "SAFE", "SUSPICIOUS", "PHISHING", "MALICIOUS", "UNKNOWN"
LABELS = (SAFE, SUSPICIOUS, PHISHING, MALICIOUS, UNKNOWN)


class ModelNotFoundError(RuntimeError):
    """The trained model file is missing - run `python -m sentinelx_ml.train`."""


class ThreatClassifier:
    """Loads the Random Forest once and turns URLs into SentinelX verdicts.

    Decision rule (thresholds configurable):
        p_threat = 1 - P(safe)
        p_threat >= threat_threshold      -> PHISHING or MALICIOUS (higher class prob.)
        p_threat >= suspicious_threshold  -> SUSPICIOUS
        otherwise                         -> SAFE
        invalid / unparsable input        -> UNKNOWN
    """

    def __init__(self, model_dir: Optional[os.PathLike] = None,
                 threat_threshold: float = 0.60, suspicious_threshold: float = 0.35):
        if not 0 < suspicious_threshold < threat_threshold <= 1:
            raise ValueError("need 0 < suspicious_threshold < threat_threshold <= 1")
        self.threat_threshold = threat_threshold
        self.suspicious_threshold = suspicious_threshold
        directory = Path(model_dir or os.environ.get("SENTINELX_ML_MODEL_DIR") or DEFAULT_MODEL_DIR)
        model_path, meta_path = directory / MODEL_FILENAME, directory / METADATA_FILENAME
        if not model_path.is_file() or not meta_path.is_file():
            raise ModelNotFoundError(
                f"Model not found in {directory}. Train one: python -m sentinelx_ml.train")
        # SECURITY: joblib uses pickle. Only load model files you trained or trust.
        self._model = joblib.load(model_path)
        self.metadata: Dict[str, Any] = json.loads(meta_path.read_text(encoding="utf-8"))
        if self.metadata["feature_names"] != FEATURE_NAMES:
            raise RuntimeError("Model feature set differs from code - retrain the model.")
        self._classes = [str(c) for c in self._model.classes_]
        if "safe" not in self._classes:
            raise RuntimeError("Model has no 'safe' class")

    # -- public ------------------------------------------------------------
    @property
    def is_demo_model(self) -> bool:
        return self.metadata.get("model_mode") == "demo-synthetic"

    def predict(self, url: str) -> Dict[str, Any]:
        try:
            feats = extract_features(url)
        except InvalidURLError as exc:
            return self._unknown(url, str(exc))
        probs = self._probabilities([features_to_vector(feats)])[0]
        return self._verdict(url, probs, feats)

    def predict_batch(self, urls: List[str]) -> List[Dict[str, Any]]:
        results: List[Optional[Dict[str, Any]]] = [None] * len(urls)
        vectors, feats_list, idx = [], [], []
        for i, url in enumerate(urls):
            try:
                feats = extract_features(url)
            except InvalidURLError as exc:
                results[i] = self._unknown(url, str(exc))
                continue
            vectors.append(features_to_vector(feats))
            feats_list.append(feats)
            idx.append(i)
        if vectors:
            for i, probs, feats in zip(idx, self._probabilities(vectors), feats_list):
                results[i] = self._verdict(urls[i], probs, feats)
        return results  # type: ignore[return-value]

    # -- internals ---------------------------------------------------------
    def _probabilities(self, vectors) -> List[Dict[str, float]]:
        raw = self._model.predict_proba(vectors)
        return [{c: float(p) for c, p in zip(self._classes, row)} for row in raw]

    def _meta_fields(self) -> Dict[str, Any]:
        return {"model_version": self.metadata["model_version"],
                "model_mode": self.metadata["model_mode"],
                "is_demo_model": self.is_demo_model}

    def _verdict(self, url: str, probs: Dict[str, float], feats: Dict[str, float]) -> Dict[str, Any]:
        p_safe = probs["safe"]
        p_threat = 1.0 - p_safe
        if p_threat >= self.threat_threshold:
            threat_classes = {c: p for c, p in probs.items() if c != "safe"}
            label = PHISHING if max(threat_classes, key=threat_classes.get) == "phishing" else MALICIOUS
            confidence = p_threat
        elif p_threat >= self.suspicious_threshold:
            label, confidence = SUSPICIOUS, p_threat
        else:
            label, confidence = SAFE, p_safe
        return {
            "url": url,
            "label": label,
            "confidence": round(confidence, 4),
            "risk_score": int(round(p_threat * 100)),
            "is_threat": label in (SUSPICIOUS, PHISHING, MALICIOUS),
            "probabilities": {c: round(p, 4) for c, p in probs.items()},
            "indicators": describe_indicators(feats),
            "error": None,
            **self._meta_fields(),
        }

    def _unknown(self, url: Any, error: str) -> Dict[str, Any]:
        return {
            "url": url if isinstance(url, str) else None,
            "label": UNKNOWN, "confidence": 0.0, "risk_score": None, "is_threat": False,
            "probabilities": None, "indicators": [], "error": error, **self._meta_fields(),
        }


# -- module-level convenience (lazy singleton, thread-safe) -------------------
_lock = threading.Lock()
_instance: Optional[ThreatClassifier] = None


def get_classifier() -> ThreatClassifier:
    global _instance
    if _instance is None:
        with _lock:
            if _instance is None:
                _instance = ThreatClassifier()
    return _instance


def predict_url(url: str) -> Dict[str, Any]:
    """Classify one URL. Never raises for bad input (returns label UNKNOWN)."""
    return get_classifier().predict(url)


def predict_batch(urls: List[str]) -> List[Dict[str, Any]]:
    """Classify many URLs efficiently (one model call)."""
    return get_classifier().predict_batch(urls)


def model_info() -> Dict[str, Any]:
    """Model metadata (version, mode, metrics) for a /health or /model endpoint."""
    return dict(get_classifier().metadata)


def main(argv=None) -> int:
    urls = (argv if argv is not None else sys.argv[1:])
    if not urls:
        print('Usage: python -m sentinelx_ml.predict "<url>" ["<url2>" ...]')
        return 2
    for r in predict_batch(urls):
        print(json.dumps(r, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

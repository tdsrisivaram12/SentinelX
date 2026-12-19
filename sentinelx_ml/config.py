"""Shared constants (kept separate so `python -m sentinelx_ml.train` runs warning-free)."""
from pathlib import Path

MODEL_FILENAME = "sentinelx_url_rf.joblib"
METADATA_FILENAME = "metadata.json"
DEFAULT_MODEL_DIR = Path(__file__).resolve().parent / "model"

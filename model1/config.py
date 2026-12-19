"""Central configuration for Model 1 (SentinelX URL, QR & Real-Time Threat Detection).

All paths are resolved relative to the ``model1`` package so the project can be
moved anywhere. Values can be overridden through environment variables.
"""
from __future__ import annotations

import os
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
PROJECT_DIR = PACKAGE_DIR.parent

DATA_DIR = Path(os.environ.get("SENTINELX_DATA_DIR", PACKAGE_DIR / "data"))
RAW_DIR = DATA_DIR / "raw"
PROCESSED_DIR = DATA_DIR / "processed"
REPUTATION_DIR = DATA_DIR / "reputation"
RULES_DIR = PACKAGE_DIR / "rules"
MODELS_DIR = Path(os.environ.get("SENTINELX_MODELS_DIR", PACKAGE_DIR / "models"))
REPORTS_DIR = PACKAGE_DIR / "reports"
LOGS_DIR = PACKAGE_DIR / "logs"
CACHE_DIR = DATA_DIR / "cache"

for _d in (RAW_DIR, PROCESSED_DIR, REPUTATION_DIR, MODELS_DIR, REPORTS_DIR, LOGS_DIR, CACHE_DIR):
    _d.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------- classes
LABELS = ["Genuine", "Phishing", "Malware"]
LABEL_TO_ID = {name: i for i, name in enumerate(LABELS)}

# ---------------------------------------------------------------- model files
MODEL_PATH = MODELS_DIR / "url_xgb_model.json"
LGB_MODEL_PATH = MODELS_DIR / "url_lgb_model.txt"
TEXT_STACK_PATH = MODELS_DIR / "url_text_stack.joblib"
MODEL_META_PATH = MODELS_DIR / "url_model_meta.json"

# ---------------------------------------------------------------- decisions
# Risk = 1 - P(Genuine) after rule adjustments.
BLOCK_THRESHOLD = float(os.environ.get("SENTINELX_BLOCK_THRESHOLD", 0.85))
WARN_THRESHOLD = float(os.environ.get("SENTINELX_WARN_THRESHOLD", 0.50))

# ---------------------------------------------------------------- API server
API_HOST = os.environ.get("SENTINELX_API_HOST", "127.0.0.1")
API_PORT = int(os.environ.get("SENTINELX_API_PORT", 8765))

# ---------------------------------------------------------------- online lookups
# Domain age (RDAP) is network-bound; enabled at prediction time only.
ENABLE_ONLINE_LOOKUPS = os.environ.get("SENTINELX_ONLINE", "1") == "1"
NETWORK_TIMEOUT = float(os.environ.get("SENTINELX_NET_TIMEOUT", 4.0))
GOOGLE_SAFE_BROWSING_KEY = os.environ.get("GOOGLE_SAFE_BROWSING_KEY", "")

# ---------------------------------------------------------------- monitoring
DOWNLOADS_DIR = Path(os.environ.get("SENTINELX_DOWNLOADS_DIR", Path.home() / "Downloads"))
QUARANTINE_DIR = Path(os.environ.get("SENTINELX_QUARANTINE_DIR", DATA_DIR / "quarantine"))
QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
CLICK_CORRELATION_WINDOW_S = 20  # seconds after a link click to attribute new processes
DESKTOP_NOTIFICATIONS = os.environ.get("SENTINELX_DESKTOP_NOTIFY", "1") == "1"
ACTIVE_PROCESS_BLOCK = os.environ.get("SENTINELX_ACTIVE_BLOCK", "1") == "1"
AUTO_QUARANTINE_DOWNLOADS = os.environ.get("SENTINELX_AUTO_QUARANTINE", "1") == "1"

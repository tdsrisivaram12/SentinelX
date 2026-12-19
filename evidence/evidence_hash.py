"""SHA-256 hashing and tamper-evident hash chain utilities for the Evidence Book."""
from __future__ import annotations

import hashlib
import json
from typing import Any


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()


def sha256_url(normalized_url: str) -> str:
    return sha256_text(normalized_url.strip())


def compute_chain_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return sha256_text(f"{prev_hash}|{canonical}")

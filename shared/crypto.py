"""Cryptographic Ed25519 signing & verification shared between server and test suites."""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any
from urllib.parse import urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_ed25519_b64(private_key: Ed25519PrivateKey, message: bytes) -> str:
    sig = private_key.sign(message)
    return base64.b64encode(sig).decode("ascii")


def verify_ed25519_pem(public_key_pem: str, message: bytes, signature_b64: str) -> bool:
    try:
        pub = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        if not isinstance(pub, Ed25519PublicKey):
            return False
        sig = base64.b64decode(signature_b64)
        pub.verify(sig, message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def normalize_domain_only(url_or_domain: str) -> str:
    """Strips scheme, credentials, port, path, query string, and fragment."""
    raw = url_or_domain.strip()
    if "://" in raw:
        parsed = urlparse(raw)
        host = parsed.hostname or ""
    else:
        host = raw.split("/")[0].split("?")[0].split("#")[0].split(":")[0]
    return host.rstrip(".").lower().encode("idna").decode("ascii")


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()

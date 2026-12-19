"""SentinelX v2 configuration & privacy-preserving redaction helpers."""

from __future__ import annotations

from functools import lru_cache
import os
import re
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class Settings:
    def __init__(self) -> None:
        self.app_name: str = "SentinelX v2 API"
        self.database_url: str = os.getenv(
            "SENTINELX_DATABASE_URL", "sqlite+aiosqlite:///./sentinelx_v2.db"
        )
        self.jwt_secret_key: str = os.getenv(
            "SENTINELX_JWT_SECRET",
            "sentinelx-v2-dev-jwt-secret-change-in-prod-minimum-32-bytes",
        )
        self.jwt_algorithm: str = "HS256"
        self.access_token_expire_minutes: int = 30
        self.refresh_token_expire_days: int = 14
        self.likely_tier_min_independent_users: int = 3
        self.rate_limit_requests_per_minute: int = int(
            os.getenv("SENTINELX_RATE_LIMIT_RPM", "180")
        )

        # Ed25519 keypair used to sign versioned threat database bundles
        pem_env = os.getenv("SENTINELX_FEED_SIGNING_PRIVATE_KEY_PEM")
        if pem_env:
            self.feed_signing_key = serialization.load_pem_private_key(
                pem_env.encode("utf-8"), password=None
            )
        else:
            self.feed_signing_key = Ed25519PrivateKey.generate()

        self.feed_public_key_pem: str = (
            self.feed_signing_key.public_key()
            .public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode("utf-8")
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


_QUERY_RE = re.compile(r"(https?://[^\s?#]+)[?#][^\s]*", re.IGNORECASE)
_SENSITIVE_KV_RE = re.compile(
    r"(?i)\b(pin|password|refresh_token|access_token|token|otp|authorization)\s*[:=]\s*\S+"
)


def sanitize_log_text(message: str) -> str:
    """Section 9 privacy rule: never log tokens, PINs, OTPs, or full URLs with query strings."""
    stripped_urls = _QUERY_RE.sub(r"\1?[REDACTED_QUERY]", message)
    return _SENSITIVE_KV_RE.sub(r"\1=[REDACTED]", stripped_urls)

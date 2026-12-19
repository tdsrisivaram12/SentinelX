"""Application configuration loaded from environment variables."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Annotated

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class ConfigurationError(RuntimeError):
    """Raised when required security configuration (such as JWT_SECRET_KEY) is missing or weak."""


class Settings(BaseSettings):
    """Runtime settings for Sentinel Rural X Backend."""

    app_name: str = Field(default="Sentinel Rural X Backend")
    app_version: str = Field(default="1.1.0")
    environment: str = Field(default="development")
    log_level: str = Field(default="INFO")

    database_path: str = Field(default="sentinel_rural_x.db")
    seed_demo_evidence: bool = Field(default=True)
    sqlite_busy_timeout_ms: int = Field(default=5000, ge=500, le=60000)
    backup_before_migration: bool = Field(default=True)

    # Authentication & JWT (NO hard-coded fallback secret)
    jwt_secret_key: str | None = Field(
        default=None,
        description="Required HMAC signing key for JWTs (minimum 32 characters). Must be set via JWT_SECRET_KEY.",
    )
    jwt_algorithm: str = Field(default="HS256")
    jwt_expire_minutes: int = Field(default=60, ge=5, le=1440)
    allow_public_registration: bool = Field(default=True)

    # Optional environment-driven bootstrap credentials (never hard-coded)
    bootstrap_admin_username: str | None = Field(default=None)
    bootstrap_admin_password: str | None = Field(default=None)
    monitoring_agent_api_key: str | None = Field(default=None)

    cors_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: [
            "http://localhost:3000",
            "http://localhost:5173",
            "http://127.0.0.1:3000",
            "http://127.0.0.1:5173",
        ]
    )

    # URL & Regex security limits
    max_url_length: int = Field(default=2048, ge=64, le=8192)
    max_regex_length: int = Field(default=256, ge=16, le=1024)
    regex_timeout_seconds: float = Field(default=0.05, ge=0.005, le=1.0)
    max_activity_payload_bytes: int = Field(default=65536, ge=1024, le=1048576)

    ml_module_path: str | None = Field(
        default=None,
        description="Optional dotted import path to Person 2's predict_url function, e.g. 'ml_module.predictor:predict_url'",
    )

    # Operating modes & periodic worker
    default_mode: str = Field(default="24x7")
    periodic_interval_minutes: int = Field(default=15, ge=1, le=1440)
    auto_block_threshold: int = Field(default=80, ge=50, le=100)
    warn_threshold: int = Field(default=40, ge=10, le=90)
    enable_periodic_worker: bool = Field(default=True)
    periodic_worker_poll_seconds: float = Field(default=15.0, ge=0.2, le=300.0)

    # Person 4 Threat Intelligence integration defaults
    threat_intel_enabled: bool = Field(default=True)
    threat_intel_scheduler_enabled: bool = Field(default=False)
    threat_intel_interval_minutes: int = Field(default=30, ge=1, le=1440)
    threat_intel_admin_token: str = Field(default="")

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, value: str | list[str]) -> list[str]:
        if isinstance(value, str):
            return [origin.strip() for origin in value.split(",") if origin.strip()]
        return value

    @field_validator(
        "jwt_secret_key",
        "bootstrap_admin_username",
        "bootstrap_admin_password",
        "monitoring_agent_api_key",
        "ml_module_path",
        mode="before",
    )
    @classmethod
    def empty_str_to_none(cls, value: str | None) -> str | None:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    def require_jwt_secret(self) -> str:
        """Return the configured JWT secret or fail fast if unset or too short."""
        secret = self.jwt_secret_key
        if not secret or len(secret.strip()) < 32:
            raise ConfigurationError(
                "JWT_SECRET_KEY environment variable must be set to a cryptographically random "
                "string of at least 32 characters (e.g. `python -c \"import secrets; print(secrets.token_urlsafe(48))\"`)."
            )
        return secret.strip()

    def resolved_database_path(self) -> str:
        """Return an absolute SQLite path or ':memory:'."""
        if self.database_path == ":memory:":
            return ":memory:"
        path = Path(self.database_path)
        if not path.is_absolute():
            path = Path(__file__).resolve().parents[1] / path
        return str(path)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()

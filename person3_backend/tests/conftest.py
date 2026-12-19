"""Pytest session configuration for Sentinel Rural X backend tests."""

from __future__ import annotations

import os
import secrets

# Ensure tests always use a freshly generated ephemeral JWT secret (never hard-coded)
if not os.environ.get("JWT_SECRET_KEY"):
    os.environ["JWT_SECRET_KEY"] = secrets.token_urlsafe(48)

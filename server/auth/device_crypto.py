"""Reused Ed25519 device public-key & signed cross-device command verification."""

from __future__ import annotations

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from shared.crypto import verify_ed25519_pem


def validate_ed25519_public_key_pem(public_key_pem: str) -> bool:
    try:
        key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        return isinstance(key, Ed25519PublicKey)
    except Exception:
        return False


def build_signed_command_canonical_bytes(
    *,
    event_id: str,
    target_device_id: str,
    action: str,
    signer_device_id: str,
    issued_at_iso: str,
) -> bytes:
    msg = f"sentinelx-v2-cmd:{event_id}:{target_device_id}:{action}:{signer_device_id}:{issued_at_iso}"
    return msg.encode("utf-8")


def verify_signed_device_command(
    *,
    public_key_pem: str,
    event_id: str,
    target_device_id: str,
    action: str,
    signer_device_id: str,
    issued_at_iso: str,
    signature_b64: str,
) -> bool:
    canonical = build_signed_command_canonical_bytes(
        event_id=event_id,
        target_device_id=target_device_id,
        action=action,
        signer_device_id=signer_device_id,
        issued_at_iso=issued_at_iso,
    )
    return verify_ed25519_pem(public_key_pem, canonical, signature_b64)

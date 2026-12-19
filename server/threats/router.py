"""Shared Threat Database router (Section 5):
- Block / Scan-confirmed submissions & Allow counter-signals (deduplicated per user).
- Anti-poisoning trust tiers:
    * scan_confirmed OR analyst_verified -> KNOWN_BAD (instant popup for every user, no rescan)
    * >= 3 independent user Block reports (and blocks > allow counter-signals * 2) -> LIKELY
    * 1..2 user reports -> SUSPICIOUS
- Admin review & delisting endpoint.
- Ed25519-signed versioned threat bundle download for offline instant lookups.
- k-anonymity SHA-256 prefix lookup (never sends full URL or full hash).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Path, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from server.auth.dependencies import AuthenticatedContext, get_current_auth, require_admin
from server.config.settings import get_settings
from server.database.models import ThreatBundleVersion, ThreatIndicator, ThreatSignalVote
from server.database.session import get_db
from shared.crypto import (
    canonical_json_bytes,
    normalize_domain_only,
    sha256_hex,
    sign_ed25519_b64,
)

router = APIRouter(prefix="/threats", tags=["Shared Threat Database"])


class ReportThreatSignalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    indicator_type: str = Field(..., pattern="^(DOMAIN_HASH|APK_SHA256)$")
    indicator_hash: str | None = Field(default=None, pattern="^[0-9a-f]{64}$")
    domain: str | None = Field(default=None, max_length=255)
    package_name: str | None = Field(default=None, max_length=255)
    signing_cert_hash: str | None = Field(default=None, pattern="^[0-9a-f]{64}$")
    category: str = Field(default="phishing", max_length=64)
    signal: str = Field(..., pattern="^(BLOCK|ALLOW_COUNTER)$")
    scan_confirmed: bool = False


class AdminReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: str = Field(..., pattern="^(VERIFY_KNOWN_BAD|DELIST)$")


class ThreatIndicatorOut(BaseModel):
    indicator_type: str
    indicator_hash: str
    hash_prefix: str
    normalized_domain_or_pkg: str | None
    signing_cert_hash: str | None
    category: str
    trust_tier: str
    independent_block_count: int
    allow_counter_count: int
    scan_confirmed: bool
    analyst_verified: bool
    is_delisted: bool


def _recompute_trust_tier(ind: ThreatIndicator) -> str:
    if ind.is_delisted:
        return "DELISTED"
    if ind.scan_confirmed or ind.analyst_verified:
        return "KNOWN_BAD"
    min_likely = get_settings().likely_tier_min_independent_users
    if (
        ind.independent_block_count >= min_likely
        and ind.independent_block_count > (ind.allow_counter_count * 2)
    ):
        return "LIKELY"
    return "SUSPICIOUS"


async def _bump_bundle_version(db: AsyncSession) -> int:
    ver = ThreatBundleVersion()
    db.add(ver)
    await db.flush()
    return ver.id


@router.post("/report", response_model=ThreatIndicatorOut)
async def report_threat_signal(
    req: ReportThreatSignalRequest,
    ctx: AuthenticatedContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    # Privacy check: never accept full URLs with paths or query strings
    clean_label: str | None = None
    if req.indicator_type == "DOMAIN_HASH":
        if req.domain:
            if "://" in req.domain or "?" in req.domain or "/" in req.domain:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="Submit normalized domain or SHA-256 hash only — never full URLs with paths/queries.",
                )
            clean_label = normalize_domain_only(req.domain)
            computed_hash = sha256_hex(clean_label)
            if req.indicator_hash and req.indicator_hash != computed_hash:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="indicator_hash does not match normalized domain SHA-256",
                )
            final_hash = computed_hash
        elif req.indicator_hash:
            final_hash = req.indicator_hash
        else:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Provide either domain or indicator_hash",
            )
    else:
        if not req.indicator_hash:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="APK_SHA256 requires 64-hex indicator_hash",
            )
        final_hash = req.indicator_hash
        clean_label = req.package_name

    prefix = final_hash[:6]
    ind = (
        await db.execute(
            select(ThreatIndicator).where(ThreatIndicator.indicator_hash == final_hash)
        )
    ).scalar_one_or_none()

    if ind is None:
        ind = ThreatIndicator(
            indicator_type=req.indicator_type,
            indicator_hash=final_hash,
            hash_prefix=prefix,
            normalized_domain_or_pkg=clean_label,
            signing_cert_hash=req.signing_cert_hash,
            category=req.category,
            source="scan_confirmed" if req.scan_confirmed else "user_report",
            scan_confirmed=req.scan_confirmed,
        )
        db.add(ind)
        await db.flush()
    else:
        if req.scan_confirmed:
            ind.scan_confirmed = True
        if clean_label and not ind.normalized_domain_or_pkg:
            ind.normalized_domain_or_pkg = clean_label
        if req.signing_cert_hash and not ind.signing_cert_hash:
            ind.signing_cert_hash = req.signing_cert_hash

    existing_vote = (
        await db.execute(
            select(ThreatSignalVote).where(
                ThreatSignalVote.indicator_id == ind.id,
                ThreatSignalVote.user_id == ctx.user.id,
            )
        )
    ).scalar_one_or_none()

    new_signal = "BLOCK" if req.signal == "BLOCK" else "ALLOW"
    if existing_vote is None:
        db.add(
            ThreatSignalVote(
                indicator_id=ind.id,
                user_id=ctx.user.id,
                signal_type=new_signal,
            )
        )
        if new_signal == "BLOCK":
            ind.independent_block_count += 1
        else:
            ind.allow_counter_count += 1
    elif existing_vote.signal_type != new_signal:
        if existing_vote.signal_type == "BLOCK":
            ind.independent_block_count = max(0, ind.independent_block_count - 1)
            ind.allow_counter_count += 1
        else:
            ind.allow_counter_count = max(0, ind.allow_counter_count - 1)
            ind.independent_block_count += 1
        existing_vote.signal_type = new_signal

    ind.trust_tier = _recompute_trust_tier(ind)
    ind.updated_at = datetime.now(UTC)
    await _bump_bundle_version(db)
    await db.flush()

    return ThreatIndicatorOut(
        indicator_type=ind.indicator_type,
        indicator_hash=ind.indicator_hash,
        hash_prefix=ind.hash_prefix,
        normalized_domain_or_pkg=ind.normalized_domain_or_pkg,
        signing_cert_hash=ind.signing_cert_hash,
        category=ind.category,
        trust_tier=ind.trust_tier,
        independent_block_count=ind.independent_block_count,
        allow_counter_count=ind.allow_counter_count,
        scan_confirmed=ind.scan_confirmed,
        analyst_verified=ind.analyst_verified,
        is_delisted=ind.is_delisted,
    )


@router.get("/lookup/{hash_prefix}")
async def k_anonymity_prefix_lookup(
    hash_prefix: str = Path(..., pattern="^[0-9a-f]{4,8}$"),
    db: AsyncSession = Depends(get_db),
):
    """Section 5: Live k-anonymity lookup accepts ONLY a 4–8 hex SHA-256 prefix, never a full URL or full hash."""
    rows = (
        await db.execute(
            select(ThreatIndicator).where(
                ThreatIndicator.hash_prefix.startswith(hash_prefix),
                ThreatIndicator.is_delisted.is_(False),
            )
        )
    ).scalars().all()

    return {
        "prefix": hash_prefix,
        "matches": [
            {
                "indicator_type": r.indicator_type,
                "indicator_hash": r.indicator_hash,
                "category": r.category,
                "trust_tier": r.trust_tier,
                "independent_block_count": r.independent_block_count,
            }
            for r in rows
        ],
    }


@router.get("/bundle")
async def download_signed_threat_bundle(db: AsyncSession = Depends(get_db)):
    """Section 5: Signed, versioned threat bundle (Ed25519 signature) for offline instant lookups."""
    latest_ver = (
        await db.execute(select(func.max(ThreatBundleVersion.id)))
    ).scalar_one_or_none() or 1

    rows = (
        await db.execute(
            select(ThreatIndicator)
            .where(ThreatIndicator.is_delisted.is_(False))
            .order_by(ThreatIndicator.indicator_hash.asc())
        )
    ).scalars().all()

    bundle_payload: dict[str, Any] = {
        "bundle_version": int(latest_ver),
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "indicators": [
            {
                "category": r.category,
                "hash_prefix": r.hash_prefix,
                "independent_block_count": r.independent_block_count,
                "indicator_hash": r.indicator_hash,
                "indicator_type": r.indicator_type,
                "signing_cert_hash": r.signing_cert_hash,
                "trust_tier": r.trust_tier,
            }
            for r in rows
        ],
    }

    settings = get_settings()
    canonical = canonical_json_bytes(bundle_payload)
    signature_b64 = sign_ed25519_b64(settings.feed_signing_key, canonical)

    return {
        "bundle": bundle_payload,
        "signature_b64": signature_b64,
        "public_key_pem": settings.feed_public_key_pem,
    }


@router.post("/admin/{indicator_hash}/review", response_model=ThreatIndicatorOut)
async def admin_review_indicator(
    req: AdminReviewRequest,
    indicator_hash: str = Path(..., pattern="^[0-9a-f]{64}$"),
    _admin: AuthenticatedContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    ind = (
        await db.execute(
            select(ThreatIndicator).where(ThreatIndicator.indicator_hash == indicator_hash)
        )
    ).scalar_one_or_none()
    if ind is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Indicator not found")

    if req.action == "VERIFY_KNOWN_BAD":
        ind.is_delisted = False
        ind.analyst_verified = True
    elif req.action == "DELIST":
        ind.is_delisted = True
        ind.analyst_verified = False

    ind.trust_tier = _recompute_trust_tier(ind)
    ind.updated_at = datetime.now(UTC)
    await _bump_bundle_version(db)
    await db.flush()

    return ThreatIndicatorOut(
        indicator_type=ind.indicator_type,
        indicator_hash=ind.indicator_hash,
        hash_prefix=ind.hash_prefix,
        normalized_domain_or_pkg=ind.normalized_domain_or_pkg,
        signing_cert_hash=ind.signing_cert_hash,
        category=ind.category,
        trust_tier=ind.trust_tier,
        independent_block_count=ind.independent_block_count,
        allow_counter_count=ind.allow_counter_count,
        scan_confirmed=ind.scan_confirmed,
        analyst_verified=ind.analyst_verified,
        is_delisted=ind.is_delisted,
    )

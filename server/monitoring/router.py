"""Person 5 Monitoring Agent telemetry router matching docs/API_CONTRACT.md.

Provides:
- POST /monitoring/events          (single validated event, idempotent by event_id)
- POST /monitoring/events/batch    (batch offline-queue flush, idempotent by event_id)
- GET  /monitoring/events          (filtered event listing)
- GET  /monitoring/chains          (chronological correlated event chains by correlation_id)
- GET  /monitoring/chains/{id}     (single chain timeline for Frontend & Evidence Book)
- GET  /monitoring/summary         (live telemetry summary counts)
"""

from __future__ import annotations

from collections import defaultdict
import json
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from server.config.settings import sanitize_log_text
from server.database.models import MonitoringEvent
from server.database.session import get_db

router = APIRouter(prefix="/monitoring", tags=["Person 5 Monitoring Telemetry"])

EventSource = Literal["BROWSER_EXTENSION", "WINDOWS_AGENT", "ANDROID_AGENT"]
EventSeverity = Literal["INFO", "LOW", "MEDIUM", "HIGH"]
EventType = Literal[
    "BROWSER_CLICK",
    "BROWSER_NAV",
    "BROWSER_REDIRECT",
    "BROWSER_PROTOCOL_LAUNCH",
    "BROWSER_DOWNLOAD",
    "FILE_CREATED",
    "FILE_QUARANTINED",
    "PROCESS_START",
    "PROCESS_EXIT",
    "NETWORK_CONNECT",
    "DNS_QUERY",
    "ANDROID_APK_DOWNLOAD",
    "ANDROID_PKG_INSTALL",
    "ANDROID_PKG_UPDATE",
    "ANDROID_PRIVILEGED_SERVICE",
]


class MonitoringEventIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(..., min_length=8, max_length=64)
    correlation_id: str | None = Field(default=None, max_length=64)
    device_id: str = Field(..., min_length=1, max_length=128)
    source: EventSource
    event_type: EventType
    timestamp_utc: str = Field(..., min_length=10, max_length=48)
    severity: EventSeverity = "INFO"
    payload: dict[str, Any] = Field(default_factory=dict)


class MonitoringEventBatchIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: list[MonitoringEventIn] = Field(..., min_length=1, max_length=200)


class MonitoringEventOut(BaseModel):
    event_id: str
    correlation_id: str | None
    device_id: str
    source: str
    event_type: str
    severity: str
    timestamp_utc: str
    payload: dict[str, Any]


def _sanitize_payload(value: Any) -> Any:
    if isinstance(value, str):
        return sanitize_log_text(value)
    if isinstance(value, list):
        return [_sanitize_payload(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _sanitize_payload(v) for k, v in value.items()}
    return value


def _to_event_out(row: MonitoringEvent) -> MonitoringEventOut:
    return MonitoringEventOut(
        event_id=row.event_id,
        correlation_id=row.correlation_id,
        device_id=row.device_id,
        source=row.source,
        event_type=row.event_type,
        severity=row.severity,
        timestamp_utc=row.timestamp_utc,
        payload=json.loads(row.payload_json),
    )


async def _ingest_single(event: MonitoringEventIn, db: AsyncSession) -> bool:
    """Returns True if inserted, False if duplicate event_id."""
    existing = (
        await db.execute(select(MonitoringEvent.id).where(MonitoringEvent.event_id == event.event_id))
    ).scalar_one_or_none()
    if existing is not None:
        return False

    clean_payload = _sanitize_payload(event.payload)
    row = MonitoringEvent(
        event_id=event.event_id,
        correlation_id=event.correlation_id,
        device_id=event.device_id,
        source=event.source,
        event_type=event.event_type,
        severity=event.severity,
        timestamp_utc=event.timestamp_utc,
        payload_json=json.dumps(clean_payload, separators=(",", ":")),
    )
    db.add(row)
    await db.flush()
    return True


@router.post("/events", status_code=status.HTTP_201_CREATED)
async def ingest_monitoring_event(
    req: MonitoringEventIn,
    db: AsyncSession = Depends(get_db),
):
    inserted = await _ingest_single(req, db)
    return {
        "status": "accepted" if inserted else "duplicate",
        "event_id": req.event_id,
        "correlation_id": req.correlation_id,
    }


@router.post("/events/batch", status_code=status.HTTP_201_CREATED)
async def ingest_monitoring_event_batch(
    req: MonitoringEventBatchIn,
    db: AsyncSession = Depends(get_db),
):
    accepted = 0
    duplicates = 0
    correlation_ids: set[str] = set()

    for ev in req.events:
        if await _ingest_single(ev, db):
            accepted += 1
        else:
            duplicates += 1
        if ev.correlation_id:
            correlation_ids.add(ev.correlation_id)

    return {
        "status": "ok",
        "accepted_count": accepted,
        "duplicate_count": duplicates,
        "correlation_ids": sorted(correlation_ids),
    }


@router.get("/events", response_model=list[MonitoringEventOut])
async def list_monitoring_events(
    device_id: str | None = Query(default=None),
    correlation_id: str | None = Query(default=None),
    event_type: str | None = Query(default=None),
    source: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(MonitoringEvent)
    if device_id:
        stmt = stmt.where(MonitoringEvent.device_id == device_id)
    if correlation_id:
        stmt = stmt.where(MonitoringEvent.correlation_id == correlation_id)
    if event_type:
        stmt = stmt.where(MonitoringEvent.event_type == event_type)
    if source:
        stmt = stmt.where(MonitoringEvent.source == source)

    stmt = stmt.order_by(desc(MonitoringEvent.timestamp_utc)).limit(limit)
    rows = (await db.execute(stmt)).scalars().all()
    return [_to_event_out(r) for r in rows]


@router.get("/chains")
async def list_correlated_chains(
    device_id: str | None = Query(default=None),
    limit: int = Query(default=25, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(MonitoringEvent).where(MonitoringEvent.correlation_id.is_not(None))
    if device_id:
        stmt = stmt.where(MonitoringEvent.device_id == device_id)
    stmt = stmt.order_by(MonitoringEvent.timestamp_utc.asc())
    rows = (await db.execute(stmt)).scalars().all()

    grouped: dict[str, list[MonitoringEventOut]] = defaultdict(list)
    for r in rows:
        assert r.correlation_id is not None
        grouped[r.correlation_id].append(_to_event_out(r))

    chains = []
    for corr_id, events in grouped.items():
        stages = []
        for e in events:
            if e.event_type not in stages:
                stages.append(e.event_type)
        chains.append(
            {
                "correlation_id": corr_id,
                "device_id": events[0].device_id,
                "started_at_utc": events[0].timestamp_utc,
                "last_event_at_utc": events[-1].timestamp_utc,
                "event_count": len(events),
                "stages": stages,
                "events": [e.model_dump() for e in events],
            }
        )

    chains.sort(key=lambda c: c["last_event_at_utc"], reverse=True)
    return {"total_chains": len(chains), "chains": chains[:limit]}


@router.get("/chains/{correlation_id}")
async def get_correlated_chain(
    correlation_id: str,
    db: AsyncSession = Depends(get_db),
):
    rows = (
        await db.execute(
            select(MonitoringEvent)
            .where(MonitoringEvent.correlation_id == correlation_id)
            .order_by(MonitoringEvent.timestamp_utc.asc())
        )
    ).scalars().all()
    if not rows:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Correlation chain not found")

    events = [_to_event_out(r) for r in rows]
    return {
        "correlation_id": correlation_id,
        "device_id": events[0].device_id,
        "event_count": len(events),
        "events": [e.model_dump() for e in events],
    }


@router.get("/summary")
async def get_monitoring_summary(db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(MonitoringEvent))).scalars().all()
    by_type: dict[str, int] = defaultdict(int)
    by_source: dict[str, int] = defaultdict(int)
    devices: set[str] = set()
    chains: set[str] = set()

    for r in rows:
        by_type[r.event_type] += 1
        by_source[r.source] += 1
        devices.add(r.device_id)
        if r.correlation_id:
            chains.add(r.correlation_id)

    return {
        "total_events": len(rows),
        "total_correlated_chains": len(chains),
        "active_devices": sorted(devices),
        "counts_by_type": dict(by_type),
        "counts_by_source": dict(by_source),
    }

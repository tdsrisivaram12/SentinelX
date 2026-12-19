"""Monitoring mode enforcement and restart-safe periodic background worker.

ARCHITECTURE BOUNDARY (Person 3 Backend vs Person 5 Monitoring Agent):
- Person 3's backend persists the active mode (`24x7`, `periodic`, `manual`), thresholds,
  and periodic schedule state in SQLite, exposes `GET /api/modes/monitoring-status` for
  Person 5's endpoint monitoring agents, enforces ingestion/scan policy, and executes
  duplicate-free periodic batch evaluation in a background worker.
- Operating-system monitoring (browser navigation hooks, Windows process/network observation,
  Android APK download/install receivers) is performed exclusively by Person 5's endpoint
  agents; flipping a backend mode flag alone does not instrument the OS.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import logging
import uuid

from app.database import utc_now_iso
from app.repositories.activity_repository import ActivityRepository
from app.repositories.repository import Repository
from app.schemas import (
    ModeConfig,
    MonitoringPolicyResponse,
    OperatingMode,
    PeriodicRunRecord,
    ScanSource,
)
from app.services.process_correlator import ProcessCorrelator

logger = logging.getLogger(__name__)

OS_BOUNDARY_NOTE = (
    "Backend manages persisted mode policy, ingestion gates, and periodic batch evaluation. "
    "OS-level browser, Windows process/network, and Android package observation is performed "
    "by Person 5's endpoint monitoring agents."
)


class MonitoringPolicyError(ValueError):
    """Raised when a monitoring scan or automated telemetry submission violates active mode policy."""

    def __init__(self, message: str, *, retry_after_seconds: int | None = None) -> None:
        super().__init__(message)
        self.retry_after_seconds = retry_after_seconds


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


class MonitoringPolicyService:
    """Enforces 24x7, periodic, and manual mode rules and coordinates periodic sweeps."""

    def __init__(
        self,
        *,
        repository: Repository,
        activity_repository: ActivityRepository,
        process_correlator: ProcessCorrelator,
    ) -> None:
        self.repository = repository
        self.activity_repository = activity_repository
        self.process_correlator = process_correlator
        self.worker_id = f"worker-{uuid.uuid4().hex[:12]}"

    def get_policy(self) -> MonitoringPolicyResponse:
        cfg = self.repository.get_mode_config()
        now = datetime.now(timezone.utc)
        next_dt = _parse_iso(cfg.next_periodic_run_at)

        should_monitor = cfg.monitoring_enabled and cfg.active_mode != OperatingMode.MANUAL
        continuous_allowed = cfg.monitoring_enabled and cfg.active_mode == OperatingMode.ALWAYS_ON

        if cfg.monitoring_enabled and cfg.active_mode == OperatingMode.PERIODIC:
            if next_dt is None or now >= next_dt:
                periodic_due = True
                seconds_until = 0
            else:
                periodic_due = False
                seconds_until = max(0, int((next_dt - now).total_seconds()))
        else:
            periodic_due = False
            seconds_until = 0

        return MonitoringPolicyResponse(
            monitoring_enabled=cfg.monitoring_enabled,
            active_mode=cfg.active_mode,
            should_monitor=should_monitor,
            continuous_ingestion_allowed=continuous_allowed,
            periodic_scan_due=periodic_due,
            periodic_interval_minutes=cfg.periodic_interval_minutes,
            last_periodic_run_at=cfg.last_periodic_run_at,
            next_periodic_run_at=cfg.next_periodic_run_at,
            seconds_until_next_run=seconds_until,
            auto_block_threshold=cfg.auto_block_threshold,
            warn_threshold=cfg.warn_threshold,
            os_monitoring_boundary=OS_BOUNDARY_NOTE,
        )

    def check_scan_allowed(self, source: ScanSource) -> ModeConfig:
        """Enforce mode rules for automated monitoring scans while keeping manual scans available."""
        cfg = self.repository.get_mode_config()
        if source != ScanSource.MONITORING:
            # Explicit user-triggered scans (manual, browser, sms, download) are always permitted
            return cfg

        if not cfg.monitoring_enabled:
            raise MonitoringPolicyError(
                "Automated monitoring is currently disabled (monitoring_enabled=false)."
            )

        if cfg.active_mode == OperatingMode.MANUAL:
            raise MonitoringPolicyError(
                "System is in 'manual' mode. Automated monitoring scans are disabled; "
                "submit explicit user-requested scans instead."
            )

        if cfg.active_mode == OperatingMode.PERIODIC:
            now = datetime.now(timezone.utc)
            next_dt = _parse_iso(cfg.next_periodic_run_at)
            if next_dt is not None and now < next_dt:
                retry_after = max(1, int((next_dt - now).total_seconds()))
                raise MonitoringPolicyError(
                    f"Periodic mode interval ({cfg.periodic_interval_minutes} minutes) has not "
                    f"elapsed yet. Next monitoring window opens at {cfg.next_periodic_run_at}.",
                    retry_after_seconds=retry_after,
                )
            # Mark periodic monitoring window executed so subsequent automated polls obey interval
            now_iso = now.isoformat()
            self.repository.mark_periodic_run_completed(
                triggered_by="monitoring_scan",
                status="completed",
                events_evaluated=1,
                started_at=now_iso,
                completed_at=now_iso,
                notes="Automated periodic monitoring scan executed.",
                interval_minutes=cfg.periodic_interval_minutes,
            )
            return self.repository.get_mode_config()

        # 24x7 mode with monitoring_enabled=True -> continuous monitoring allowed
        return cfg

    def check_activity_ingestion_allowed(self) -> tuple[ModeConfig, bool]:
        """Validate whether Person 5's agent may submit activity events right now.

        Returns `(mode_config, defer_to_periodic_worker)`.
        """
        cfg = self.repository.get_mode_config()
        if not cfg.monitoring_enabled:
            raise MonitoringPolicyError(
                "Monitoring is currently disabled (monitoring_enabled=false); "
                "automated activity ingestion is paused."
            )

        if cfg.active_mode == OperatingMode.MANUAL:
            raise MonitoringPolicyError(
                "System is in 'manual' mode; automated monitoring-agent activity ingestion is disabled."
            )

        if cfg.active_mode == OperatingMode.PERIODIC:
            # Store observed events safely without dropping them, and defer heavy correlation
            # until the scheduled periodic interval sweep executes.
            return cfg, True

        # 24x7 mode -> immediate evaluation
        return cfg, False

    def run_periodic_cycle(
        self,
        *,
        triggered_by: str = "background_worker",
        force: bool = False,
    ) -> PeriodicRunRecord | None:
        """Execute a single duplicate-free periodic sweep using an atomic SQLite lease."""
        cfg = self.repository.get_mode_config()
        if not cfg.monitoring_enabled or cfg.active_mode != OperatingMode.PERIODIC:
            return None

        now = datetime.now(timezone.utc)
        next_dt = _parse_iso(cfg.next_periodic_run_at)
        if not force and next_dt is not None and now < next_dt:
            return None

        if not self.repository.try_acquire_periodic_lease(owner_id=self.worker_id, lease_seconds=30):
            logger.debug("Periodic lease already held by another worker; skipping duplicate job.")
            return None

        started_at = utc_now_iso()
        evaluated = 0
        try:
            pending_events = self.activity_repository.list_pending_periodic_events(limit=200)
            for ev in pending_events:
                result = self.process_correlator.evaluate_event(
                    event_type=ev.event_type,
                    details=ev.details,
                    correlation_id=ev.correlation_id,
                    mode_config=cfg,
                )
                self.activity_repository.update_assessment(
                    activity_event_id=ev.id,
                    assessment_status=result.assessment_status,
                    risk_score=result.risk_score,
                    severity=result.severity,
                    summary=result.summary,
                    reasons=result.reasons,
                    matched_evidence_id=result.matched_evidence_id,
                )
                evaluated += 1

            completed_at = utc_now_iso()
            record = self.repository.mark_periodic_run_completed(
                triggered_by=triggered_by,
                status="completed",
                events_evaluated=evaluated,
                started_at=started_at,
                completed_at=completed_at,
                notes=f"Evaluated {evaluated} queued periodic activity event(s).",
                interval_minutes=cfg.periodic_interval_minutes,
            )
            logger.info(
                "Periodic monitoring sweep completed (triggered_by=%s, evaluated=%s).",
                triggered_by,
                evaluated,
            )
            return record
        finally:
            self.repository.release_periodic_lease(owner_id=self.worker_id)


class PeriodicMonitoringWorker:
    """Lightweight async background worker that runs periodic sweeps off the request path."""

    def __init__(self, policy_service: MonitoringPolicyService, *, poll_seconds: float = 15.0) -> None:
        self.policy_service = policy_service
        self.poll_seconds = poll_seconds
        self._task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()

    def start(self) -> None:
        if self._task is not None and not self._task.done():
            return
        self._stop_event.clear()
        self._task = asyncio.create_task(self._loop(), name="sentinel-periodic-worker")
        logger.info("Started PeriodicMonitoringWorker (poll=%.1fs).", self.poll_seconds)

    async def stop(self) -> None:
        if self._task is None:
            return
        self._stop_event.set()
        self._task.cancel()
        try:
            await self._task
        except asyncio.CancelledError:
            pass
        self._task = None
        logger.info("Stopped PeriodicMonitoringWorker.")

    async def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                await asyncio.to_thread(
                    self.policy_service.run_periodic_cycle,
                    triggered_by="background_worker",
                    force=False,
                )
            except Exception:
                logger.exception("Error during periodic monitoring worker cycle.")

            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.poll_seconds)
            except asyncio.TimeoutError:
                continue

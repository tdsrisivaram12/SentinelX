"""Service orchestrating Person 5 activity-event sanitization, idempotent storage, and correlation."""

from __future__ import annotations

import hashlib
import json
import logging
from typing import Any

from app.models.activity import (
    ActivityEventIngestResponse,
    ActivityEventType,
    ActivitySource,
    AndroidInstallEventRequest,
    AssessmentStatus,
    BrowserActivityEventRequest,
    DownloadEventRequest,
    EvidenceStatus,
    WindowsNetworkEventRequest,
    WindowsProcessEventRequest,
    sanitize_url_strip_query,
)
from app.repositories.activity_repository import ActivityRepository
from app.schemas import SeverityLevel
from app.services.monitoring_policy import MonitoringPolicyService
from app.services.process_correlator import ProcessCorrelator

logger = logging.getLogger(__name__)


def _canonical_payload_hash(
    *,
    event_id: str,
    event_type: ActivityEventType,
    source: ActivitySource,
    timestamp_utc: str,
    device_id: str,
    correlation_id: str | None,
    details: dict[str, Any],
) -> str:
    canonical = json.dumps(
        {
            "event_id": event_id,
            "event_type": event_type.value,
            "source": source.value,
            "timestamp_utc": timestamp_utc,
            "device_id": device_id,
            "correlation_id": correlation_id,
            "details": details,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class ActivityService:
    """Validates, sanitizes, stores, and assesses Person 5 monitoring-agent events."""

    def __init__(
        self,
        *,
        activity_repository: ActivityRepository,
        process_correlator: ProcessCorrelator,
        policy_service: MonitoringPolicyService,
        max_url_length: int = 2048,
    ) -> None:
        self.activity_repository = activity_repository
        self.process_correlator = process_correlator
        self.policy_service = policy_service
        self.max_url_length = max_url_length

    def ingest_browser_event(
        self,
        payload: BrowserActivityEventRequest,
        *,
        agent_name: str,
    ) -> ActivityEventIngestResponse:
        sanitized_url, hostname, domain = sanitize_url_strip_query(
            payload.details.url, max_length=self.max_url_length
        )
        sanitized_redirects = [
            sanitize_url_strip_query(u, max_length=self.max_url_length)[0]
            for u in payload.details.redirect_chain
        ]
        sanitized_details: dict[str, Any] = {
            "sanitized_url": sanitized_url,
            "hostname": hostname,
            "domain": domain,
            "referrer_domain": payload.details.referrer_domain,
            "redirect_chain": sanitized_redirects,
            "file_name": payload.details.file_name,
            "file_extension": payload.details.file_extension,
            "file_size_bytes": payload.details.file_size_bytes,
            "sha256": payload.details.sha256,
        }
        return self._persist_and_assess(
            event_id=payload.event_id,
            event_type=payload.event_type,
            source=payload.source,
            timestamp_utc=payload.timestamp_utc,
            device_id=payload.device_id,
            correlation_id=payload.correlation_id,
            evidence_status=payload.evidence_status,
            details=sanitized_details,
            agent_name=agent_name,
        )

    def ingest_process_event(
        self,
        payload: WindowsProcessEventRequest,
        *,
        agent_name: str,
    ) -> ActivityEventIngestResponse:
        sanitized_details = payload.details.model_dump(mode="json")
        return self._persist_and_assess(
            event_id=payload.event_id,
            event_type=payload.event_type,
            source=payload.source,
            timestamp_utc=payload.timestamp_utc,
            device_id=payload.device_id,
            correlation_id=payload.correlation_id,
            evidence_status=payload.evidence_status,
            details=sanitized_details,
            agent_name=agent_name,
        )

    def ingest_network_event(
        self,
        payload: WindowsNetworkEventRequest,
        *,
        agent_name: str,
    ) -> ActivityEventIngestResponse:
        sanitized_details = payload.details.model_dump(mode="json")
        return self._persist_and_assess(
            event_id=payload.event_id,
            event_type=payload.event_type,
            source=payload.source,
            timestamp_utc=payload.timestamp_utc,
            device_id=payload.device_id,
            correlation_id=payload.correlation_id,
            evidence_status=payload.evidence_status,
            details=sanitized_details,
            agent_name=agent_name,
        )

    def ingest_download_event(
        self,
        payload: DownloadEventRequest,
        *,
        agent_name: str,
    ) -> ActivityEventIngestResponse:
        sanitized_details = payload.details.model_dump(mode="json", exclude={"source_url"})
        if payload.details.source_url:
            sanitized_url, hostname, domain = sanitize_url_strip_query(
                payload.details.source_url, max_length=self.max_url_length
            )
            sanitized_details["sanitized_source_url"] = sanitized_url
            sanitized_details["source_hostname"] = hostname
            sanitized_details["domain"] = domain
        # Explicitly note that download != installation
        sanitized_details["installation_confirmed"] = False
        return self._persist_and_assess(
            event_id=payload.event_id,
            event_type=payload.event_type,
            source=payload.source,
            timestamp_utc=payload.timestamp_utc,
            device_id=payload.device_id,
            correlation_id=payload.correlation_id,
            evidence_status=payload.evidence_status,
            details=sanitized_details,
            agent_name=agent_name,
        )

    def ingest_android_install_event(
        self,
        payload: AndroidInstallEventRequest,
        *,
        agent_name: str,
    ) -> ActivityEventIngestResponse:
        sanitized_details = payload.details.model_dump(mode="json")
        return self._persist_and_assess(
            event_id=payload.event_id,
            event_type=payload.event_type,
            source=payload.source,
            timestamp_utc=payload.timestamp_utc,
            device_id=payload.device_id,
            correlation_id=payload.correlation_id,
            evidence_status=payload.evidence_status,
            details=sanitized_details,
            agent_name=agent_name,
        )

    def _persist_and_assess(
        self,
        *,
        event_id: str,
        event_type: ActivityEventType,
        source: ActivitySource,
        timestamp_utc: str,
        device_id: str,
        correlation_id: str | None,
        evidence_status: EvidenceStatus,
        details: dict[str, Any],
        agent_name: str,
    ) -> ActivityEventIngestResponse:
        mode_config, defer_periodic = self.policy_service.check_activity_ingestion_allowed()

        payload_hash = _canonical_payload_hash(
            event_id=event_id,
            event_type=event_type,
            source=source,
            timestamp_utc=timestamp_utc,
            device_id=device_id,
            correlation_id=correlation_id,
            details=details,
        )

        if defer_periodic:
            assessment_status = AssessmentStatus.PENDING_PERIODIC
            risk_score = 0
            severity = SeverityLevel.LOW
            summary = "Observed event stored; risk assessment queued for next periodic sweep."
            reasons = [
                f"Periodic mode active ({mode_config.periodic_interval_minutes} min interval); "
                "queued for background periodic evaluation."
            ]
            matched_evidence_id = None
            stored_evidence_status = evidence_status
        else:
            evaluated = self.process_correlator.evaluate_event(
                event_type=event_type,
                details=details,
                correlation_id=correlation_id,
                mode_config=mode_config,
            )
            assessment_status = evaluated.assessment_status
            risk_score = evaluated.risk_score
            severity = evaluated.severity
            summary = evaluated.summary
            reasons = evaluated.reasons
            matched_evidence_id = evaluated.matched_evidence_id
            stored_evidence_status = (
                EvidenceStatus.MATCHED_INDICATOR
                if matched_evidence_id is not None
                else evidence_status
            )

        is_duplicate, event_rec, assess_rec = self.activity_repository.store_event_with_assessment(
            event_id=event_id,
            event_type=event_type,
            source=source,
            timestamp_utc=timestamp_utc,
            device_id=device_id,
            correlation_id=correlation_id,
            evidence_status=stored_evidence_status,
            details=details,
            payload_sha256=payload_hash,
            agent_name=agent_name,
            assessment_status=assessment_status,
            risk_score=risk_score,
            severity=severity,
            summary=summary,
            reasons=reasons,
            matched_evidence_id=matched_evidence_id,
        )

        logger.info(
            "Activity event ingested: event_id=%s type=%s device=%s agent=%s duplicate=%s status=%s",
            event_rec.event_id,
            event_rec.event_type.value,
            event_rec.device_id,
            agent_name,
            is_duplicate,
            assess_rec.assessment_status.value,
        )
        return ActivityEventIngestResponse(
            duplicate=is_duplicate,
            event=event_rec,
            risk_assessment=assess_rec,
        )

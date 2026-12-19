"""Correlation and conservative risk evaluation for Person 5 monitoring-agent events.

CORE EVIDENCE RULES:
1. Observed events (`activity_events`) are stored strictly separately from risk assessments
   (`activity_risk_assessments`).
2. A Windows process outbound network connection is NEVER automatically declared malicious
   or proof of data theft.
3. An Android APK download is NEVER treated as proof of installation and NEVER automatically
   declared malicious.
4. Risk scores and severities respect the configured operating-mode thresholds.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.integrations.evidence_adapter import EvidenceBookAdapter
from app.models.activity import (
    ActivityEventType,
    ActivityTimelineItem,
    AssessmentStatus,
    CorrelationChainResponse,
)
from app.repositories.activity_repository import ActivityRepository
from app.schemas import ModeConfig, SeverityLevel
from app.services.url_analyzer import URLValidationError, validate_and_normalize_url

_HIGH_RISK_ANDROID_PERMISSIONS = {
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
}

_OFFICIAL_ANDROID_INSTALLERS = {
    "com.android.vending",
    "com.google.android.feedback",
}

_SEVERITY_ORDER = {
    SeverityLevel.LOW: 1,
    SeverityLevel.MEDIUM: 2,
    SeverityLevel.HIGH: 3,
    SeverityLevel.CRITICAL: 4,
}


@dataclass(frozen=True)
class EvaluatedActivityRisk:
    assessment_status: AssessmentStatus
    risk_score: int
    severity: SeverityLevel
    summary: str
    reasons: list[str]
    matched_evidence_id: int | None = None


class ProcessCorrelator:
    """Correlates browser, download, Windows process/network, and Android install events."""

    def __init__(
        self,
        *,
        activity_repository: ActivityRepository,
        evidence_adapter: EvidenceBookAdapter,
    ) -> None:
        self.activity_repository = activity_repository
        self.evidence_adapter = evidence_adapter

    def evaluate_event(
        self,
        *,
        event_type: ActivityEventType,
        details: dict[str, Any],
        correlation_id: str | None,
        mode_config: ModeConfig,
    ) -> EvaluatedActivityRisk:
        """Compute a conservative, evidence-based risk assessment for one observed event."""
        reasons: list[str] = []
        risk_score = 5
        matched_evidence_id: int | None = None
        verified_evidence_matched = False

        # Check URL or domain references against Evidence Book (strictly offline)
        url_candidate = details.get("sanitized_url") or details.get("sanitized_source_url")
        domain_candidate = details.get("destination_domain") or details.get("domain")

        if isinstance(url_candidate, str) and url_candidate:
            try:
                analyzed = validate_and_normalize_url(url_candidate)
                ev_match = self.evidence_adapter.check_url(analyzed)
                if ev_match.matched and ev_match.entry is not None:
                    matched_evidence_id = ev_match.entry.id if ev_match.entry.id > 0 else None
                    if ev_match.verified:
                        verified_evidence_matched = True
                        risk_score = max(risk_score, max(90, ev_match.entry.confidence))
                        reasons.append(
                            f"Observed URL matched verified Evidence Book indicator '{ev_match.entry.value}'."
                        )
                    else:
                        risk_score = max(risk_score, 55)
                        reasons.append(
                            f"Observed URL matched unverified Evidence Book indicator '{ev_match.entry.value}'."
                        )
            except URLValidationError:
                pass
        elif isinstance(domain_candidate, str) and domain_candidate:
            ev_match = self.evidence_adapter.check_domain(domain_candidate)
            if ev_match.matched and ev_match.entry is not None:
                matched_evidence_id = ev_match.entry.id if ev_match.entry.id > 0 else None
                if ev_match.verified:
                    verified_evidence_matched = True
                    risk_score = max(risk_score, max(90, ev_match.entry.confidence))
                    reasons.append(
                        f"Destination domain matched verified Evidence Book indicator '{ev_match.entry.value}'."
                    )
                else:
                    risk_score = max(risk_score, 55)
                    reasons.append(
                        f"Destination domain matched unverified Evidence Book indicator '{ev_match.entry.value}'."
                    )

        # Event-type-specific conservative assessment rules
        if event_type == ActivityEventType.WINDOWS_NETWORK_CONNECTION:
            reasons.append(
                "Observed process outbound network connection; network activity alone is not proof of data theft."
            )
            if not verified_evidence_matched and matched_evidence_id is None:
                risk_score = min(risk_score, 15)

        elif event_type == ActivityEventType.ANDROID_APK_DOWNLOAD:
            reasons.append(
                "Observed APK file download; downloading an APK is not proof of application installation."
            )
            if not verified_evidence_matched:
                risk_score = max(risk_score, 25)

        elif event_type == ActivityEventType.ANDROID_APP_INSTALL:
            installer = details.get("installer_package")
            requested_perms = set(details.get("requested_permissions") or [])
            risky_perms = sorted(requested_perms.intersection(_HIGH_RISK_ANDROID_PERMISSIONS))
            if installer and installer not in _OFFICIAL_ANDROID_INSTALLERS:
                risk_score = max(risk_score, 35)
                reasons.append(
                    f"Confirmed installation originated from non-store installer '{installer}'."
                )
            if len(risky_perms) >= 2:
                risk_score = max(risk_score, 60)
                reasons.append(
                    f"Installed package requests multiple sensitive permissions: {', '.join(risky_perms)}."
                )
            if not reasons:
                reasons.append("Confirmed Android application installation recorded for audit timeline.")

        elif event_type in (
            ActivityEventType.WINDOWS_PROCESS_CREATE,
            ActivityEventType.WINDOWS_PROCESS_TERMINATE,
        ):
            exe = details.get("executable") or {}
            if exe.get("signed") is False:
                risk_score = max(risk_score, 30)
                reasons.append("Observed Windows executable is unsigned.")
            if not reasons:
                reasons.append("Observed Windows process lifecycle event recorded.")

        elif event_type == ActivityEventType.BROWSER_DOWNLOAD:
            ext = (details.get("file_extension") or "").lower()
            if ext in {".exe", ".msi", ".apk", ".bat", ".ps1", ".scr"}:
                risk_score = max(risk_score, 35)
                reasons.append(f"Observed browser download of executable/installer file ({ext}).")
            if not reasons:
                reasons.append("Observed browser download recorded.")

        else:
            if not reasons:
                reasons.append("Observed browser navigation/link event recorded.")

        # Cross-event correlation context (only if correlation_id links related prior events)
        if correlation_id:
            prior_items = self.activity_repository.list_by_correlation(correlation_id)
            prior_types = {item.event.event_type for item in prior_items}
            if (
                event_type == ActivityEventType.ANDROID_APP_INSTALL
                and ActivityEventType.ANDROID_APK_DOWNLOAD in prior_types
            ):
                risk_score = max(risk_score, 45)
                reasons.append(
                    "Correlated with a prior APK download event in the same correlation chain."
                )
            if (
                event_type == ActivityEventType.WINDOWS_PROCESS_CREATE
                and ActivityEventType.BROWSER_DOWNLOAD in prior_types
            ):
                risk_score = max(risk_score, 45)
                reasons.append(
                    "Correlated with a prior browser download event in the same correlation chain."
                )

        # Map risk_score to conservative status & severity using configured mode thresholds
        if verified_evidence_matched or risk_score >= mode_config.auto_block_threshold:
            assessment_status = AssessmentStatus.HIGH_RISK
            severity = SeverityLevel.CRITICAL if risk_score >= 90 else SeverityLevel.HIGH
            summary = "High-risk assessment based on verified indicator or elevated correlated signals."
        elif risk_score >= mode_config.warn_threshold:
            assessment_status = AssessmentStatus.SUSPICIOUS
            severity = SeverityLevel.HIGH if risk_score >= 65 else SeverityLevel.MEDIUM
            summary = "Suspicious correlated activity requiring analyst review."
        elif risk_score >= 25:
            assessment_status = AssessmentStatus.NEEDS_REVIEW
            severity = SeverityLevel.LOW
            summary = "Observed activity recorded; additional context recommended before concluding risk."
        else:
            assessment_status = AssessmentStatus.INFORMATIONAL
            severity = SeverityLevel.LOW
            summary = "Observed telemetry recorded with no verified malicious indicator match."

        return EvaluatedActivityRisk(
            assessment_status=assessment_status,
            risk_score=min(max(risk_score, 0), 100),
            severity=severity,
            summary=summary,
            reasons=reasons,
            matched_evidence_id=matched_evidence_id,
        )

    def summarize_correlation(self, correlation_id: str) -> CorrelationChainResponse:
        items: list[ActivityTimelineItem] = self.activity_repository.list_by_correlation(correlation_id)
        has_install = any(
            i.event.event_type == ActivityEventType.ANDROID_APP_INSTALL
            and bool(i.event.details.get("confirmed_installed", True))
            for i in items
        )
        has_network = any(
            i.event.event_type == ActivityEventType.WINDOWS_NETWORK_CONNECTION
            for i in items
        )
        highest = SeverityLevel.LOW
        for item in items:
            if item.risk_assessment is not None:
                sev = item.risk_assessment.severity
                if _SEVERITY_ORDER[sev] > _SEVERITY_ORDER[highest]:
                    highest = sev

        if not items:
            summary = "No events found for this correlation ID."
        else:
            types_seen = ", ".join(sorted({i.event.event_type.value for i in items}))
            summary = f"{len(items)} correlated event(s) observed ({types_seen})."

        return CorrelationChainResponse(
            correlation_id=correlation_id,
            event_count=len(items),
            has_confirmed_android_install=has_install,
            has_network_connection=has_network,
            highest_severity=highest,
            summary=summary,
            items=items,
        )

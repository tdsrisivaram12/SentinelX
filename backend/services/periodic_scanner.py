"""Periodic Mode & Delayed Threat Rescanner for Sentinel Rural X.

Rechecks previously monitored URLs (from scans and PDFs), compares previous vs.
current threat status, and emits alerts whenever a URL escalates to MALICIOUS.
"""
from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import Any

from evidence.evidence_book import EvidenceBook

from .risk_engine import evaluate_url


class PeriodicRescanner:
    def __init__(self, evidence_book: EvidenceBook | None = None) -> None:
        self.eb = evidence_book or EvidenceBook.get()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self.last_run_at: str | None = None
        self.last_summary: dict[str, Any] = {}

    def run_once(self, limit: int = 100) -> dict[str, Any]:
        monitored = self.eb.list_monitored_urls(limit=limit)
        checked = 0
        escalations: list[dict[str, Any]] = []

        for item in monitored:
            url = item["url"]
            prev_status = item["current_status"]
            prev_score = int(item["current_risk_score"])

            verdict = evaluate_url(url, source="periodic_rescan", record_history=False, evidence_book=self.eb)
            updated = self.eb.upsert_monitored_url(
                url=url,
                status=verdict["status"],
                risk_score=verdict["risk_score"],
                source_doc=item.get("source_doc"),
            )
            checked += 1

            if updated["escalated"] or (prev_status == "NO_THREAT_DETECTED" and verdict["status"] == "SUSPICIOUS"):
                alert = self.eb.create_alert(
                    url=url,
                    severity="CRITICAL" if verdict["status"] == "MALICIOUS" else "HIGH",
                    alert_type="DELAYED_THREAT_ESCALATION",
                    message=(
                        f"Delayed threat change detected: {url[:90]} escalated from "
                        f"{prev_status} ({prev_score}) to {verdict['status']} ({verdict['risk_score']})"
                    ),
                )
                escalations.append(
                    {
                        "url": url,
                        "previous_status": prev_status,
                        "current_status": verdict["status"],
                        "previous_risk_score": prev_score,
                        "current_risk_score": verdict["risk_score"],
                        "alert_id": alert["alert_id"],
                    }
                )

        self.last_run_at = datetime.now(timezone.utc).isoformat()
        self.last_summary = {
            "run_at": self.last_run_at,
            "checked_urls": checked,
            "escalations_found": len(escalations),
            "escalations": escalations,
        }
        return self.last_summary

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop, name="sentinel-periodic-scanner", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            interval_min = int(self.eb.get_setting("periodic_interval_minutes", "30") or "30")
            mode = self.eb.get_setting("operating_mode", "24x7")
            if mode == "periodic":
                try:
                    self.run_once(limit=100)
                except Exception:
                    pass
            # Sleep in small chunks so stop() is immediate
            wait_seconds = max(60, interval_min * 60)
            self._stop_event.wait(timeout=wait_seconds)

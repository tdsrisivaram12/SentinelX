"""Local FastAPI real-time threat detection server for Model 1.

Connects the browser extension, external-process monitor, download monitor,
URL/text/QR predictors, file inspector, and security alert stream on
``http://127.0.0.1:8765`` (configurable via ``SENTINELX_API_PORT``).

Run:
    python -m model1.realtime_server
"""
from __future__ import annotations

import argparse
import threading
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .alerts import AlertManager
from .config import API_HOST, API_PORT, MODEL_META_PATH, MODEL_PATH
from .domain_features import split_host
from .download_monitor import DownloadMonitor
from .file_inspector import inspect_file
from .predict_url import URLThreatPredictor
from .process_monitor import ExternalProcessMonitor
from .qr_detector import scan_qr_base64, scan_qr_bytes
from .reputation_checker import ReputationChecker

_HIGH_SEVERITY_ACTIVITIES = {
    "silent_download",
    "auto_install",
    "credential_harvest",
    "clipboard_hijack",
    "script_protocol",
}


class UnauthorizedActivityTracker:
    """Tracks unauthorized background activities and auto-blacklists repeat/critical scam domains."""

    def __init__(self, max_events: int = 300, auto_block_threshold: int = 2) -> None:
        self._lock = threading.Lock()
        self._events: deque[dict] = deque(maxlen=max_events)
        self._domain_hits: dict[str, int] = {}
        self._auto_blocked: set[str] = set()
        self.auto_block_threshold = auto_block_threshold

    @staticmethod
    def _extract_reg_domain(url: str) -> str:
        if not url:
            return ""
        try:
            parsed = urlparse(url if "://" in url else f"http://{url}")
            host = (parsed.hostname or "").lower().strip(".")
            if not host or host in {"localhost", "127.0.0.1"}:
                return ""
            return split_host(host).registered_domain or host
        except Exception:
            return ""

    def record(
        self,
        url: str,
        activity_type: str,
        page_url: str = "",
        details: dict | None = None,
        threat_verdict: dict | None = None,
    ) -> dict:
        details = dict(details or {})
        target_domain = self._extract_reg_domain(url)
        page_domain = self._extract_reg_domain(page_url)
        offender_domain = target_domain or page_domain

        risk_score = float((threat_verdict or {}).get("risk_score", 0.0) or 0.0)
        verdict_decision = (threat_verdict or {}).get("decision", "")
        is_high_risk = (
            activity_type in _HIGH_SEVERITY_ACTIVITIES
            and (verdict_decision == "block" or risk_score >= 0.85)
        )

        auto_blacklisted = False
        blacklisted_domain: str | None = None
        offense_count = 0

        with self._lock:
            if offender_domain:
                self._domain_hits[offender_domain] = self._domain_hits.get(offender_domain, 0) + 1
                offense_count = self._domain_hits[offender_domain]

            should_blacklist = (
                bool(offender_domain)
                and (offense_count >= self.auto_block_threshold or is_high_risk)
            )
            if should_blacklist:
                rc = ReputationChecker.get()
                # Never auto-blacklist major trusted/official platforms (e.g. google.com)
                if offender_domain not in rc.trusted:
                    if offender_domain not in rc.custom_block:
                        rc.add_custom(offender_domain, allow=False)
                    self._auto_blocked.add(offender_domain)
                    auto_blacklisted = True
                    blacklisted_domain = offender_domain

            entry = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "url": url,
                "page_url": page_url,
                "activity_type": activity_type,
                "offender_domain": offender_domain or None,
                "offense_count": offense_count,
                "auto_blacklisted": auto_blacklisted,
                "blacklisted_domain": blacklisted_domain,
                "threat_label": (threat_verdict or {}).get("label"),
                "threat_risk_score": risk_score if threat_verdict else None,
                "details": details,
            }
            self._events.appendleft(entry)
            return entry

    def recent(self, limit: int = 50) -> list[dict]:
        with self._lock:
            return list(self._events)[:limit]

    def summary(self) -> dict:
        with self._lock:
            return {
                "total_blocked": len(self._events),
                "auto_blacklisted_domains": sorted(self._auto_blocked),
                "top_offenders": sorted(
                    [{"domain": d, "count": c} for d, c in self._domain_hits.items()],
                    key=lambda x: x["count"],
                    reverse=True,
                )[:20],
            }


process_monitor = ExternalProcessMonitor()
download_monitor = DownloadMonitor()
unauthorized_tracker = UnauthorizedActivityTracker()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    URLThreatPredictor.get()
    process_monitor.start()
    download_monitor.start()
    try:
        yield
    finally:
        process_monitor.stop()
        download_monitor.stop()


app = FastAPI(
    title="SentinelX Model 1 — Real-Time URL, QR & Activity Threat Detection API",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


class URLRequest(BaseModel):
    url: str
    check_online: bool = False
    emit_alert: bool = True
    source: str = "browser"


class BatchURLRequest(BaseModel):
    urls: list[str] = Field(default_factory=list)
    check_online: bool = False


class TextScanRequest(BaseModel):
    text: str
    check_online: bool = False
    emit_alert: bool = True


class QRBase64Request(BaseModel):
    image_base64: str
    check_online: bool = False
    emit_alert: bool = True


class ClickEventRequest(BaseModel):
    url: str
    decision: str = "allow"
    protocol: Optional[str] = None


class UnauthorizedAccessRequest(BaseModel):
    url: str
    activity_type: str          # silent_download | hidden_iframe | background_redirect | auto_install | script_protocol | credential_harvest | clipboard_hijack | silent_popup | hidden_embed
    page_url: str = ""
    details: dict = Field(default_factory=dict)


class UserAuthorizationRequest(BaseModel):
    url: str
    action: str                 # proceed_once | trust_domain | revoke_override
    target: str = ""
    confirmed: bool = True


class FileInspectRequest(BaseModel):
    path: str
    check_signature: bool = True


class OverrideRequest(BaseModel):
    target: str
    allow: bool = True


class RemoveOverrideRequest(BaseModel):
    target: str


@app.get("/health")
def health():
    pred = URLThreatPredictor.get()
    return {
        "status": "ok",
        "model_loaded": pred.booster is not None,
        "model_path": str(MODEL_PATH),
        "thresholds": {"warn": pred.warn_threshold, "block": pred.block_threshold},
        "monitors": {
            "process_monitor": process_monitor.running,
            "download_monitor": download_monitor.running,
            "watch_dir": str(download_monitor.watch_dir),
        },
        "meta_exists": MODEL_META_PATH.exists(),
    }


@app.post("/api/v1/url/predict")
def api_predict_url(req: URLRequest):
    verdict = URLThreatPredictor.get().predict(
        req.url,
        check_online=req.check_online,
        emit_alert=req.emit_alert,
        source_tag=req.source,
    )
    return verdict.to_dict()


@app.post("/api/v1/url/batch")
def api_predict_batch(req: BatchURLRequest):
    pred = URLThreatPredictor.get()
    return {"results": [v.to_dict() for v in pred.predict_batch(req.urls[:200], check_online=req.check_online)]}


@app.post("/api/v1/text/scan")
def api_scan_text(req: TextScanRequest):
    return URLThreatPredictor.get().scan_text(req.text, check_online=req.check_online, emit_alert=req.emit_alert)


@app.post("/api/v1/qr/scan")
async def api_scan_qr_upload(file: UploadFile = File(...), check_online: bool = False):
    raw = await file.read()
    if not raw:
        raise HTTPException(status_code=400, detail="Empty image upload")
    return scan_qr_bytes(raw, check_online=check_online, emit_alert=True)


@app.post("/api/v1/qr/scan-base64")
def api_scan_qr_b64(req: QRBase64Request):
    try:
        return scan_qr_base64(req.image_base64, check_online=req.check_online, emit_alert=req.emit_alert)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid base64 image: {exc}")


@app.post("/api/v1/events/click")
def api_record_click(req: ClickEventRequest):
    process_monitor.record_link_click(req.url, req.decision)
    if req.protocol:
        AlertManager.get().emit(
            category="protocol",
            severity="high",
            decision="warn",
            title=f"External protocol triggered: {req.protocol}:",
            message=f"Link attempted to launch external handler: {req.url[:100]}",
            indicator=req.url,
            details={"protocol": req.protocol},
        )
    return {"recorded": True}


@app.post("/api/v1/events/unauthorized")
def api_unauthorized_access(req: UnauthorizedAccessRequest):
    threat_verdict = None
    if req.url and req.url.lower().startswith(("http://", "https://")):
        try:
            threat_verdict = URLThreatPredictor.get().predict(
                req.url,
                check_online=False,
                emit_alert=False,
                source_tag=f"unauthorized:{req.activity_type}",
            ).to_dict()
        except Exception:
            threat_verdict = None

    tracked = unauthorized_tracker.record(
        url=req.url,
        activity_type=req.activity_type,
        page_url=req.page_url,
        details=req.details,
        threat_verdict=threat_verdict,
    )

    extra_msg = ""
    if tracked["auto_blacklisted"] and tracked["blacklisted_domain"]:
        extra_msg = f" [Domain '{tracked['blacklisted_domain']}' auto-blacklisted]"

    alert = AlertManager.get().emit(
        category="unauthorized_bg",
        severity="critical",
        decision="block",
        title=f"BLOCKED Unauthorized Activity ({req.activity_type})",
        message=(
            f"Blocked unauthorized {req.activity_type} without user permission: "
            f"{req.url[:110]}{extra_msg}"
        ),
        indicator=req.url,
        details={
            "activity_type": req.activity_type,
            "page_url": req.page_url,
            "offender_domain": tracked["offender_domain"],
            "offense_count": tracked["offense_count"],
            "auto_blacklisted": tracked["auto_blacklisted"],
            "blacklisted_domain": tracked["blacklisted_domain"],
            "threat_label": tracked["threat_label"],
            "threat_risk_score": tracked["threat_risk_score"],
            **req.details,
        },
    )
    return {
        "blocked": True,
        "auto_blacklisted": tracked["auto_blacklisted"],
        "blacklisted_domain": tracked["blacklisted_domain"],
        "offense_count": tracked["offense_count"],
        "threat_verdict": threat_verdict,
        "alert": alert.to_dict(),
    }


@app.get("/api/v1/events/unauthorized")
def api_list_unauthorized(limit: int = 50):
    return {
        **unauthorized_tracker.summary(),
        "events": unauthorized_tracker.recent(limit=limit),
    }


@app.post("/api/v1/events/authorization")
def api_user_authorization(req: UserAuthorizationRequest):
    alert = AlertManager.get().emit(
        category="user_authorization",
        severity="medium",
        decision="allow" if req.action in {"proceed_once", "trust_domain"} else "warn",
        title=f"User Authorization Override ({req.action})",
        message=f"User explicitly authorized '{req.action}' for {(req.target or req.url)[:110]}",
        indicator=req.target or req.url,
        details={"action": req.action, "url": req.url, "target": req.target, "confirmed": req.confirmed},
    )
    return {"recorded": True, "alert": alert.to_dict()}


@app.get("/api/v1/quarantine")
def api_quarantine():
    return {
        "quarantine_dir": str(download_monitor.quarantine_dir),
        "auto_quarantine": download_monitor.auto_quarantine,
        "files": download_monitor.list_quarantine(),
    }


@app.post("/api/v1/file/inspect")
def api_inspect_file(req: FileInspectRequest):
    p = Path(req.path)
    if not p.exists() or not p.is_file():
        raise HTTPException(status_code=404, detail=f"File not found: {req.path}")
    return inspect_file(p, check_signature=req.check_signature).to_dict()


@app.get("/api/v1/monitors/processes")
def api_processes(limit: int = 50):
    return {"running": process_monitor.running, "events": process_monitor.recent_events(limit=limit)}


@app.get("/api/v1/monitors/downloads")
def api_downloads(limit: int = 50):
    return {
        "running": download_monitor.running,
        "watch_dir": str(download_monitor.watch_dir),
        "events": download_monitor.recent_downloads(limit=limit),
    }


@app.get("/api/v1/alerts")
def api_alerts(limit: int = 50, category: Optional[str] = None, severity: Optional[str] = None):
    return {"alerts": AlertManager.get().recent(limit=limit, category=category, severity=severity)}


@app.post("/api/v1/reputation/override")
def api_reputation_override(req: OverrideRequest):
    ReputationChecker.get().add_custom(req.target, allow=req.allow)
    return {"status": "updated", "target": req.target, "allow": req.allow}


@app.get("/api/v1/reputation/overrides")
def api_list_reputation_overrides():
    return ReputationChecker.get().list_custom()


@app.delete("/api/v1/reputation/override")
def api_remove_reputation_override(req: RemoveOverrideRequest):
    removed = ReputationChecker.get().remove_custom(req.target)
    return {"status": "removed" if removed else "not_found", "target": req.target, "removed": removed}


def main(argv=None) -> None:
    import uvicorn

    ap = argparse.ArgumentParser(description="Start SentinelX Model 1 real-time API server")
    ap.add_argument("--host", default=API_HOST)
    ap.add_argument("--port", type=int, default=API_PORT)
    args = ap.parse_args(argv)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()

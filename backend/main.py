"""Sentinel Rural X — Unified FastAPI Backend.

Combines:
  - Model 1 (URL, QR, Process/Download/File Inspector, Unauthorized Access Engine)
  - Model 2 (PDF & Multi-Format Document Threat Detection)
  - Central SQLite Evidence Book (5 tables + tamper-evident SHA-256 hash chain)
  - Unified Risk Decision Engine & Periodic Delayed Threat Rescanner
  - SENTINELX1 Server Routers (/auth, /threats, /pairing, /monitoring)

Run:
    python -m backend.main
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, File, Header, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from evidence.evidence_book import EvidenceBook
from model1.file_inspector import inspect_file
from model1.predict_url import URLThreatPredictor
from model1.qr_detector import scan_qr_bytes
from model1.realtime_server import app as model1_app, download_monitor as m1_download_monitor, process_monitor as m1_process_monitor
from model1.reputation_checker import ReputationChecker

from .schemas import (
    EvidenceAddRequest,
    EvidenceStatusUpdateRequest,
    InterventionDecisionRequest,
    InterventionTriggerRequest,
    LoginAccountRequest,
    ModeUpdateRequest,
    PermissionsUpdateRequest,
    RegisterAccountRequest,
    URLScanRequest,
    URLScanResponse,
)
from .services.desktop_popup import show_desktop_alert
from .services.periodic_scanner import PeriodicRescanner
from .services.risk_engine import MODEL1_VERSION, MODEL2_VERSION, evaluate_document, evaluate_url
from .services.user_store import UserAndInterventionStore

try:
    from llm_assistant.config import load_project_env as _load_project_env

    _load_project_env()
except Exception:
    pass

MAX_UPLOAD_BYTES = int(os.getenv("SENTINEL_MAX_UPLOAD_BYTES", str(15 * 1024 * 1024)))
ADMIN_API_KEY = os.getenv("SENTINEL_ADMIN_KEY", "")
ROOT_DIR = Path(__file__).resolve().parent.parent

periodic_rescanner = PeriodicRescanner()


def _require_admin(x_admin_key: Optional[str] = Header(default=None)) -> None:
    if ADMIN_API_KEY and x_admin_key != ADMIN_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing X-Admin-Key")


def _register_real_models(eb: EvidenceBook) -> None:
    """Load real evaluation metrics from Model 1 and Model 2 artifacts (never fabricated)."""
    m1_metrics_path = ROOT_DIR / "model1" / "reports" / "metrics.json"
    if m1_metrics_path.is_file():
        try:
            m1_metrics = json.loads(m1_metrics_path.read_text(encoding="utf-8"))
            mtime = datetime.fromtimestamp(m1_metrics_path.stat().st_mtime, tz=timezone.utc).isoformat()
            eb.register_model(
                model_id="model1-url-xgb",
                model_name="Model 1 — URL & QR Threat Classifier (XGBoost)",
                model_version=MODEL1_VERSION,
                training_date=mtime,
                evaluation_metrics=m1_metrics,
                deployment_status="ACTIVE",
            )
        except Exception:
            pass

    m2_metrics_path = ROOT_DIR / "model2" / "artifacts" / "evaluation_report.json"
    if m2_metrics_path.is_file():
        try:
            m2_metrics = json.loads(m2_metrics_path.read_text(encoding="utf-8"))
            mtime = datetime.fromtimestamp(m2_metrics_path.stat().st_mtime, tz=timezone.utc).isoformat()
            eb.register_model(
                model_id="model2-doc-xgb",
                model_name="Model 2 — PDF & Document Threat Classifier (XGBoost)",
                model_version=MODEL2_VERSION,
                training_date=mtime,
                evaluation_metrics=m2_metrics,
                deployment_status="ACTIVE",
            )
        except Exception:
            pass

    sxml_meta_path = ROOT_DIR / "sentinelx_ml" / "model" / "metadata.json"
    if sxml_meta_path.is_file():
        try:
            sxml_meta = json.loads(sxml_meta_path.read_text(encoding="utf-8"))
            mtime = datetime.fromtimestamp(sxml_meta_path.stat().st_mtime, tz=timezone.utc).isoformat()
            eb.register_model(
                model_id="member2-sentinelx-ml-rf",
                model_name="Member 2 — Secondary URL Threat Classifier (Random Forest)",
                model_version=str(sxml_meta.get("model_version", "sentinelx-rf-v1")),
                training_date=str(sxml_meta.get("trained_at", mtime)),
                evaluation_metrics=sxml_meta.get("metrics", sxml_meta),
                deployment_status="ACTIVE",
            )
        except Exception:
            pass


@asynccontextmanager
async def lifespan(_app: FastAPI):
    eb = EvidenceBook.get()
    UserAndInterventionStore.get()
    _register_real_models(eb)
    URLThreatPredictor.get()
    periodic_rescanner.start()
    try:
        m1_process_monitor.start()
        m1_download_monitor.start()
    except Exception:
        pass

    # Also initialize SENTINELX1 async SQLite database if server package is available
    sx_engine = None
    try:
        from server.config.settings import get_settings
        from server.database.session import create_all_tables, init_engine

        sx_engine = init_engine(get_settings().database_url)
        await create_all_tables(sx_engine)
    except Exception:
        sx_engine = None

    try:
        yield
    finally:
        periodic_rescanner.stop()
        try:
            m1_process_monitor.stop()
            m1_download_monitor.stop()
        except Exception:
            pass
        if sx_engine is not None:
            await sx_engine.dispose()


app = FastAPI(
    title="SENTINEL RURAL X — Unified Cybersecurity Platform API",
    version="2.1.0",
    description=(
        "Unified FastAPI backend combining Model 1 (URL/QR/Real-Time), "
        "Model 2 (PDF & Document Threat Analysis), SQLite Evidence Book, "
        "Periodic Delayed Scanner, and SENTINELX1 Cross-Device Services."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ------------------------------------------------------------------ Core Sentinel Rural X API Contract
@app.get("/api/health", tags=["System"])
def api_health():
    pred = URLThreatPredictor.get()
    eb = EvidenceBook.get()
    return {
        "status": "ok",
        "platform": "SENTINEL RURAL X",
        "version": "2.1.0",
        "model1_loaded": pred.booster is not None,
        "model2_artifact_present": (ROOT_DIR / "model2" / "artifacts" / "best_pdf_threat_model.joblib").is_file(),
        "operating_mode": eb.get_setting("operating_mode", "24x7"),
        "evidence_book_db": str(eb.db_path),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/models", tags=["System"])
def api_models():
    eb = EvidenceBook.get()
    models = eb.list_models()
    if not models:
        _register_real_models(eb)
        models = eb.list_models()
    return {"models": models}


@app.post("/api/scan", response_model=URLScanResponse, tags=["Scanning"])
def api_scan_url(req: URLScanRequest):
    return evaluate_url(
        url=req.url,
        source=req.source,
        check_online=req.check_online,
        record_history=True,
    )


@app.post("/api/scan/qr", tags=["Scanning"])
async def api_scan_qr(file: UploadFile = File(...), check_online: bool = False):
    raw = await file.read()
    if not raw:
        raise HTTPException(status_code=400, detail="Empty QR image upload")
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Uploaded file exceeds size limit")

    qr_res = scan_qr_bytes(raw, check_online=check_online, emit_alert=False)
    eb = EvidenceBook.get()
    unified_findings = []
    for f in qr_res.get("findings") or []:
        if f.get("kind") == "url" and f.get("raw_data"):
            ur = evaluate_url(f["raw_data"], source="qr_scan", check_online=check_online, record_history=True, evidence_book=eb)
            unified_findings.append({"raw_data": f["raw_data"], "kind": "url", "verdict": ur})
        else:
            raw_data = str(f.get("raw_data", ""))
            decision = str(f.get("decision", "warn")).upper()
            status = "MALICIOUS" if decision == "BLOCK" else ("SUSPICIOUS" if decision == "WARN" else "NO_THREAT_DETECTED")
            eb.record_scan(raw_data[:200], "qr_scan", f.get("kind", "non_url"), status, 80 if decision == "BLOCK" else 45, decision, MODEL1_VERSION)
            unified_findings.append({"raw_data": raw_data, "kind": f.get("kind", "non_url"), "verdict": f})

    return {
        "filename": file.filename,
        "qr_detected": qr_res.get("qr_detected", False),
        "count": qr_res.get("count", 0),
        "overall_decision": str(qr_res.get("overall_decision", "allow")).upper(),
        "findings": unified_findings,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/api/scan/pdf", tags=["Scanning"])
async def api_scan_pdf(file: UploadFile = File(...)):
    raw = await file.read()
    if not raw:
        raise HTTPException(status_code=400, detail="Empty document upload")
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Uploaded file exceeds size limit")

    filename = Path(file.filename or "uploaded.pdf").name
    suffix = Path(filename).suffix or ".pdf"
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        tmp.write(raw)
        tmp_path = Path(tmp.name)
    try:
        return evaluate_document(tmp_path, original_filename=filename)
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass


@app.post("/api/scan/apk", tags=["Scanning"])
async def api_scan_apk(file: UploadFile = File(...)):
    raw = await file.read()
    if not raw:
        raise HTTPException(status_code=400, detail="Empty APK upload")
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Uploaded file exceeds size limit")

    filename = Path(file.filename or "uploaded.apk").name
    with tempfile.NamedTemporaryFile(delete=False, suffix=".apk") as tmp:
        tmp.write(raw)
        tmp_path = Path(tmp.name)
    try:
        rep = inspect_file(tmp_path, check_signature=False).to_dict()
        decision = str(rep.get("decision", "warn")).upper()
        status = "MALICIOUS" if decision == "BLOCK" else ("SUSPICIOUS" if decision == "WARN" else "NO_THREAT_DETECTED")
        score = int(round(float(rep.get("risk_score", 0.5)) * 100))
        eb = EvidenceBook.get()
        eb.record_scan(f"apk://{filename}", "apk_static", rep.get("detected_type"), status, score, decision, "apk-static-v1")
        if status in {"MALICIOUS", "SUSPICIOUS"}:
            eb.create_alert(
                url=f"apk://{filename}",
                severity="CRITICAL" if status == "MALICIOUS" else "HIGH",
                alert_type="APK_STATIC_ANALYSIS",
                message=f"APK static inspection flagged {filename} ({status}, {score}/100)",
            )
        return {
            "filename": filename,
            "status": status,
            "risk_score": score,
            "action": decision,
            "note": "Static file & archive inspection only (separate from download-link URL detection).",
            "inspection": rep,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass


# ------------------------------------------------------------------ Evidence Book, History, Alerts, Modes
@app.get("/api/evidence", tags=["Evidence Book"])
def api_get_evidence(
    limit: int = 100,
    status: Optional[str] = None,
    threat_type: Optional[str] = None,
    include_expired: bool = False,
):
    items = EvidenceBook.get().list_evidence(
        limit=limit, status=status, threat_type=threat_type, include_expired=include_expired
    )
    return {"count": len(items), "evidence": items}


@app.post("/api/evidence", tags=["Evidence Book"], dependencies=[Depends(_require_admin)])
def api_add_evidence(req: EvidenceAddRequest):
    entry = EvidenceBook.get().add_indicator(
        url=req.url,
        threat_type=req.threat_type,
        source=req.source,
        confidence=req.confidence,
        verification_status=req.verification_status,
        expiry_days=req.expiry_days,
        model_version=MODEL1_VERSION,
        evidence_details=req.evidence_details,
    )
    return {"status": "saved", "entry": entry}


@app.patch("/api/evidence/{evidence_id}", tags=["Evidence Book"], dependencies=[Depends(_require_admin)])
def api_update_evidence_status(evidence_id: str, req: EvidenceStatusUpdateRequest):
    updated = EvidenceBook.get().update_verification_status(evidence_id, req.verification_status)
    if not updated:
        raise HTTPException(status_code=404, detail="Evidence entry not found")
    return {"status": "updated", "entry": updated}


@app.get("/api/alerts", tags=["Monitoring"])
def api_get_alerts(limit: int = 100, severity: Optional[str] = None):
    return {"alerts": EvidenceBook.get().list_alerts(limit=limit, severity=severity)}


@app.get("/api/history", tags=["Monitoring"])
def api_get_history(limit: int = 100):
    return {"history": EvidenceBook.get().list_history(limit=limit)}


@app.get("/api/history/verify", tags=["Monitoring"])
def api_verify_history():
    return EvidenceBook.get().verify_history_chain()


@app.get("/api/reports", tags=["Monitoring"])
def api_get_threat_reports(limit: int = 100):
    return {"reports": EvidenceBook.get().list_threat_reports(limit=limit)}


@app.get("/api/stats", tags=["Dashboard"])
def api_get_stats():
    return EvidenceBook.get().get_stats()


@app.get("/api/mode", tags=["Operating Mode"])
def api_get_mode():
    eb = EvidenceBook.get()
    return {
        "mode": eb.get_setting("operating_mode", "24x7"),
        "periodic_interval_minutes": int(eb.get_setting("periodic_interval_minutes", "30")),
        "last_periodic_run": periodic_rescanner.last_run_at,
    }


@app.post("/api/mode", tags=["Operating Mode"])
def api_set_mode(req: ModeUpdateRequest):
    eb = EvidenceBook.get()
    eb.set_setting("operating_mode", req.mode)
    if req.periodic_interval_minutes is not None:
        eb.set_setting("periodic_interval_minutes", str(req.periodic_interval_minutes))
    return api_get_mode()


@app.post("/api/periodic/run", tags=["Operating Mode"])
def api_run_periodic_now(limit: int = 100):
    return periodic_rescanner.run_once(limit=limit)


# ------------------------------------------------------------------ User Accounts, Device Permissions & Live Allow/Block Interventions
def _extract_bearer(authorization: Optional[str]) -> str:
    if not authorization:
        return ""
    if authorization.lower().startswith("bearer "):
        return authorization.split(" ", 1)[1].strip()
    return authorization.strip()


@app.post("/api/auth/register", tags=["User Auth"])
def api_user_register(req: RegisterAccountRequest):
    try:
        return UserAndInterventionStore.get().create_user(req.full_name, req.email, req.password)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/auth/login", tags=["User Auth"])
def api_user_login(req: LoginAccountRequest):
    res = UserAndInterventionStore.get().authenticate(req.email, req.password)
    if not res:
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    return res


@app.get("/api/auth/me", tags=["User Auth"])
def api_user_me(authorization: Optional[str] = Header(default=None)):
    token = _extract_bearer(authorization)
    info = UserAndInterventionStore.get().get_user_by_token(token)
    if not info:
        raise HTTPException(status_code=401, detail="Not authenticated.")
    return info


@app.post("/api/auth/permissions", tags=["User Auth"])
def api_user_permissions(req: PermissionsUpdateRequest, authorization: Optional[str] = Header(default=None)):
    token = _extract_bearer(authorization)
    info = UserAndInterventionStore.get().get_user_by_token(token)
    if not info:
        raise HTTPException(status_code=401, detail="Not authenticated.")
    perms = UserAndInterventionStore.get().update_permissions(
        user_id=info["user"]["id"],
        browser_link_guard=req.browser_link_guard,
        download_pdf_guard=req.download_pdf_guard,
        process_data_guard=req.process_data_guard,
        overlay_alerts=req.overlay_alerts,
        periodic_recheck=req.periodic_recheck,
    )
    return {"status": "saved", "permissions": perms}


@app.get("/api/interventions", tags=["Live Interventions"])
def api_list_interventions(status: Optional[str] = None, limit: int = 50):
    store = UserAndInterventionStore.get()
    return {
        "pending_count": len(store.list_interventions(status="PENDING", limit=100)),
        "monitors": {
            "process_monitor": m1_process_monitor.running,
            "download_monitor": m1_download_monitor.running,
            "watch_dir": str(m1_download_monitor.watch_dir),
        },
        "interventions": store.list_interventions(status=status, limit=limit),
    }


@app.post("/api/interventions/trigger", tags=["Live Interventions"])
def api_trigger_intervention(req: InterventionTriggerRequest):
    eb = EvidenceBook.get()
    store = UserAndInterventionStore.get()
    matched = eb.match_url(req.source_path_or_url)
    community_flagged = matched is not None

    if community_flagged:
        title = "DO NOT OPEN — Flagged by Sentinel Rural X Agents"
        message = (
            f"Our Sentinel Rural X agents have already faced this as {matched.get('threat_type', req.threat_type)}. "
            f"Blocked unauthorized activity from: {req.source_path_or_url}"
        )
    else:
        title = f"STOPPED Unauthorized {req.threat_type.title()} Activity"
        message = f"{req.reason} — Source: {req.source_path_or_url}"

    item = store.create_intervention(
        source_type=req.source_type,
        source_path_or_url=req.source_path_or_url,
        threat_type=req.threat_type,
        risk_score=req.risk_score,
        title=title,
        message=message,
        community_flagged=community_flagged,
    )

    eb.record_scan(
        url=req.source_path_or_url,
        source_type=req.source_type,
        model_prediction=req.threat_type.upper(),
        threat_status="MALICIOUS",
        risk_score=req.risk_score,
        action="BLOCK",
        model_version=MODEL1_VERSION,
    )
    eb.create_alert(
        url=req.source_path_or_url,
        severity="CRITICAL",
        alert_type=f"LIVE_STOP_{req.source_type.upper()}",
        message=message,
    )
    eb.upsert_monitored_url(req.source_path_or_url, "MALICIOUS", req.risk_score)
    show_desktop_alert(title, message)
    return {"stopped": True, "intervention": item}


@app.post("/api/interventions/{intervention_id}/decide", tags=["Live Interventions"])
def api_decide_intervention(intervention_id: str, req: InterventionDecisionRequest):
    store = UserAndInterventionStore.get()
    eb = EvidenceBook.get()
    updated = store.resolve_intervention(intervention_id, req.decision)
    if not updated:
        raise HTTPException(status_code=404, detail="Intervention not found.")

    target = updated["source_path_or_url"]
    if req.decision == "ALLOW":
        # User explicitly needs this link/file -> allow for this user,
        # BUT STILL record in Evidence Book so other/new users get the community warning popup!
        eb.add_indicator(
            url=target,
            threat_type=updated["threat_type"],
            source="community_agent_detection",
            confidence=max(0.85, updated["risk_score"] / 100.0),
            verification_status="CONFIRMED",
            expiry_days=90,
            model_version=MODEL1_VERSION,
            evidence_details={
                "note": "User chose Allow for personal need; preserved in Evidence Book to warn other users.",
                "source_type": updated["source_type"],
            },
        )
        eb.record_scan(
            url=target,
            source_type=f"{updated['source_type']}_user_allowed",
            model_prediction=updated["threat_type"],
            threat_status="SUSPICIOUS",
            risk_score=updated["risk_score"],
            action="ALLOW",
            model_version=MODEL1_VERSION,
        )
    else:
        # Permanently block & store in Evidence Book
        eb.add_indicator(
            url=target,
            threat_type=updated["threat_type"],
            source="user_confirmed_block",
            confidence=max(0.95, updated["risk_score"] / 100.0),
            verification_status="CONFIRMED",
            expiry_days=180,
            model_version=MODEL1_VERSION,
            evidence_details={"source_type": updated["source_type"]},
        )
        if target.lower().startswith(("http://", "https://")):
            try:
                ReputationChecker.get().add_custom(target, allow=False)
            except Exception:
                pass
        eb.record_scan(
            url=target,
            source_type=f"{updated['source_type']}_user_blocked",
            model_prediction=updated["threat_type"],
            threat_status="MALICIOUS",
            risk_score=updated["risk_score"],
            action="BLOCK",
            model_version=MODEL1_VERSION,
        )

    return {"status": "resolved", "intervention": updated}


@app.get("/api/threat-intel/status", tags=["Threat Intelligence"])
def api_threat_intel_status():
    ti_dir = ROOT_DIR / "threat_intelligence"
    sample_feed = ti_dir / "feeds" / "sample_feed.json"
    return {
        "available": (ti_dir / "threat_intel").is_dir(),
        "sample_feed_exists": sample_feed.is_file(),
        "person3_backend_mounted": any(getattr(r, "path", "") == "/person3" for r in app.routes),
        "secondary_ml_available": (ROOT_DIR / "sentinelx_ml" / "model" / "sentinelx_url_rf.joblib").is_file(),
    }


@app.post("/api/threat-intel/sync", tags=["Threat Intelligence"])
def api_threat_intel_sync(use_sample_feed: bool = True):
    """Sync indicators from Member 4's threat_intelligence feed module into the central Evidence Book."""
    ti_dir = ROOT_DIR / "threat_intelligence"
    if str(ti_dir) not in sys.path:
        sys.path.insert(0, str(ti_dir))

    eb = EvidenceBook.get()
    imported = 0
    if use_sample_feed:
        sample_path = ti_dir / "feeds" / "sample_feed.json"
        if not sample_path.is_file():
            raise HTTPException(status_code=404, detail="Sample threat feed not found")
        from threat_intel.config import ThreatIntelSettings
        from threat_intel.feeds.local_json import LocalJsonThreatFeed

        feed = LocalJsonThreatFeed(ThreatIntelSettings(), file_path=sample_path)
        fetch_res = feed.fetch()
        for item in fetch_res.indicators:
            raw_url = getattr(item, "value", None) or getattr(item, "url", None) or ""
            if not raw_url:
                continue
            eb.add_indicator(
                url=raw_url,
                threat_type=str(getattr(item, "threat_type", "PHISHING") or "PHISHING"),
                source=f"threat_intel:{getattr(item, 'source_feed', 'local_curated')}",
                confidence=float(getattr(item, "confidence", 0.9) or 0.9),
                verification_status="CONFIRMED",
                expiry_days=30,
            )
            imported += 1
    return {"status": "synced", "imported_indicators": imported}


# ------------------------------------------------------------------ Mount Existing Model 1, SENTINELX1 & Member 3 Routers
# 1. Include all Model 1 /api/v1/* endpoints so Model 1 browser extension works seamlessly
for route in model1_app.routes:
    path = getattr(route, "path", "")
    if path.startswith("/api/v1/") or path == "/health":
        app.router.routes.append(route)

# 2. Include all SENTINELX1 server/ routers (/auth, /threats, /pairing, /monitoring) if installed
for _mod_name in (
    "server.auth.router",
    "server.threats.router",
    "server.pairing.router",
    "server.monitoring.router",
):
    try:
        _mod = __import__(_mod_name, fromlist=["router"])
        app.include_router(_mod.router)
    except Exception:
        pass

# 3. Mount Member 3 Backend (person3_backend) under /person3 so all Member 3 routes stay live without conflicts
try:
    _p3_dir = ROOT_DIR / "person3_backend"
    _ti_dir = ROOT_DIR / "threat_intelligence"
    for _d in (_p3_dir, _ti_dir):
        if _d.is_dir() and str(_d) not in sys.path:
            sys.path.insert(0, str(_d))
    if (_p3_dir / "app" / "main.py").is_file():
        from app.main import create_app as _create_p3_app

        app.mount("/person3", _create_p3_app())
except Exception:
    pass

# 4. Mount SentinelX AI Security Assistant router (/api/ai/*) — strictly read-only & advisory
try:
    from .routers.ai_router import router as _ai_router

    app.include_router(_ai_router)
except Exception:
    pass


def main(argv=None) -> None:
    import uvicorn

    ap = argparse.ArgumentParser(description="Start SENTINEL RURAL X Unified FastAPI Backend")
    ap.add_argument("--host", default=os.getenv("SENTINEL_HOST", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=int(os.getenv("SENTINEL_PORT", "8000")))
    args = ap.parse_args(argv)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()

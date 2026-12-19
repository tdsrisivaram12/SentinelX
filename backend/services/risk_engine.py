"""Unified Risk Decision Engine combining Evidence Book, Model 1 (URL/QR), and Model 2 (PDF/Doc)."""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from evidence.evidence_book import EvidenceBook
from model1.predict_url import URLThreatPredictor

_SENSITIVE_PARAM_RE = re.compile(
    r"(?i)(token|pass|pwd|secret|key|auth|session|sid|otp|code|card|cvv|pin|signature)"
)
MODEL1_VERSION = "url-xgb-v1"
MODEL2_VERSION = "doc-xgb-v2"

_doc_predictor = None


def redact_url(url: str) -> str:
    """Redact sensitive query parameters before logging or returning URLs."""
    try:
        parts = urlsplit(url)
        if not parts.query:
            return url
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        redacted = [
            (k, "[REDACTED]" if _SENSITIVE_PARAM_RE.search(k) else v)
            for k, v in pairs
        ]
        return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(redacted), ""))
    except Exception:
        return url


def _patch_sklearn_unpickle_compat() -> None:
    """Restore sklearn 1.5 compatibility shims when loading legacy joblib bundles on newer sklearn."""
    try:
        import sklearn.compose._column_transformer as _ct

        if not hasattr(_ct, "_RemainderColsList"):
            class _RemainderColsList(list):
                pass

            _ct._RemainderColsList = _RemainderColsList
    except Exception:
        pass
    try:
        from sklearn.impute import SimpleImputer

        if not hasattr(SimpleImputer, "_fill_dtype"):
            SimpleImputer._fill_dtype = property(lambda self: getattr(self, "_fit_dtype", object))
    except Exception:
        pass


def get_document_predictor():
    """Lazy-load Model 2 DocumentThreatPredictor (PDF + Office/RTF/CSV/TXT)."""
    global _doc_predictor
    if _doc_predictor is None:
        _patch_sklearn_unpickle_compat()
        from model2.predict_document import DocumentThreatPredictor

        # Pass url_model_path=None so we reuse Model 1's fast XGBoost URL engine
        # instead of loading a duplicate 676MB RF model into RAM unless explicitly requested.
        use_m2_url = os.getenv("SENTINEL_LOAD_MODEL2_URL_RF", "0") == "1"
        _doc_predictor = DocumentThreatPredictor(
            url_model_path=None if not use_m2_url else None
        )
    return _doc_predictor


def evaluate_url(
    url: str,
    source: str = "manual",
    check_online: bool = False,
    record_history: bool = True,
    evidence_book: EvidenceBook | None = None,
) -> dict[str, Any]:
    """Full Sentinel Rural X pipeline: Evidence Book -> Model 1 ML+Rules -> Risk Decision -> Audit."""
    eb = evidence_book or EvidenceBook.get()
    safe_url = redact_url(url.strip())
    now = datetime.now(timezone.utc).isoformat()

    # 1. Check Evidence Book first (confirmed indicators)
    matched = eb.match_url(url)
    if matched is not None:
        score = max(85, min(100, int(round(float(matched.get("confidence", 0.95)) * 100))))
        threat_type = matched.get("threat_type", "PHISHING")
        reasons = [
            f"Confirmed threat in Evidence Book ({matched.get('match_type', 'exact')} match, source: {matched.get('source')})"
        ]
        result = {
            "url": safe_url,
            "status": "MALICIOUS",
            "risk_score": score,
            "threat_type": threat_type,
            "action": "BLOCK",
            "model_version": matched.get("model_version") or MODEL1_VERSION,
            "matched_indicator": True,
            "reasons": reasons,
            "probabilities": None,
            "timestamp": now,
        }
        if record_history:
            eb.record_scan(safe_url, source, threat_type, "MALICIOUS", score, "BLOCK", result["model_version"])
            eb.create_alert(safe_url, "CRITICAL", "EVIDENCE_BOOK_MATCH", reasons[0])
            eb.upsert_monitored_url(safe_url, "MALICIOUS", score)
        return result

    # 2. Run Model 1 ML + Rules classifier
    try:
        pred = URLThreatPredictor.get()
        verdict = pred.predict(url, check_online=check_online, emit_alert=False, source_tag=source)
    except Exception as exc:
        # Unavailable analysis service -> UNKNOWN, never false safe!
        result = {
            "url": safe_url,
            "status": "UNKNOWN",
            "risk_score": 50,
            "threat_type": None,
            "action": "WARN",
            "model_version": MODEL1_VERSION,
            "matched_indicator": False,
            "reasons": [f"Analysis engine unavailable ({exc}); treating as UNKNOWN"],
            "probabilities": None,
            "timestamp": now,
        }
        if record_history:
            eb.record_scan(safe_url, source, "UNKNOWN", "UNKNOWN", 50, "WARN", MODEL1_VERSION)
        return result

    score = max(0, min(100, int(round(float(verdict.risk_score) * 100))))
    probs = {k.lower(): round(float(v), 4) for k, v in (verdict.probabilities or {}).items()}
    reasons = list(verdict.reasons or [])
    is_feed_confirmed = verdict.source_rule in {
        "reputation_blocklist",
        "dangerous_protocol",
        "homoglyph_brand",
    }

    # 2b. Secondary ML corroboration via Member 2 (sentinelx_ml Random Forest)
    m2_ml_result = None
    if verdict.source_rule != "reputation_allowlist":
        try:
            from sentinelx_ml import predict_url as m2_predict_url

            m2_ml_result = m2_predict_url(url)
            m2_label = str(m2_ml_result.get("label", "")).upper()
            m2_score = int(m2_ml_result.get("risk_score") or 0)
            if m2_label in {"PHISHING", "MALICIOUS"} and m2_score >= 70:
                reasons.append(f"Secondary ML (sentinelx_ml RF) corroborated {m2_label} ({m2_score}/100)")
                score = max(score, min(85, m2_score))
        except Exception:
            m2_ml_result = None

    if verdict.decision == "block" and is_feed_confirmed:
        status = "MALICIOUS"
        action = "BLOCK"
        threat_type = verdict.label.upper()
    elif verdict.decision == "block":
        # Previously unseen ML high-risk URL -> SUSPICIOUS / BLOCK or WARN with candidate report
        status = "MALICIOUS" if score >= 95 else "SUSPICIOUS"
        action = "BLOCK" if score >= 95 else "WARN"
        threat_type = verdict.label.upper()
    elif verdict.decision == "warn":
        status = "SUSPICIOUS"
        action = "WARN"
        threat_type = verdict.label.upper() if verdict.label != "Genuine" else "SUSPICIOUS"
    elif m2_ml_result and str(m2_ml_result.get("label", "")).upper() in {"PHISHING", "MALICIOUS"} and int(m2_ml_result.get("risk_score") or 0) >= 70:
        status = "SUSPICIOUS"
        action = "WARN"
        threat_type = str(m2_ml_result.get("label")).upper()
    else:
        status = "NO_THREAT_DETECTED"
        action = "ALLOW"
        threat_type = None

    result = {
        "url": safe_url,
        "status": status,
        "risk_score": score,
        "threat_type": threat_type,
        "action": action,
        "model_version": MODEL1_VERSION,
        "matched_indicator": verdict.source_rule == "reputation_blocklist",
        "reasons": reasons,
        "probabilities": probs,
        "timestamp": now,
    }

    if record_history:
        eb.record_scan(safe_url, source, verdict.label.upper(), status, score, action, MODEL1_VERSION)
        eb.upsert_monitored_url(safe_url, status, score)
        if status in {"MALICIOUS", "SUSPICIOUS"}:
            # Queue unseen suspicious/malicious URL for verification (do NOT auto-confirm into Evidence Book!)
            eb.add_threat_report(
                url=safe_url,
                risk_score=score,
                detection_source=f"model1:{verdict.source_rule}",
                reasons=result["reasons"],
                verification_status="UNVERIFIED",
            )
            sev = "CRITICAL" if status == "MALICIOUS" else "HIGH"
            eb.create_alert(
                url=safe_url,
                severity=sev,
                alert_type=threat_type or "SUSPICIOUS_URL",
                message=(result["reasons"][0] if result["reasons"] else f"{status} URL detected ({score}/100)"),
            )

    return result


def evaluate_document(
    file_path: Path,
    original_filename: str,
    evidence_book: EvidenceBook | None = None,
) -> dict[str, Any]:
    """Analyze a PDF or Office/RTF/CSV/TXT document via Model 2 + score embedded URLs via Model 1."""
    eb = evidence_book or EvidenceBook.get()
    predictor = get_document_predictor()
    doc_result = predictor.predict(file_path, include_details=True)

    # Extract embedded URLs from Model 2 details and evaluate each via Model 1 + Evidence Book
    details = doc_result.get("details") or {}
    embedded_urls: list[str] = list(details.get("extracted_urls") or [])
    url_results = []
    max_url_score = 0
    for u in embedded_urls[:25]:
        ur = evaluate_url(u, source=f"pdf:{original_filename}", record_history=True, evidence_book=eb)
        eb.upsert_monitored_url(ur["url"], ur["status"], ur["risk_score"], source_doc=original_filename)
        url_results.append(ur)
        max_url_score = max(max_url_score, ur["risk_score"])

    pred_label = str(doc_result.get("prediction", "UNVERIFIED")).upper()
    conf = float(doc_result.get("confidence", 0.5) or 0.5)
    probs = doc_result.get("probabilities") or {}
    p_mal = float(probs.get("MALICIOUS", conf if pred_label in {"MALICIOUS", "SUSPICIOUS"} else 1.0 - conf))
    doc_score = max(0, min(100, int(round(p_mal * 100))))
    final_score = max(doc_score, max_url_score)

    if pred_label == "MALICIOUS" or any(u["status"] == "MALICIOUS" for u in url_results):
        status = "MALICIOUS"
        action = "BLOCK"
    elif pred_label == "SUSPICIOUS" or any(u["status"] == "SUSPICIOUS" for u in url_results):
        status = "SUSPICIOUS"
        action = "WARN"
    elif pred_label == "UNVERIFIED":
        status = "UNKNOWN"
        action = "WARN"
    else:
        status = "NO_THREAT_DETECTED"
        action = "ALLOW"

    reasons = list(doc_result.get("detected_indicators") or [])
    for u in url_results:
        if u["status"] in {"MALICIOUS", "SUSPICIOUS"}:
            reasons.append(f"Embedded URL flagged ({u['status']}): {u['url'][:80]}")

    eb.record_scan(
        url=f"file://{original_filename}",
        source_type="document_scan",
        model_prediction=pred_label,
        threat_status=status,
        risk_score=final_score,
        action=action,
        model_version=MODEL2_VERSION,
    )
    if status in {"MALICIOUS", "SUSPICIOUS"}:
        eb.create_alert(
            url=f"file://{original_filename}",
            severity="CRITICAL" if status == "MALICIOUS" else "HIGH",
            alert_type="DOCUMENT_THREAT",
            message=f"{original_filename}: {status} ({final_score}/100) — {(reasons[0] if reasons else 'Suspicious document structure')}",
        )

    return {
        "filename": original_filename,
        "file_type": doc_result.get("file_type"),
        "format_family": doc_result.get("format_family"),
        "status": status,
        "risk_score": final_score,
        "action": action,
        "model_prediction": pred_label,
        "model_version": MODEL2_VERSION,
        "reasons": reasons,
        "embedded_urls_count": len(embedded_urls),
        "embedded_url_results": url_results,
        "raw_model2_result": doc_result,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

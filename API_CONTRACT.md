# SENTINEL RURAL X — Unified API Contract

Base URL (local development): `http://127.0.0.1:8000` (configurable via `SENTINEL_PORT`).

## 1. Core Unified Endpoints (`/api/*`)

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/health` | Health check, loaded ML models, operating mode, Evidence Book path |
| `GET` | `/api/models` | Active ML models with real evaluation metrics |
| `POST` | `/api/scan` | Analyze a URL (Evidence Book → Model 1 ML+Rules → Risk Engine) |
| `POST` | `/api/scan/qr` | Upload QR image → decode → classify embedded URLs via Model 1 |
| `POST` | `/api/scan/pdf` | Upload PDF/DOCX/XLSX/PPTX/RTF/CSV/TXT → Model 2 + embedded URL analysis |
| `POST` | `/api/scan/apk` | Static APK file/archive inspection (never executed) |
| `GET` | `/api/evidence` | List confirmed Evidence Book indicators |
| `POST` | `/api/evidence` | Add verified indicator (optional `X-Admin-Key` header) |
| `PATCH` | `/api/evidence/{id}` | Update verification status (`CONFIRMED`, `UNVERIFIED`, `FALSE_POSITIVE`) |
| `GET` | `/api/alerts` | Retrieve alerts (filterable by `severity`) |
| `GET` | `/api/history` | Retrieve tamper-evident scan history |
| `GET` | `/api/history/verify` | Verify SHA-256 hash chain integrity of scan history |
| `GET` | `/api/reports` | Candidate unverified threat reports queue |
| `GET` | `/api/stats` | Dashboard metrics |
| `GET` / `POST` | `/api/mode` | Get or update operating mode (`24x7`, `periodic`, `manual`) & interval |
| `POST` | `/api/periodic/run` | Trigger immediate delayed rescan of monitored URLs |

### URL Scan Request (`POST /api/scan`)
```json
{
  "url": "https://example.com",
  "source": "browser",
  "mode": "24x7"
}
```

### URL Scan Response
```json
{
  "url": "https://example.com",
  "status": "NO_THREAT_DETECTED",
  "risk_score": 2,
  "threat_type": null,
  "action": "ALLOW",
  "model_version": "url-xgb-v1",
  "matched_indicator": false,
  "reasons": ["Trusted domain (tranco_top/brand_official)"],
  "probabilities": {"genuine": 0.98, "phishing": 0.015, "malware": 0.005},
  "timestamp": "2026-12-18T21:45:00+00:00"
}
```

## 2. AI Security Assistant Endpoints (`/api/ai/*`) — Strictly Read-Only & Advisory

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/ai/status` | LLM provider/model config (redacted), free-tier guard, RAG KB stats, prompt versions, read-only tool list |
| `GET` | `/api/ai/tools` | Controlled read-only LLM tools & Pydantic JSON schemas |
| `POST` | `/api/ai/rag/search` | Search verified local cybersecurity knowledge base (`top_k`, optional `category`) |
| `POST` | `/api/ai/explain` | Explain a scan result (`scan_result`, `scan_id`, or `target`) using `zero_shot`, `few_shot`, or `rag` prompting (never overrides verdicts) |
| `POST` | `/api/ai/summary` | Summarize recent scans, alerts, Evidence Book status, and SHA-256 chain integrity |
| `POST` | `/api/ai/chat` | Context-aware cybersecurity chatbot with controlled read-only tool calling, RAG, PII redaction, and prompt-injection blocking |

## 3. Preserved Legacy & Companion Endpoints (100% Backwards-Compatible)
- **Model 1 Real-Time API**: `/api/v1/url/predict`, `/api/v1/url/batch`, `/api/v1/text/scan`, `/api/v1/qr/scan`, `/api/v1/events/click`, `/api/v1/events/unauthorized`, `/api/v1/events/authorization`, `/api/v1/reputation/overrides`, `/api/v1/quarantine`, `/api/v1/monitors/processes`, `/api/v1/monitors/downloads`
- **SENTINELX1 Cross-Device Server**: `/auth/*`, `/threats/*`, `/pairing/*`, `/monitoring/*`

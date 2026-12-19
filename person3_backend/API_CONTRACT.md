# Sentinel Rural X — Backend API Contract

**Official Entry Point:** `backend/app/main.py` (`uvicorn app.main:app --port 8000` from `backend/`)  
**Base URL (Local Development):** `http://localhost:8000`  
**Swagger UI:** `http://localhost:8000/docs`  
**OpenAPI JSON:** `http://localhost:8000/openapi.json`

This contract defines the stable, authenticated interfaces between **Person 3 (Backend)** and the other four team members (Person 1 Frontend, Person 2 ML, Person 4 Evidence Book, Person 5 Monitoring Agents).

> **Repository Architecture Note:** This workspace contains two separate FastAPI backends:
> 1. `backend/app/` — **Official Sentinel Rural X Person 3 Backend** (URL scanning pipeline, Evidence Book, Reports, Modes, Alerts, Stats, Auth/RBAC, Person 5 Activity Telemetry).
> 2. `SENTINELX1/server/` — Standalone SentinelX v2 Companion Server (async SQLAlchemy device pairing, Ed25519 threat bundles, WebSocket remote-command relay for the `SENTINELX1` mobile/desktop/extension prototype).
> Both remain intact and non-destructive; `backend/app/main.py` is the official Person 3 API server.

---

## 1. Authentication & Role-Based Access Control (RBAC)

- **Password hashing:** Argon2id (`argon2-cffi`).
- **Tokens:** Signed JWTs (`HS256`) using `JWT_SECRET_KEY` from environment configuration (minimum 32 characters; no hard-coded fallback). Revoked on logout via `jti`.
- **Roles:**
  - `user` — Standard community user (scan URLs, submit pending reports, submit *unverified* domain/URL indicators only).
  - `reviewer` — Security analyst (create/update/verify Evidence Book indicators, review/promote user reports, acknowledge/resolve alerts, view activity timelines & audit logs).
  - `admin` — System administrator (all `reviewer` permissions + regex `pattern` indicators, delete Evidence Book entries, change operating modes, manage users & monitoring-agent keys).
  - `agent` — Person 5 Monitoring Agent (authenticates via `X-Agent-Key: <key>` or `agent`-role Bearer JWT; submits activity events and queries monitoring status).

### Auth Endpoints

| Method | Path | Auth Required | Purpose |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/auth/register` | Public | Register a standard `user` account (`username`, `password` min 8 chars) |
| `POST` | `/api/auth/login` | Public | Exchange credentials for JWT `access_token` |
| `POST` | `/api/auth/logout` | Any authenticated | Revoke current JWT (`204 No Content`) |
| `GET` | `/api/auth/me` | Any authenticated | Return current user profile and role |
| `POST` | `/api/auth/users` | `admin` | Create a user with explicit role (`user` \| `reviewer` \| `admin` \| `agent`) |
| `GET` | `/api/auth/users` | `admin` | List users (never exposes password hashes) |
| `POST` | `/api/auth/agents` | `admin` | Register a Person 5 monitoring agent and return its one-time `api_key` |
| `GET` | `/api/auth/agents` | `admin` | List registered monitoring agents (key prefix & status only) |
| `DELETE` | `/api/auth/agents/{agent_id}` | `admin` | Revoke a monitoring agent API key |

**Error Responses:**
- `401 Unauthorized` — Missing, malformed, expired, or revoked token / invalid credentials / invalid `X-Agent-Key`.
- `403 Forbidden` — Authenticated caller lacks required role.

---

## 2. System Health

### `GET /health` *(Public)*
Returns service readiness, active operating mode, and whether Person 2's ML model is loaded.

```json
{
  "status": "ok",
  "service": "Sentinel Rural X Backend",
  "version": "1.1.0",
  "database": "sentinel_rural_x.db",
  "active_mode": "24x7",
  "ml_model_loaded": false
}
```

---

## 3. URL Scanning (Person 1 Frontend & Person 5 Monitoring Agent)

### `POST /api/scan` *(Public for manual/user scans; enforces mode policy when `source="monitoring"`)*

**Request Body:**
```json
{
  "url": "https://example-suspicious.com/login",
  "source": "browser",
  "mode": "24x7"
}
```
- `url` *(required, string)*: `http://` or `https://` URL (max 2048 chars, no embedded credentials, no control characters). Supports IDNs (normalized to ASCII Punycode) and offline Public Suffix List registrable-domain extraction. The backend **never fetches or visits** the submitted URL.
- `source` *(optional, default `"manual"`)*: `"browser"` | `"sms"` | `"download"` | `"monitoring"` | `"manual"`
- `mode` *(optional, defaults to active mode)*: `"24x7"` | `"periodic"` | `"manual"`

**Response (`200 OK`):**
```json
{
  "scan_id": 1,
  "url": "https://example-suspicious.com/login",
  "normalized_url": "https://example-suspicious.com/login",
  "hostname": "example-suspicious.com",
  "domain": "example-suspicious.com",
  "source": "browser",
  "mode": "24x7",
  "status": "suspicious",
  "action": "warn",
  "risk_score": 78,
  "threat_type": "phishing",
  "evidence_matched": false,
  "evidence_id": null,
  "ml_used": true,
  "ml_available": true,
  "reasons": ["Suspicious domain pattern"],
  "created_at": "2026-12-18T08:30:00+00:00"
}
```
- `422 Unprocessable Content`: Malformed URL (including malformed IPv6 like `https://[::1`), invalid port, invalid host, non-HTTP(S) scheme, embedded `user:pass@`, control characters, or length > 2048.
- `409 Conflict`: When `source="monitoring"` and monitoring is disabled, in `manual` mode, or within an unelapsed `periodic` interval (includes `Retry-After` header).

### `GET /api/scan/history` *(Public)*
Query parameters: `status`, `mode`, `source`, `limit` (1–200), `offset`.

### `GET /api/scan/{scan_id}` *(Public)*
Returns a single `ScanResponse` or `404`.

---

## 4. Evidence Book (Person 4 Threat Intelligence)

| Method | Path | Auth Required | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/evidence` | Public | List entries (`indicator_type`, `verified`, `search`, `limit`, `offset`) |
| `POST` | `/api/evidence` | Authenticated (`user` unverified url/domain only; `reviewer` verified url/domain; `admin` all including `pattern`) | Add indicator (`verified` defaults to `false`) |
| `GET` | `/api/evidence/{id}` | Public | Retrieve single indicator |
| `GET` | `/api/evidence/{id}/audit` | `reviewer` / `admin` | Retrieve verification status audit trail |
| `PATCH` | `/api/evidence/{id}` | `reviewer` / `admin` | Update fields or change verification status (audited) |
| `DELETE` | `/api/evidence/{id}` | `admin` | Delete indicator (`204 No Content`) |

**Security & Matching Guarantees:**
1. Exact normalized URL
2. Exact hostname/domain (PSL-validated; bare public suffixes like `co.uk` or `gov.in` are rejected)
3. Proper dot-boundary subdomain match (`login.evil.test` matches `evil.test`; `notevil.test` does **not**)
4. ReDoS-hardened regex pattern (`admin`-only submission, max 256 chars, AST nested-quantifier/backreference/lookaround rejection, submission-time adversarial probe check, and `regex` C-level 50ms runtime timeout).

Only **verified** indicators short-circuit to `status: "malicious"`, `action: "block"`. Unverified indicators never auto-block on their own.

---

## 5. User Reports & Atomic Promotion

| Method | Path | Auth Required | Purpose |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/reports` | Public | Submit suspected malicious URL (always `status: "pending"`) |
| `GET` | `/api/reports` | Public | List reports (`?status=pending\|verified\|rejected`) |
| `PATCH` | `/api/reports/{id}/review` | `reviewer` / `admin` | Atomically verify/reject report and optionally promote to Evidence Book |

**Review Request Body (`PATCH /api/reports/{id}/review`):**
```json
{
  "status": "verified",
  "promote_to_evidence": true,
  "indicator_type": "domain",
  "severity": "high",
  "review_notes": "Confirmed rural banking phishing portal"
}
```
- `indicator_type`: `"url"` (exact normalized URL) | `"domain"` (PSL registrable domain) | `"subdomain"` (exact hostname). `"pattern"` is **rejected (`422`)** so hostnames are never auto-converted into regexes.
- If a matching **unverified** Evidence Book entry already exists, it is upgraded to `verified: true` in place (with reviewer, timestamp, audit record, and preserved description history) without creating duplicates.
- Entire operation runs inside a single SQLite `BEGIN IMMEDIATE` transaction (all-or-nothing rollback on error).
- Re-reviewing an already finalized report returns `409 Conflict`.

---

## 6. Operating Modes & Monitoring Policy

| Method | Path | Auth Required | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/modes` | Public | Get active mode, thresholds, and periodic timestamps |
| `GET` | `/api/modes/monitoring-status` | Public | Authoritative policy for Person 5 agents (`should_monitor`, `continuous_ingestion_allowed`, `periodic_scan_due`, `seconds_until_next_run`, thresholds) |
| `PUT` | `/api/modes` | `admin` | Update `active_mode` (`24x7` \| `periodic` \| `manual`), `periodic_interval_minutes`, `auto_block_threshold`, `warn_threshold`, `monitoring_enabled` |
| `POST` | `/api/modes/periodic/run` | `admin` | Trigger a duplicate-free periodic sweep (`?force=true` to run immediately) |
| `GET` | `/api/modes/periodic/runs` | `reviewer` / `admin` | List completed periodic sweep history |

**Mode Behavior:**
- `24x7`: Continuous automated monitoring scans and immediate Person 5 activity ingestion/correlation while `monitoring_enabled=true`.
- `periodic`: Enforces `periodic_interval_minutes` for automated monitoring scans, stores Person 5 activity events safely without loss (`pending_periodic`), and evaluates them in a lease-protected background worker (`PeriodicMonitoringWorker`).
- `manual`: Blocks automated monitoring scans and monitoring-agent ingestion (`409 Conflict`); explicit user scans (`POST /api/scan` with `source="manual"`/`"browser"`) still work.
- `monitoring_enabled=false`: Pauses all automated monitoring regardless of active mode.

---

## 7. Person 5 Monitoring Agent Activity API

All `POST /api/activity/*` endpoints require:
- Monitoring-agent auth via `X-Agent-Key: <key>` header **or** `Authorization: Bearer <agent-jwt>` (`role="agent"`).
- Request body size <= `MAX_ACTIVITY_PAYLOAD_BYTES` (default 64 KB; oversized payloads return `413 Content Too Large`).
- Unique `event_id` for idempotency: identical retries return `200 OK` (`duplicate: true`); conflicting payload for an existing `event_id` returns `409 Conflict`.
- Privacy enforcement: `extra="forbid"` rejects raw command-line arguments; URL query parameters/fragments are stripped; filenames are reduced to basenames; `device_id` must be pseudonymous.
- **Evidence vs. Risk Separation:** Raw observed events are stored in `activity_events`; risk evaluations are stored separately in `activity_risk_assessments`. A process network connection is never auto-declared proof of data theft, and an APK download is never treated as proof of installation.

| Method | Path | Auth Required | Event Types Accepted |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/activity/browser` | Monitoring Agent | `browser_link_click`, `browser_navigation`, `browser_redirect`, `browser_download` |
| `POST` | `/api/activity/processes` | Monitoring Agent | `windows_process_create`, `windows_process_terminate` |
| `POST` | `/api/activity/network` | Monitoring Agent | `windows_network_connection` |
| `POST` | `/api/activity/downloads` | Monitoring Agent | `browser_download`, `android_apk_download` |
| `POST` | `/api/activity/android/installs` | Monitoring Agent | `android_app_install` |
| `GET` | `/api/activity/timeline` | `reviewer` / `admin` / `agent` | Filter by `device_id`, `correlation_id`, `event_type`, `source`, `from_utc`, `to_utc`, `limit`, `offset` |
| `GET` | `/api/activity/events/{event_id}` | `reviewer` / `admin` / `agent` | Retrieve single observed event + separate risk assessment |
| `GET` | `/api/activity/correlations/{correlation_id}` | `reviewer` / `admin` / `agent` | Retrieve correlated multi-event chain + summary |

---

## 8. Threat Intelligence Integration (Person 4)

| Method | Path | Auth Required | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/threat-intel/status` | Public | Feed sources, recent collection runs, scheduler status, and summary stats |
| `GET` | `/api/threat-intel/indicators` | Public | Filter Threat Intelligence indicators (`indicator_type`, `verification_status`, `trust_level`, `active_only`, `search`) |
| `GET` | `/api/threat-intel/export` | Public | Export active Threat Intelligence bundle compatible with Evidence Book |
| `POST` | `/api/threat-intel/refresh` | `admin` JWT (or configured `X-Admin-Token`) | Trigger manual threat feed collection |
| `POST` | `/api/threat-intel/expire` | `admin` JWT (or configured `X-Admin-Token`) | Expire stale indicators and synchronize Evidence Book |
| `POST` | `/api/threat-intel/indicators/{id}/verify` | `reviewer` / `admin` JWT (or configured `X-Admin-Token`) | Verify indicator and sync to Evidence Book (audited actor derived from JWT) |
| `POST` | `/api/threat-intel/indicators/{id}/delist` | `admin` JWT (or configured `X-Admin-Token`) | Delist indicator and suppress from active Evidence Book matching |

---

## 9. Alerts, Statistics & Person 2 ML Integration

- **`GET /api/alerts`** *(Public)* & **`PATCH /api/alerts/{id}`** *(`reviewer` / `admin`)*: List and acknowledge/resolve alerts.
- **`GET /api/stats`** *(Public)*: Aggregated scan counts, blocked/warned/allowed totals, open alerts, evidence count, active mode, top threat types, and breakdowns by source & mode.
- **Person 2 ML Integration**: Set `ML_MODULE_PATH=package.module:predict_url` in `.env` or inject via `create_app(ml_predict_fn=predict_url)`. If unavailable or failing, backend never fabricates `"safe"` — it returns `status: "unknown"`, `action: "warn"`.

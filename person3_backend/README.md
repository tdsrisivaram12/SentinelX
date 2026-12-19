# Sentinel Rural X — Backend (Person 3)

Proactive cyber-threat detection, Evidence Book verification, and monitoring-agent telemetry REST API built with **Python 3.11+**, **FastAPI**, **Pydantic v2**, and **SQLite (WAL mode + versioned migrations)**.

## Architecture & Entry Point

- **Official Entry Point**: `backend/app/main.py` (`app.main:app`)
- **Companion Prototype (`SENTINELX1/server/`)**: Preserved separately for the SentinelX v2 Android/Electron/Extension pairing prototype; do not run both on port `8000` simultaneously.

## Key Capabilities

- **Authentication & RBAC (`/api/auth/*`)**: Argon2id password hashing, JWT access tokens signed with environment-configured `JWT_SECRET_KEY` (no hard-coded fallback), token revocation on logout, role-based access (`user`, `reviewer`, `admin`, `agent`), and hashed monitoring-agent API keys (`X-Agent-Key`).
- **5-Step Secure URL Scan Pipeline (`POST /api/scan`)**:
  1. Strict lexical URL validation (handles malformed IPv6 URLs cleanly with HTTP 422, rejects embedded credentials, control chars, invalid ports, and unsupported schemes — zero SSRF).
  2. Offline **Public Suffix List** (`tldextract`) registrable-domain extraction and IDN/Punycode normalization.
  3. **Evidence Book** lookup (exact URL -> exact domain -> dot-boundary subdomain -> ReDoS-hardened time-bounded regex pattern).
  4. **Person 2 ML Adapter** (`predict_url(url: str) -> dict`) with conservative warning fallback when unavailable.
  5. **Risk Decision Engine** respecting persisted operating-mode thresholds.
- **Verified Evidence Book & Atomic Report Promotion**: Unverified indicators never auto-block; only `reviewer`/`admin` can verify indicators or promote reports; verification changes are audited; report review and Evidence Book promotion execute atomically in a single SQLite `BEGIN IMMEDIATE` transaction.
- **Monitoring Modes (`24x7`, `periodic`, `manual`)**: Enforced across automated scans and activity ingestion, with a lease-protected background worker (`PeriodicMonitoringWorker`) and `GET /api/modes/monitoring-status` for Person 5's endpoint agents.
- **Person 5 Activity Telemetry (`/api/activity/*`)**: Authenticated, size-limited, idempotent ingestion for Browser, Windows Process/Network, Download, and Android Install events with PII/query minimization and strict separation between observed facts (`activity_events`) and risk assessments (`activity_risk_assessments`).

## Quick Start (Windows PowerShell)

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

Generate a secure `JWT_SECRET_KEY` and add it to `backend/.env`:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Initialize/migrate the database safely (automatically creates a timestamped backup if upgrading an existing DB) and provision your admin and monitoring agent:

```powershell
python -m app.cli init-db
python -m app.cli create-user --username admin --role admin
python -m app.cli create-user --username reviewer1 --role reviewer
python -m app.cli create-agent --name windows-agent-1
```

Start the backend server:

```powershell
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

- **Swagger UI**: http://127.0.0.1:8000/docs
- **Health Check**: http://127.0.0.1:8000/health

## Running Tests

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```

See [API_CONTRACT.md](API_CONTRACT.md) for full endpoint specifications and team integration guides.

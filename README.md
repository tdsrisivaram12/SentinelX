# SENTINEL RURAL X (SentinelX) — Unified Cybersecurity Platform

A proactive, automatic threat-detection platform protecting users from phishing websites, fraudulent URLs, malicious downloads, suspicious PDFs/documents, unauthorized background installations, and delayed threats.

---

## Architecture & Combined Modules

| Directory | Component |
|---|---|
| `backend/` | Unified FastAPI backend (Auth, Device Permissions, Allow/Block Interventions, Risk Decision Engine, Periodic Delayed Rescanner, mounted Model 1 + Member 3 + SENTINELX1 routers) |
| `frontend/` & `.streamlit/` | Clean light-theme Streamlit UI (Login/Register, Device Permissions, 24/7 Live & Periodic VPN-circle shield, Live Threat Check, Scan History, Community Evidence Book) |
| `evidence/` | Central SQLite Evidence Book (5 tables + tamper-evident SHA-256 hash chain) |
| `model1/` | Model 1 — URL & QR XGBoost/LightGBM classifier, upgraded Chrome/Edge Manifest V3 browser extension, process monitor, download monitor, file inspector |
| `model2/` | Model 2 — PDF & multi-format document static/ML threat detection + quarantine |
| `sentinelx_ml/` | Member 2 — Secondary Random Forest URL classifier (ensemble corroboration) |
| `person3_backend/` | Member 3 — Activity monitoring, regex guard, process correlator, monitoring policy (mounted at `/person3`) |
| `threat_intelligence/` | Member 4 — Threat-feed collector (URLhaus, OpenPhish, local JSON), trust & anti-poisoning, expiry, scheduler |
| `server/`, `android/`, `browser-extension/`, `desktop-agent/`, `shared/` | SENTINELX1 cross-device platform (Android Kotlin VPN/APK app, TypeScript MV3 extension, Electron desktop agent, FastAPI sync server) |
| `tests/` | Unit & end-to-end integration test suites (`test_model1.py`, `test_unified_platform.py`, `phase1`–`phase7`) |

---

## Quick Setup (For All 5 Team Members)

### 1. Install Git LFS (Required Once Per Machine)
```powershell
git lfs install
```
*(If Git LFS is not installed, download it from https://git-lfs.com or run `winget install GitHub.GitLFS`.)*

### 2. Clone the Repository
```powershell
git clone https://github.com/tdsrisivaram12/SentinelX.git
cd SentinelX
git lfs pull
```

### 3. Create Python Virtual Environment & Install Dependencies
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 4. Configure Environment Variables
```powershell
Copy-Item .env.example .env
# Edit .env if you want to set SENTINEL_ADMIN_KEY or GOOGLE_SAFE_BROWSING_KEY
```

### 5. (Optional) Sync Local Threat Feeds & Datasets
All required runtime ML models download automatically via Git LFS. See [DATASETS.md](DATASETS.md) to optionally rebuild raw training datasets or full local URL blocklists:
```powershell
python -c "from model1.reputation_checker import update_feeds; update_feeds()"
```

---

## Running the Platform

```powershell
# Terminal 1 — Unified FastAPI Backend (http://127.0.0.1:8000, Swagger at /docs)
python -m backend.main

# Terminal 2 — Light-Theme Automatic Protection App (http://127.0.0.1:8501)
python -m streamlit run frontend/app.py
```

### Load the Browser Extension (Chrome / Edge / Brave)
1. Open `chrome://extensions` (or `edge://extensions`).
2. Enable **Developer mode**.
3. Click **Load unpacked** and select `model1/browser_extension`.

### Run Automated Tests
```powershell
python -m tests.test_unified_platform
python -m tests.test_model1
python -m pytest sentinelx_ml/tests/test_ml.py
```

---

## Team Collaboration & Git Workflow

1. **Pull latest `main` before starting work:**
   ```powershell
   git checkout main
   git pull origin main
   git lfs pull
   ```
2. **Create a feature branch per member/task:**
   ```powershell
   git checkout -b member1-url-features   # or member2-ml / member3-backend / member4-pdf-ti / member5-frontend
   ```
3. **Commit and push your branch:**
   ```powershell
   git add <your-files>
   git commit -m "Describe your change clearly"
   git push -u origin <your-branch-name>
   ```
4. **Open a Pull Request on GitHub** into `main` for review before merging. Never commit `.env`, `.db`, raw training datasets, or files > 100 MB outside Git LFS.

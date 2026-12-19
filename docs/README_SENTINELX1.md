# SentinelX v2

> **Protect first, then you decide.**  
> A calm background security gatekeeper that immediately **HOLDS** dangerous links and downloaded installers/APKs before they can harm you, explains the risk in plain words, and obeys your decision: **Block** (one tap, forever) or **Allow** (requires your 4-digit PIN, releases once).

---

## Core Design Principles

1. **Fail-Closed HOLD by Default**: While waiting for your decision, flagged links and downloaded files stay **HELD** (`NXDOMAIN` via local DNS VPN / browser interstitial, or AES-256-GCM encrypted private quarantine). Nothing opens or installs silently.
2. **One-Tap Block vs. PIN-Gated Allow**:
   - **BLOCK** (large primary button, no PIN): Permanently blocks the domain or shreds the file and remembers its SHA-256 so repeated retries or renamed re-downloads are blocked/deleted automatically (with grouped, non-spammy notifications).
   - **ALLOW ONCE** (requires 4-digit PIN; 5 wrong tries = 5-minute lockout): Releases the link or restores the file **once**. Permanent exceptions live only in **Settings → Trusted List** behind your PIN.
3. **Radical Honesty About OS Limits**:
   - Home displays **Protected** *only* when the background shield service, link guard, and required hold permissions are active; otherwise it shows **Limited** with the exact missing capability and a one-tap **Fix** button, **Paused by schedule**, or **Off**.
   - **Unknown is never called "Safe"**.
   - SentinelX never installs a root certificate, never decrypts HTTPS, never reads private chat/SMS content, and never claims to silently revoke another Android app's permissions or stop arbitrary Windows processes.
4. **Learn Once, Protect Everyone (Privacy-Preserving Shared Threat DB)**:
   - Confirmed blocks contribute anonymized domain/APK SHA-256 indicators with anti-poisoning trust tiers (`KNOWN_BAD`, `LIKELY`, `SUSPICIOUS`, `Allow` counter-signals, and admin delisting).
   - Clients verify **Ed25519-signed** offline threat bundles and use **6-hex SHA-256 prefixes (k-anonymity)** for live lookups—never sending full URLs or query strings.
5. **Cross-Device Pairing & Signed Remote Commands**:
   - Pair phone, tablet, and Windows laptop under one account using a **10-minute single-use invite link/QR** and a **6-digit confirmation code**.
   - Threats held on a laptop or tablet immediately alert your **Primary phone** (*"Your Windows Laptop is trying to open X. Held."*) via WebSocket + FCM, and obey **Ed25519-signed** `BLOCK` or `ALLOW_ONCE` commands (with local PIN fallback when offline).
6. **Multilingual UI**: English (`en`), Telugu (`te` — తెలుగు), and Hindi (`hi` — हिन्दी).

---

## Monorepo Layout

| Path | Stack | Responsibility |
| :--- | :--- | :--- |
| [android/](file:///c:/Users/karth/Downloads/SENTINELX1/android) | Kotlin, Jetpack Compose, Room + SQLCipher, `VpnService`, `WorkManager`, Android Keystore | Primary phone & tablet app: onboarding, scroll-to-agree, 4-digit PIN, 24/7 & reboot-safe Scheduled modes, DNS link hold, `<1s` AES-GCM APK quarantine, post-install & Accessibility/Device-Admin alerts, QR scanner, pairing, `en`/`te`/`hi` strings |
| [browser-extension/](file:///c:/Users/karth/Downloads/SENTINELX1/browser-extension) | TypeScript, Chrome & Edge Manifest V3 | Pre-navigation URL hold interstitial (`BLOCK` / `ALLOW` + PIN), Ed25519 bundle cache, Panic mode, `en`/`te`/`hi` UI |
| [desktop-agent/](file:///c:/Users/karth/Downloads/SENTINELX1/desktop-agent) | TypeScript, Electron / Node.js | Windows system tray status, `<1s` `%USERPROFILE%\Downloads` AES-GCM quarantine (`.exe/.msi/.bat/.ps1/.zip/.apk`), WebSocket pairing & Ed25519 command verification |
| [server/](file:///c:/Users/karth/Downloads/SENTINELX1/server) | Python FastAPI, SQLAlchemy 2.0 (PostgreSQL / SQLite dev), Argon2id, JWT, Ed25519 | Account auth, Forgot-PIN password check, Shared Threat DB & trust tiers, Ed25519 bundle signing, k-anonymity lookup, 10-min pairing invites, WebSocket + FCM relay |
| [shared/](file:///c:/Users/karth/Downloads/SENTINELX1/shared) | JSON Schemas, Python `scikit-learn` → ONNX, Safe Fixtures | Threat bundle schema, `url_model.onnx` & `apk_perm_model.onnx`, and harmless test fixtures (`eicar.com.txt`, `dummy_risky.apk`, `fake_bad_domains.json`) |
| [tests/](file:///c:/Users/karth/Downloads/SENTINELX1/tests) | JDK 21 JVM suites, `pytest`, Node 24 `node:test` | Phase 1–7 automated acceptance tests & runnable demo scripts |
| [docs/](file:///c:/Users/karth/Downloads/SENTINELX1/docs) | Markdown | [PLAN.md](file:///c:/Users/karth/Downloads/SENTINELX1/docs/PLAN.md), [CAPABILITY_MATRIX.md](file:///c:/Users/karth/Downloads/SENTINELX1/docs/CAPABILITY_MATRIX.md), [FOLDER_STRUCTURE.md](file:///c:/Users/karth/Downloads/SENTINELX1/docs/FOLDER_STRUCTURE.md), and `docs/PHASE_REPORTS/` |

---

## Honest Platform Capability Summary

See [docs/CAPABILITY_MATRIX.md](file:///c:/Users/karth/Downloads/SENTINELX1/docs/CAPABILITY_MATRIX.md) for the complete matrix. Key highlights:
- **Android (`VpnService` + Downloads Quarantine + Package/Service Audit)**: Filters DNS domains across all browsers/apps without TLS MITM; moves `.apk/.xapk/.apks` from `Downloads/` into encrypted private storage in `< 1s` when All-files access is granted; alerts on risky installs or newly enabled Accessibility / Device Admin / Overlay services with one-tap **Uninstall** and **Open permission settings** (never claims to revoke other apps' permissions automatically).
- **Windows (`MV3 Extension` + `Tray Agent`)**: Holds flagged URLs in Chrome/Edge before rendering and quarantines newly downloaded executables/archives/APKs in `%USERPROFILE%\Downloads`; clearly states it is not a kernel driver and cannot stop arbitrary running processes from reading files.

---

## Quick Start & Running All 7 Phase Acceptance Suites

### 1. Run the Complete 7-Phase Verification Suite (One Command)
```powershell
.\.venv\Scripts\python.exe tests/run_all_phases.py
```

### 2. Start the FastAPI Backend Locally
```powershell
.\.venv\Scripts\python.exe -m uvicorn server.main:app --host 127.0.0.1 --port 8000
```

### 3. Export / Refresh Lightweight ONNX Detection Models
```powershell
.\.venv\Scripts\python.exe shared/ml/train_and_export_onnx.py
```

### 4. Run Individual Phase Demos (Safe EICAR, Dummy APK & `.test` Domains Only)
```powershell
python tests/phase1_shell/demo_phase1.py
python tests/phase2_link_hold/demo_phase2.py
python tests/phase3_apk_hold/demo_phase3.py
.\.venv\Scripts\python.exe tests/phase4_threat_db/demo_phase4.py
.\.venv\Scripts\python.exe tests/phase5_pairing/demo_phase5.py
node tests/phase6_windows_loop/demo_phase6.ts
```

### 5. Load Browser Extension & Android App
- **Chrome / Edge**: Open `chrome://extensions` (or `edge://extensions`), enable **Developer mode**, click **Load unpacked**, and select `browser-extension/`.
- **Android Studio**: Open `android/` in Android Studio Ladybug+ (JDK 17/21, `compileSdk 35`) to sync Gradle and run on an emulator or physical phone/tablet.

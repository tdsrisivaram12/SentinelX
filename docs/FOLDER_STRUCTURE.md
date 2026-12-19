# SentinelX v2 — Monorepo Folder Structure

All components live in a single clean monorepo matching Section 8 of the Master Build Prompt. Legacy web dashboards and non-v2 modules are excluded.

```text
SENTINELX1/
├── README.md                          # Quickstart, architecture, honest limitations, demo instructions
├── pyproject.toml                     # Python workspace config (FastAPI server, ML export, pytest, ruff)
├── requirements.txt                   # Locked/pinned Python dependencies
│
├── docs/                              # Product & engineering documentation
│   ├── PLAN.md                        # Phased build & test plan (Phases 1–7)
│   ├── CAPABILITY_MATRIX.md           # Honest OS limits & design-around matrix
│   ├── FOLDER_STRUCTURE.md            # Monorepo directory map
│   └── PHASE_REPORTS/                 # Proof logs, demo scripts & known limitations per phase
│
├── shared/                            # Cross-platform contracts, crypto vectors & test fixtures
│   ├── schemas/                       # JSON Schemas & OpenAPI definitions (events, threat bundle, pairing, commands)
│   ├── ml/                            # Lightweight URL + APK permission scikit-learn trainer & exported ONNX models
│   └── fixtures/                      # Harmless test fixtures ONLY:
│       ├── eicar.com.txt              # Standard EICAR antivirus test string
│       ├── dummy_risky.apk            # Harmless synthetic APK zip with risky AndroidManifest permissions
│       └── fake_bad_domains.json      # Local synthetic malicious domains (*.sentinelx-bad.test, etc.)
│
├── android/                           # Native Android client (Phone & Tablet — Kotlin + Jetpack Compose)
│   ├── settings.gradle.kts
│   ├── build.gradle.kts
│   ├── gradle.properties
│   └── app/
│       ├── build.gradle.kts
│       └── src/
│           ├── main/
│           │   ├── AndroidManifest.xml
│           │   ├── assets/
│           │   │   ├── url_model.onnx
│           │   │   ├── apk_perm_model.onnx
│           │   │   └── bootstrap_threat_bundle.json
│           │   ├── kotlin/com/sentinelx/
│           │   │   ├── MainActivity.kt
│           │   │   ├── SentinelApplication.kt
│           │   │   ├── core/          # Truthful ShieldStatus, ProtectionMode, PanicMode, ResultTier
│           │   │   ├── security/      # 4-digit PIN Argon2/PBKDF2 + Android Keystore wrapper, 5-try lockout, Ed25519 keys
│           │   │   ├── schedule/      # 24/7 & Scheduled engine (Exact Alarm + WorkManager + BootReceiver)
│           │   │   ├── vpn/           # SentinelVpnService, DNS packet parser/holder, zero HTTPS MITM
│           │   │   ├── apk/           # Downloads FileObserver/MediaStore watcher, AES-GCM Quarantine, binary APK parser, Package/Accessibility/Admin monitor
│           │   │   ├── detection/     # Local ThreatDB cache, Ed25519 bundle verifier, k-anonymity client, ONNX/rule scorer, QR URL extractor
│           │   │   ├── pairing/       # Invite QR/link, 6-digit code, WebSocket + FCM listener, signed remote Block/Allow
│           │   │   ├── data/          # Encrypted Room database (HeldItems, BlockedIndicators, TrustedList, ActivityLog, PairedDevices)
│           │   │   └── ui/            # Calm Compose UI (Onboarding, Scroll-to-Agree, PIN pad, Home, Devices, Activity, Settings, Full-Screen Hold Popup)
│           │   └── res/
│           │       ├── values/strings.xml      # English (default)
│           │       ├── values-te/strings.xml   # Telugu
│           │       └── values-hi/strings.xml   # Hindi
│           └── test/kotlin/com/sentinelx/      # JVM unit tests for PIN, Schedule, VPN DNS hold, APK quarantine, Feed crypto
│
├── browser-extension/                 # Chrome & Edge Manifest V3 Extension (TypeScript)
│   ├── package.json
│   ├── tsconfig.json
│   ├── manifest.json                  # MV3 configuration
│   └── src/
│       ├── background/                # Service worker: URL hold interceptor, cached signed bundle, k-anonymity lookup, tray/WS sync
│       ├── interstitial/              # Calm Hold screen: plain-language reason, 1-tap BLOCK, PIN-gated ALLOW (en/te/hi)
│       ├── popup/                     # Minimal status popup mirroring Protected / Limited / Paused / Panic / Off
│       └── i18n/                      # English, Telugu, Hindi translations
│
├── desktop-agent/                     # Windows Tray Agent (TypeScript + Electron)
│   ├── package.json
│   ├── tsconfig.json
│   └── src/
│       ├── main/                      # Electron tray icon, status menu, local IPC bridge for MV3 extension
│       ├── watcher/                   # Downloads watcher (<1s quarantine for .exe/.msi/.bat/.ps1/.zip/.apk, retry auto-delete)
│       ├── crypto/                    # PIN verification, Ed25519 device keypair, signed command verifier, encrypted quarantine
│       ├── sync/                      # Pairing client (invite + 6-digit match), WebSocket event publisher & remote command executor
│       └── ui/                        # Hold popup, pairing window, PIN prompt (en/te/hi)
│
├── server/                            # Python FastAPI Backend (PostgreSQL / SQLite dev)
│   ├── main.py                        # FastAPI app factory, CORS/TLS headers, rate limiter, WebSocket hub
│   ├── config/                        # Environment settings & privacy-safe structured logging (redacts URLs/PINs/tokens)
│   ├── database/                      # SQLAlchemy 2.0 async models & session (Users, Devices, PairingInvites, ThreatIndicators, ThreatVotes, HeldEvents)
│   ├── auth/                          # Reused & adapted Argon2id passwords, JWT + rotating refresh tokens, Ed25519 device verification, Forgot-PIN password check
│   ├── threats/                       # Shared Threat DB, trust-tier engine (KNOWN_BAD / LIKELY / SUSPICIOUS + Allow counter-signal + admin delist), Ed25519 signed bundle, k-anonymity prefix API
│   └── pairing/                       # 10-min single-use invite + 6-digit code, Primary device routing, signed Block/Allow relay over WebSocket + FCM adapter
│
└── tests/                             # Automated cross-phase verification & demo scripts
    ├── phase1_shell/                  # Onboarding, scroll-to-agree, PIN lockout, schedule & reboot tests + demo
    ├── phase2_link_hold/              # VPN DNS hold, fake bad domain list, retry block, PIN allow tests + demo
    ├── phase3_apk_hold/               # <1s APK quarantine, EICAR & dummy risky APK, retry auto-delete, permission audit tests + demo
    ├── phase4_threat_db/              # FastAPI auth, User A -> User B instant KNOWN_BAD/trust-tier, Ed25519 bundle & k-anonymity tests + demo
    ├── phase5_pairing/                # Invite + 6-digit code, Primary alert routing, Ed25519-signed remote Block/Allow tests + demo
    ├── phase6_windows_loop/           # MV3 extension + Windows tray quarantine -> Primary phone popup -> remote enforcement tests + demo
    └── phase7_polish/                 # English/Telugu/Hindi completeness, offline stale-cache, weekly summary, privacy/log redaction & battery/CPU tests
```

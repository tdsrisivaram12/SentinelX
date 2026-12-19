# Phase 4 Proof — FastAPI Backend, Accounts, Shared Threat DB, Signed Bundle, k-Anonymity & ONNX

## Deliverables Completed
- **Reused & adapted Auth**: [password.py](file:///c:/Users/karth/Downloads/SENTINELX1/server/auth/password.py), [tokens.py](file:///c:/Users/karth/Downloads/SENTINELX1/server/auth/tokens.py), [device_crypto.py](file:///c:/Users/karth/Downloads/SENTINELX1/server/auth/device_crypto.py), [dependencies.py](file:///c:/Users/karth/Downloads/SENTINELX1/server/auth/dependencies.py), and [router.py](file:///c:/Users/karth/Downloads/SENTINELX1/server/auth/router.py) (Argon2id passwords, JWT access + rotating SHA-256 refresh tokens, Ed25519 device key check, `/auth/verify-password` for Forgot PIN).
- **Shared Threat DB & Anti-Poisoning Tiers**: [router.py](file:///c:/Users/karth/Downloads/SENTINELX1/server/threats/router.py) (`KNOWN_BAD` for scan/analyst-confirmed, `LIKELY` for `>=3` independent user blocks exceeding `Allow` counter-signals, `SUSPICIOUS` for single user reports, plus Admin `VERIFY_KNOWN_BAD` and `DELIST`).
- **Ed25519 Signed Bundle & k-Anonymity Prefix API**: `GET /threats/bundle` (canonical JSON signed with Ed25519) + `GET /threats/lookup/{hash_prefix}` (4–8 hex SHA-256 prefix only; full URL submissions with paths/queries rejected with HTTP 422) + Android verifier [SignedThreatBundleVerifier.kt](file:///c:/Users/karth/Downloads/SENTINELX1/android/app/src/main/kotlin/com/sentinelx/detection/SignedThreatBundleVerifier.kt).
- **Lightweight ONNX Models**: [train_and_export_onnx.py](file:///c:/Users/karth/Downloads/SENTINELX1/shared/ml/train_and_export_onnx.py) exporting `url_model.onnx` and `apk_perm_model.onnx` into `shared/ml/models/` and `android/app/src/main/assets/`.

## Verification Proof
- Command: `.\.venv\Scripts\python.exe -m pytest tests/phase4_threat_db/test_phase4_threat_db.py -v`
- Result: **3/3 async integration & ONNX test suites passed** (User A Block -> instant User B `KNOWN_BAD` via k-anonymity prefix & Ed25519 bundle, tamper detection, single-user anti-poisoning, `Allow` counter-signals, Admin delisting, ONNX Runtime inference `bad_url=0.934` / `risky_apk=0.945`, and sensitive log redaction).
- Demo script: `.\.venv\Scripts\python.exe tests/phase4_threat_db/demo_phase4.py` (exited `0`).

## Known Limitations (Phase 4)
1. **SQLite Dev Default**: Runs out-of-the-box on async SQLite (`aiosqlite`); production multi-worker deployments should point `SENTINELX_DATABASE_URL` to PostgreSQL (`postgresql+asyncpg://...`) and provide a persistent `SENTINELX_FEED_SIGNING_PRIVATE_KEY_PEM`.
2. **Prefix Bucket Size**: A 6-hex-character SHA-256 prefix provides $16^6 = 16,777,216$ buckets (strong k-anonymity against universe enumeration while keeping response payloads tiny); high-scale deployments can tune prefix length to 4–5 hex chars as the database grows past millions of indicators.

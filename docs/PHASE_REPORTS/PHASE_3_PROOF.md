# Phase 3 Proof — Sub-Second Encrypted APK Quarantine, Static APK/EICAR Audit & Install Alerts

## Deliverables Completed
- **Static APK & EICAR analyzer**: [ApkStaticAnalyzer.kt](file:///c:/Users/karth/Downloads/SENTINELX1/android/app/src/main/kotlin/com/sentinelx/apk/ApkStaticAnalyzer.kt) (SHA-256 hashing, EICAR test file recognition, `AndroidManifest.xml` text & binary AXML string-pool permission/service extraction, `META-INF/*.RSA` signing certificate SHA-256 extraction, and high-risk capability scoring).
- **Sub-second AES-256-GCM Downloads quarantine**: [ApkQuarantineEngine.kt](file:///c:/Users/karth/Downloads/SENTINELX1/android/app/src/main/kotlin/com/sentinelx/apk/ApkQuarantineEngine.kt) (`FileObserver` watcher on `Downloads/`, immediate AES-256-GCM encryption + unlinking from public storage, 1-tap `BLOCK` shred + SHA-256 permanent auto-delete across renamed re-downloads, and 4-digit PIN `ALLOW` byte-for-byte restore once).
- **Honest post-install & privileged capability alerts**: [PackageAndServiceAuditor.kt](file:///c:/Users/karth/Downloads/SENTINELX1/android/app/src/main/kotlin/com/sentinelx/apk/PackageAndServiceAuditor.kt) (`PACKAGE_ADDED` / `PACKAGE_REPLACED` permission audit + newly enabled Accessibility service, Device Admin, and Overlay watcher with 1-tap `ACTION_DELETE` Uninstall and `ACTION_APPLICATION_DETAILS_SETTINGS` Open Permission Settings).

## Verification Proof
- Command: `javac -d tests/phase3_apk_hold tests/phase3_apk_hold/Phase3JvmAcceptanceTest.java && java -cp tests/phase3_apk_hold Phase3JvmAcceptanceTest`
- Measured quarantine + static scan latency: **39 ms** (`< 1000 ms` requirement).
- Result: **31/31 assertions passed** using `shared/fixtures/dummy_risky.apk` and `shared/fixtures/eicar.com.txt`.
- Demo script: `python tests/phase3_apk_hold/demo_phase3.py` (exited `0`).

## Known Limitations (Phase 3)
1. **Requires All-Files Access (`MANAGE_EXTERNAL_STORAGE`)**: Without this permission, Android Scoped Storage forbids moving `.apk` files downloaded by third-party browsers out of `Downloads/`. When skipped, SentinelX truthfully shows `Limited: APK Hold disabled` with a 1-tap Fix button.
2. **Private App-Internal Installers**: Files kept strictly inside another app's private `/data/data/<pkg>/` directory (such as a messenger launching `PackageInstaller` directly from an internal `FileProvider` without touching shared `Downloads/`) cannot be pre-quarantined on disk; those are caught immediately on `PACKAGE_ADDED` by `PackageAuditReceiver` with a 1-tap Uninstall alert.

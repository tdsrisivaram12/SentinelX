# Phase 1 Proof — Android Shell, Onboarding, PIN Security & Schedule Engine

## Deliverables Completed
- **First-launch onboarding**: [OnboardingFlowState.kt](file:///c:/Users/karth/Downloads/SENTINELX1/android/app/src/main/kotlin/com/sentinelx/onboarding/OnboardingFlowState.kt) & [OnboardingScreens.kt](file:///c:/Users/karth/Downloads/SENTINELX1/android/app/src/main/kotlin/com/sentinelx/ui/onboarding/OnboardingScreens.kt) (1-sentence Welcome, 6 one-per-screen permissions with Skip + Limited explanation, scroll-to-bottom User Agreement where Decline exits, 4-digit PIN entered twice).
- **4-digit PIN & Keystore sealing**: [PinSecurityManager.kt](file:///c:/Users/karth/Downloads/SENTINELX1/android/app/src/main/kotlin/com/sentinelx/security/PinSecurityManager.kt) (salted PBKDF2/Argon2 hash wrapped with Android Keystore AES-256-GCM, 5 wrong attempts = 5-minute lockout, Forgot PIN reset via account password).
- **Truthful Home & Panic Button**: [ShieldModels.kt](file:///c:/Users/karth/Downloads/SENTINELX1/android/app/src/main/kotlin/com/sentinelx/core/ShieldModels.kt) & [HomeControllerAndScreens.kt](file:///c:/Users/karth/Downloads/SENTINELX1/android/app/src/main/kotlin/com/sentinelx/ui/home/HomeControllerAndScreens.kt) (`Protected`, `Limited` + Fix button, `Paused by schedule`, PIN-gated `Off`, and `Panic` hold).
- **Reboot-safe Schedule Engine**: [ScheduleEngine.kt](file:///c:/Users/karth/Downloads/SENTINELX1/android/app/src/main/kotlin/com/sentinelx/schedule/ScheduleEngine.kt) & [ShieldBootAndAlarmReceiver.kt](file:///c:/Users/karth/Downloads/SENTINELX1/android/app/src/main/kotlin/com/sentinelx/schedule/ShieldBootAndAlarmReceiver.kt) (`AlarmManager` exact transitions + `WorkManager` 15-min watchdog + `BOOT_COMPLETED` reconciliation).

## Verification Proof
- Command: `javac -d tests/phase1_shell tests/phase1_shell/Phase1JvmAcceptanceTest.java && java -cp tests/phase1_shell Phase1JvmAcceptanceTest`
- Result: **40/40 assertions passed** (scroll-to-agree gate, AES-GCM sealed PIN & 5-min lockout, Forgot PIN reset, `08:00–22:00` schedule automatic start/stop, `14:30` mid-window `BOOT_COMPLETED` auto-restart, `23:15` out-of-window reboot pause, overnight `22:00–06:00` schedule).
- Demo script: `python tests/phase1_shell/demo_phase1.py` (exited `0`).

## Known Limitations (Phase 1)
1. **Android OS Settings Force-Stop / Uninstall**: Standard non-Device-Owner Android apps cannot block a user with device unlock access from force-stopping or uninstalling the app via Android System Settings. SentinelX gates all in-app Off/Pause controls with the 4-digit PIN and reports missed heartbeats to paired devices.
2. **OEM Battery Killers**: Aggressive vendor ROMs (MIUI/ColorOS/Funtouch) may delay background alarms if the user skips battery exemption; SentinelX truthfully drops status from `Protected` to `Limited` and runs a `WorkManager` watchdog.
3. **Local Host SDK**: Android Studio / Android SDK is not installed on this Windows machine, so JVM acceptance tests run directly on JDK 21 while full Gradle/Compose sources are structured for Android Studio sync.

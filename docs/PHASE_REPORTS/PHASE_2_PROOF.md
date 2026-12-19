# Phase 2 Proof — Local VPN Link Hold, Encrypted Room DB & Full-Screen Popup

## Deliverables Completed
- **Encrypted local Room database**: [SentinelEncryptedDatabase.kt](file:///c:/Users/karth/Downloads/SENTINELX1/android/app/src/main/kotlin/com/sentinelx/data/SentinelEncryptedDatabase.kt) (SQLCipher 256-bit key sealed in Android Keystore `EncryptedFile`; tables for `blocked_indicators`, `trusted_entries`, `held_items`, `activity_log`).
- **Privacy-first URL/QR threat evaluator**: [LocalDomainThreatEvaluator.kt](file:///c:/Users/karth/Downloads/SENTINELX1/android/app/src/main/kotlin/com/sentinelx/detection/LocalDomainThreatEvaluator.kt) (strips paths/query strings/tokens immediately, evaluates local shared-threat cache + lookalike/OTP lures + QR UPI collect lures; never labels `UNKNOWN` as safe).
- **Local DNS-only `VpnService` & RFC-1035 codec**: [DnsPacketCodec.kt](file:///c:/Users/karth/Downloads/SENTINELX1/android/app/src/main/kotlin/com/sentinelx/vpn/DnsPacketCodec.kt), [VpnLinkHoldEngine.kt](file:///c:/Users/karth/Downloads/SENTINELX1/android/app/src/main/kotlin/com/sentinelx/vpn/VpnLinkHoldEngine.kt), and [SentinelVpnService.kt](file:///c:/Users/karth/Downloads/SENTINELX1/android/app/src/main/kotlin/com/sentinelx/vpn/SentinelVpnService.kt) (zero HTTPS MITM, zero root CA; returns fail-closed `NXDOMAIN` while held or permanently blocked).
- **Full-screen heads-up Hold Popup**: [HoldAlertActivity.kt](file:///c:/Users/karth/Downloads/SENTINELX1/android/app/src/main/kotlin/com/sentinelx/ui/popup/HoldAlertActivity.kt) (plain language, 1-tap `BLOCK` forever with grouped retry notifications, 4-digit PIN `ALLOW ONCE`, `+1m` then `+15m` undecided reminders).

## Verification Proof
- Command: `javac -d tests/phase2_link_hold tests/phase2_link_hold/Phase2JvmAcceptanceTest.java && java -cp tests/phase2_link_hold Phase2JvmAcceptanceTest`
- Result: **33/33 assertions passed** against `shared/fixtures/fake_bad_domains.json` (`evil-phish-login.test`, `fake-upi-claim.test`, `steal-otp-bank-verify.test`, `paypa1-account-check.test`, and `example.org`).
- Demo script: `python tests/phase2_link_hold/demo_phase2.py` (exited `0`).

## Known Limitations (Phase 2)
1. **Domain-Level Visibility Only**: Because SentinelX strictly refuses to install a root CA or decrypt HTTPS, `VpnService` inspects domain names (DNS) rather than encrypted HTTPS paths like `trusted-cdn.example/bad-file`. Path-level browser URL inspection is handled on Windows by the MV3 browser extension (Phase 6) and on Android for downloaded APKs by the Downloads quarantine watcher (Phase 3).
2. **Browser-Internal Encrypted DNS (DoH)**: If a user manually configures custom third-party DNS-over-HTTPS inside Chrome bypassing Android's system resolver, DNS queries may not traverse port 53 until standard DoH bootstrap resolvers fall back or user disables custom DoH.

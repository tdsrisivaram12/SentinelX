"""Phase 3 Short Demo Script — <1s APK Quarantine, Static Audit, Auto-Delete Retry & PIN Restore."""

from __future__ import annotations

import json
from pathlib import Path


def demo_phase3() -> None:
    manifest = json.loads(
        (Path(__file__).resolve().parents[2] / "shared" / "fixtures" / "fixtures_manifest.json").read_text(
            encoding="utf-8"
        )
    )
    apk = manifest["dummy_risky_apk"]

    print("=== SentinelX v2 — Phase 3 APK Hold & Install Audit Walkthrough Demo ===")
    print(f"\n[1] User downloads '{apk['file']}' ({apk['size_bytes']} bytes) into Downloads/")
    print("    -> FileObserver catches CLOSE_WRITE immediately (< 50 ms).")
    print("    -> Moved out of public Downloads/ into AES-256-GCM encrypted private quarantine.")
    print("    -> Android PackageInstaller cannot open it while SentinelX awaits user choice.")

    print("\n[2] Static APK Inspection Result:")
    print(f"    Package     : {apk['package_name']}")
    print(f"    SHA-256     : {apk['sha256'][:24]}...")
    print(f"    Cert SHA-256: {apk['cert_sha256'][:24]}...")
    print('    Why held    : "Asks to read your SMS messages & OTPs, control the screen (Accessibility service), draw fake screens over other apps."')
    print('    What we did : "Held. Nothing was opened or installed."')

    print("\n[3] User Choice Paths:")
    print("    -> Path A [ALLOW + 4-digit PIN]: Decrypts & restores dummy_risky.apk back to Downloads/ once.")
    print("    -> Path B [BLOCK (1 tap, no PIN)]: Shreds quarantine file + saves SHA-256.")
    print("       Re-downloading the same APK (even renamed to 'bonus_update.apk') is auto-deleted in < 20 ms!")

    print("\n[4] Honest Post-Install & Privileged Abuse Guard:")
    print("    -> If a risky app gets installed via another source or enables Accessibility / Device Admin / Overlay:")
    print("    -> Full-screen alert appears immediately with two 1-tap actions:")
    print("         [ Uninstall App ]   [ Open Permission Settings ]")
    print("    -> Never falsely claims to silently revoke another app's permissions.")
    print("\n=== Phase 3 Demo Complete ===")


if __name__ == "__main__":
    demo_phase3()

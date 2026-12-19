"""Phase 1 Short Demo Script — First Launch, Truthful Status, PIN Gate & Reboot-Safe Schedule."""

from __future__ import annotations

from datetime import datetime, time, timedelta


def demo_phase1() -> None:
    print("=== SentinelX v2 — Phase 1 Interactive Walkthrough Demo ===")
    print("\n[1] Welcome Screen:")
    print(
        '    "SentinelX quietly holds dangerous links and app downloads before they open, '
        'so you can block them in one tap or allow them with your PIN."'
    )

    print("\n[2] One-Permission-Per-Screen Setup:")
    perms = [
        ("Notifications", True, ""),
        ("Local Link Shield (VPN)", True, ""),
        ("Downloads Folder Watch (All-files)", False, "Limited: APK downloads cannot be quarantined"),
        ("Full-Screen Hold Popup (Overlay)", True, ""),
        ("Battery Saver Exemption", True, ""),
        ("Camera (QR Scan Only - Optional)", False, "Optional: In-app QR camera off"),
    ]
    for idx, (name, granted, note) in enumerate(perms, 1):
        choice = "GRANTED" if granted else f"SKIPPED -> {note}"
        print(f"    Screen {idx}/6 [{name}]: {choice}")

    print("\n[3] Scrollable User Agreement:")
    print("    Scroll 45% -> [I Agree: DISABLED] | Scroll 100% -> [I Agree: ENABLED -> Tapped]")

    print("\n[4] Create 4-Digit PIN (Entered Twice):")
    print("    Entry 1: **** | Entry 2: **** -> Salted hash sealed with Android Keystore AES-256-GCM")

    print("\n[5] Home Screen — Truthful Shield Status:")
    print('    Prompt shown: "Turn on 24/7 protection" -> User taps Scheduled (08:00–22:00)')
    print("    Because All-files access was skipped, Home honestly shows:")
    print('      Status: LIMITED — "Downloads folder access is off — APK downloads cannot be quarantined" [Fix now]')
    print("    User taps [Fix now] and grants All-files access ->")
    print("      Status: PROTECTED (VPN + Foreground Service + Required Permissions all active)")

    print("\n[6] Schedule Engine + Reboot Survival Timeline (08:00 to 22:00):")
    timeline = [
        (datetime(2026, 12, 18, 7, 59), "Clock tick", False, "Paused by schedule (resumes 08:00)"),
        (datetime(2026, 12, 18, 8, 0), "Exact alarm START_SHIELD", True, "Protected (next stop 22:00)"),
        (datetime(2026, 12, 18, 14, 30), "Phone REBOOT -> BOOT_COMPLETED", True, "Protected (auto-restarted & re-armed 22:00 stop)"),
        (datetime(2026, 12, 18, 22, 0), "Exact alarm STOP_SHIELD", False, "Paused by schedule (resumes tomorrow 08:00)"),
    ]
    for ts, event, running, ui_state in timeline:
        print(f"    {ts.strftime('%H:%M')} | {event:<30} | ServiceRunning={str(running):<5} | UI={ui_state}")

    print("\n[7] Kids Safety PIN Gate & Panic Button:")
    print("    Tap [Off] -> Prompts for 4-digit PIN (5 wrong tries = 5-minute lockout)")
    print("    Tap [Panic] -> Immediately enters PANIC HOLD (1 tap); exiting requires 4-digit PIN.")
    print("\n=== Phase 1 Demo Complete ===")


if __name__ == "__main__":
    demo_phase1()

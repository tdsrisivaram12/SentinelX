"""Phase 2 Short Demo Script — Local VPN Link Hold, Popup, Block Forever & Allow (PIN)."""

from __future__ import annotations

import json
from pathlib import Path


def demo_phase2() -> None:
    fixtures = json.loads(
        (Path(__file__).resolve().parents[2] / "shared" / "fixtures" / "fake_bad_domains.json").read_text(
            encoding="utf-8"
        )
    )
    bad = fixtures["known_bad"][0]

    print("=== SentinelX v2 — Phase 2 VPN Link Hold Walkthrough Demo ===")
    print("\n[1] Chrome navigates to: https://evil-phish-login.test/signin?user=karthik")
    print("    -> SentinelVpnService intercepts UDP/53 DNS query for 'evil-phish-login.test'")
    print("    -> HTTPS payload & URL query string are NEVER decrypted or logged.")
    print("    -> Instant hit in local threat cache (Tier: KNOWN BAD).")
    print("    -> Returns fail-closed NXDOMAIN immediately so Chrome cannot load the page.")

    print("\n[2] Full-Screen Hold Popup Shown:")
    print(f"    What it is : {bad['domain']}")
    print(f"    Why held   : {bad['reason']}")
    print(f"    Trying to  : {bad['attempting']}")
    print('    What we did: "Held. Nothing was opened or installed."')
    print("    Buttons    : [ BLOCK (One tap) ]   [ ALLOW ONCE (4-digit PIN) ]")

    print("\n[3] Scenario A — User tests ALLOW:")
    print("    -> Enters wrong PIN '0000': Rejected (4 attempts remaining). Domain stays HELD.")
    print("    -> Enters valid PIN '2580': Released ONCE. Next visit to evil-phish-login.test is HELD again.")

    print("\n[4] Scenario B — User taps BLOCK (One tap, no PIN):")
    print("    -> Saved in SQLCipher-encrypted local DB (`blocked_indicators`).")
    print("    -> Chrome retries evil-phish-login.test 5 times -> Blocked every time (NXDOMAIN).")
    print('    -> Single grouped notification: "Retry blocked: evil-phish-login.test (5 attempts)" — zero spam.')
    print("\n=== Phase 2 Demo Complete ===")


if __name__ == "__main__":
    demo_phase2()

"""Master All-Phases Verification Runner (Phases 1 through 7)."""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
JAVAC = r"C:\Program Files\Java\jdk-21\bin\javac.exe"
JAVA = r"C:\Program Files\Java\jdk-21\bin\java.exe"
PY = str(REPO_ROOT / ".venv" / "Scripts" / "python.exe")


def _run_step(name: str, commands: list[list[str]]) -> tuple[str, bool, str]:
    logs: list[str] = []
    for cmd in commands:
        proc = subprocess.run(
            cmd,
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        logs.append(proc.stdout + proc.stderr)
        if proc.returncode != 0:
            return (name, False, "\n".join(logs))
    return (name, True, "\n".join(logs))


def main() -> int:
    print("=================================================================")
    print("   SENTINELX v2 — FULL 7-PHASE ACCEPTANCE VERIFICATION SUITE")
    print("=================================================================\n")

    if not (REPO_ROOT / "shared" / "fixtures" / "eicar.com.txt").exists():
        subprocess.run([PY, "shared/fixtures/generate_fixtures.py"], cwd=REPO_ROOT, check=True)

    phases = [
        (
            "Phase 1 — Android Shell, Scroll-to-Agree, PIN Lockout & Reboot Schedule",
            [
                [JAVAC, "-d", "tests/phase1_shell", "tests/phase1_shell/Phase1JvmAcceptanceTest.java"],
                [JAVA, "-cp", "tests/phase1_shell", "Phase1JvmAcceptanceTest"],
            ],
        ),
        (
            "Phase 2 — VpnService DNS Link Hold, Encrypted DB & Block/Allow(PIN)",
            [
                [JAVAC, "-d", "tests/phase2_link_hold", "tests/phase2_link_hold/Phase2JvmAcceptanceTest.java"],
                [JAVA, "-cp", "tests/phase2_link_hold", "Phase2JvmAcceptanceTest"],
            ],
        ),
        (
            "Phase 3 — <1s Encrypted APK Quarantine, EICAR & Install/Service Alerts",
            [
                [JAVAC, "-d", "tests/phase3_apk_hold", "tests/phase3_apk_hold/Phase3JvmAcceptanceTest.java"],
                [JAVA, "-cp", "tests/phase3_apk_hold", "Phase3JvmAcceptanceTest"],
            ],
        ),
        (
            "Phase 4 — FastAPI Auth, Shared Threat DB, Ed25519 Bundle, k-Anonymity & ONNX",
            [[PY, "-m", "pytest", "tests/phase4_threat_db/test_phase4_threat_db.py", "-q"]],
        ),
        (
            "Phase 5 — Device Pairing (10m Invite + 6-Digit Code), WS/FCM & Signed Commands",
            [[PY, "-m", "pytest", "tests/phase5_pairing/test_phase5_pairing.py", "-q"]],
        ),
        (
            "Phase 6 — Windows MV3 Extension + Tray Agent Full Cross-Device Loop",
            [
                ["node", "--test", "tests/phase6_windows_loop/phase6_full_loop.test.ts"],
                [PY, "-m", "pytest", "tests/phase6_windows_loop/test_phase6_py_ts_interop.py", "-q"],
            ],
        ),
        (
            "Phase 7 — Localization (en/te/hi), Battery/Latency (<1ms) & Privacy Audit",
            [[PY, "-m", "pytest", "tests/phase7_polish/test_phase7_polish_i18n_battery_privacy.py", "-q"]],
        ),
    ]

    all_ok = True
    for label, cmds in phases:
        _, ok, out = _run_step(label, cmds)
        badge = "PASS" if ok else "FAIL"
        print(f"[{badge}] {label}")
        if not ok:
            all_ok = False
            print(out)

    print("\n=================================================================")
    if all_ok:
        print("   RESULT: ALL 7 PHASES VERIFIED & PASSING (0 FAILURES)")
        print("=================================================================")
        return 0
    print("   RESULT: VERIFICATION FAILED")
    print("=================================================================")
    return 1


if __name__ == "__main__":
    sys.exit(main())

"""External-process monitoring (Feature 12, Member 2).

Detects external applications launched following a browser link click or spawned
by a browser process, using ``psutil``:

  * Tracks recent browser link-click events (URL + timestamp) reported by the
    browser extension (correlation window configurable via
    ``CLICK_CORRELATION_WINDOW_S``, default 20 s).
  * Polls active OS processes at a low overhead (0.5 s interval) to detect newly
    created processes.
  * Flags high-risk launches:
      1. Living-off-the-Land Binaries (LOLBins: ``powershell.exe``, ``cmd.exe``,
         ``mshta.exe``, ``wscript.exe``, ``rundll32.exe``, ``certutil.exe``,
         ``msiexec.exe`` ...) spawned by a browser or within the click window.
      2. Non-browser external applications launched directly as a child of a
         browser (e.g. via custom protocol handlers ``ms-msdt:``, ``zoommtg:``,
         ``steam:``, ``ms-officecmd:``) or right after a suspicious link click.
      3. Suspicious command-line arguments (encoded PowerShell ``-enc``,
         ``DownloadString``, ``Invoke-Expression``, ``/c`` chaining, temp-dir execution).
  * Emits structured :class:`SecurityAlert` events via :mod:`alerts`.
"""
from __future__ import annotations

import argparse
import json
import re
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

import psutil

from .alerts import AlertManager
from .config import ACTIVE_PROCESS_BLOCK, CLICK_CORRELATION_WINDOW_S
from .lexicon import lexicon

_SUSPICIOUS_CMDLINE_RE = re.compile(
    r"(?i)(-enc(?:odedcommand)?\b|invoke-expression|\biex\b|downloadstring|downloadfile|"
    r"frombase64string|bypass\b|hidden\b|http://|https://|\\appdata\\local\\temp\\|"
    r"\\downloads\\|certutil.*-urlcache|mshta\s+http)"
)

# Benign OS helper processes that browsers routinely spawn or that start in background
_IGNORED_PROCESSES = {
    "conhost.exe", "crashpad_handler.exe", "elevation_service.exe", "software_reporter_tool.exe",
    "backgroundtaskhost.exe", "runtimebroker.exe", "searchprotocolhost.exe", "searchfilterhost.exe",
    "svchost.exe", "taskhostw.exe", "dllhost.exe", "smartscreen.exe", "audiodg.exe",
    "windowsterminal.exe", "openconsole.exe", "chrome.exe", "msedge.exe", "firefox.exe",
    "brave.exe", "opera.exe", "vivaldi.exe", "msedgewebview2.exe", "updater.exe",
}


@dataclass
class ProcessEvent:
    timestamp: str
    pid: int
    name: str
    exe: str
    cmdline: str
    parent_pid: int
    parent_name: str
    correlated_url: str | None = None
    severity: str = "medium"
    action_taken: str = "alerted"   # alerted | terminated
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


class ExternalProcessMonitor:
    def __init__(
        self,
        poll_interval: float = 0.5,
        correlation_window: float = CLICK_CORRELATION_WINDOW_S,
        active_block: bool = ACTIVE_PROCESS_BLOCK,
    ) -> None:
        self.poll_interval = poll_interval
        self.correlation_window = correlation_window
        self.active_block = active_block
        self._recent_clicks: deque[tuple[float, str, str]] = deque(maxlen=100)  # (ts, url, decision)
        self._events: deque[ProcessEvent] = deque(maxlen=200)
        self._seen_pids: set[int] = set()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def record_link_click(self, url: str, decision: str = "allow") -> None:
        with self._lock:
            self._recent_clicks.append((time.time(), url, decision))

    def _latest_click(self, now: float) -> tuple[str, str] | None:
        with self._lock:
            for ts, url, dec in reversed(self._recent_clicks):
                if now - ts <= self.correlation_window:
                    return url, dec
        return None

    def _snapshot_pids(self) -> set[int]:
        try:
            return set(psutil.pids())
        except Exception:
            return set()

    def inspect_new_process(self, pid: int, now: float) -> ProcessEvent | None:
        lex = lexicon()
        try:
            proc = psutil.Process(pid)
            name = (proc.name() or "").lower()
            if not name or name in _IGNORED_PROCESSES:
                return None
            try:
                exe = proc.exe() or ""
            except Exception:
                exe = ""
            try:
                cmdline = " ".join(proc.cmdline())
            except Exception:
                cmdline = ""
            ppid = proc.ppid()
            parent_name = ""
            try:
                parent_name = (psutil.Process(ppid).name() or "").lower()
            except Exception:
                pass
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return None

        spawned_by_browser = parent_name in lex["browsers"]
        click = self._latest_click(now)
        is_lolbin = name in lex["lolbins"]
        has_susp_cmd = bool(_SUSPICIOUS_CMDLINE_RE.search(cmdline))
        from_downloads = "\\downloads\\" in exe.lower() or "\\downloads\\" in cmdline.lower()

        if not (spawned_by_browser or (click is not None and (is_lolbin or has_susp_cmd or from_downloads))):
            return None

        reasons: list[str] = []
        severity = "medium"
        if spawned_by_browser:
            reasons.append(f"External application '{name}' spawned directly by browser ({parent_name})")
        if click is not None:
            reasons.append(f"Launched within {self.correlation_window:.0f}s of link click ({click[0][:80]})")
        if is_lolbin:
            reasons.append(f"High-risk LOLBin/script interpreter detected ({name})")
            severity = "critical" if (spawned_by_browser or click or has_susp_cmd) else "high"
        if from_downloads:
            reasons.append("Process executed directly from Downloads folder")
            severity = "high" if severity == "medium" else severity
        if has_susp_cmd:
            reasons.append("Suspicious/obfuscated command-line parameters detected")
            severity = "critical"

        # Active protection: stop unauthorized background execution / silent installation
        action_taken = "alerted"
        should_terminate = self.active_block and severity == "critical" and (
            spawned_by_browser or (click is not None and click[1] in ("warn", "block")) or (is_lolbin and has_susp_cmd)
        )
        if should_terminate:
            try:
                proc = psutil.Process(pid)
                proc.terminate()
                try:
                    proc.wait(timeout=1.5)
                except psutil.TimeoutExpired:
                    proc.kill()
                action_taken = "terminated"
                reasons.insert(0, f"STOPPED unauthorized background process '{name}' (PID {pid}) launched without user permission")
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

        ev = ProcessEvent(
            timestamp=datetime.now(timezone.utc).isoformat(),
            pid=pid,
            name=name,
            exe=exe,
            cmdline=cmdline[:500],
            parent_pid=ppid,
            parent_name=parent_name,
            correlated_url=click[0] if click else None,
            severity=severity,
            action_taken=action_taken,
            reasons=reasons,
        )
        with self._lock:
            self._events.append(ev)

        title = (
            f"BLOCKED Unauthorized Background Activity: {name}"
            if action_taken == "terminated"
            else f"Unauthorized Background Process Alert: {name}"
        )
        AlertManager.get().emit(
            category="process",
            severity=severity,
            decision="block" if (severity == "critical" or action_taken == "terminated") else "warn",
            title=title,
            message=f"Accessing/installing without user intimation — {'; '.join(reasons[:2])}",
            indicator=exe or name,
            details=ev.to_dict(),
        )
        return ev

    def _loop(self) -> None:
        self._seen_pids = self._snapshot_pids()
        while not self._stop.is_set():
            time.sleep(self.poll_interval)
            now = time.time()
            current = self._snapshot_pids()
            new_pids = current - self._seen_pids
            self._seen_pids = current
            for pid in new_pids:
                self.inspect_new_process(pid, now)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="sentinelx-proc-monitor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def recent_events(self, limit: int = 50) -> list[dict]:
        with self._lock:
            return [e.to_dict() for e in list(self._events)[-limit:]][::-1]


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description="Run SentinelX external-process monitor")
    ap.add_argument("--duration", type=int, default=0, help="Seconds to run (0 = until Ctrl+C)")
    args = ap.parse_args(argv)
    mon = ExternalProcessMonitor()
    mon.start()
    print("[process_monitor] watching for external processes spawned by browsers / link clicks ...", flush=True)
    try:
        if args.duration > 0:
            time.sleep(args.duration)
        else:
            while True:
                time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        mon.stop()
        print(json.dumps(mon.recent_events(), indent=2))


if __name__ == "__main__":
    main()

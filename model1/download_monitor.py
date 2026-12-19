"""Real-time download monitoring (Feature 13, Member 2).

Watches the user's Downloads folder (or any configured directory) using
``watchdog`` for newly created / finalized files (skipping browser in-progress
temporary extensions like ``.crdownload``, ``.part``, ``.tmp``). Whenever a file
finishes downloading — especially ``.apk``, ``.exe``, ``.msi``, scripts, or
archives — it invokes :func:`file_inspector.inspect_file`, records the inspection
report, and emits a security alert if the file is suspicious or malicious.
"""
from __future__ import annotations

import argparse
import json
import shutil
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from .alerts import AlertManager
from .config import AUTO_QUARANTINE_DOWNLOADS, DOWNLOADS_DIR, QUARANTINE_DIR
from .file_inspector import inspect_file

_TEMP_EXTENSIONS = {"crdownload", "part", "tmp", "download", "partial", "opdownload"}


def _wait_until_stable(path: Path, timeout: float = 8.0) -> bool:
    """Wait briefly until the browser finishes flushing the downloaded file."""
    deadline = time.time() + timeout
    last_size = -1
    while time.time() < deadline:
        if not path.exists():
            return False
        try:
            sz = path.stat().st_size
            if sz > 0 and sz == last_size:
                return True
            last_size = sz
        except OSError:
            pass
        time.sleep(0.35)
    return path.exists() and path.stat().st_size > 0


class _DownloadHandler(FileSystemEventHandler):
    def __init__(self, monitor: "DownloadMonitor") -> None:
        self.monitor = monitor

    def on_created(self, event) -> None:
        if not event.is_directory:
            self.monitor.enqueue(Path(event.src_path))

    def on_moved(self, event) -> None:
        if not event.is_directory:
            self.monitor.enqueue(Path(event.dest_path))


class DownloadMonitor:
    def __init__(
        self,
        watch_dir: Path | str = DOWNLOADS_DIR,
        auto_quarantine: bool = AUTO_QUARANTINE_DOWNLOADS,
        quarantine_dir: Path | str = QUARANTINE_DIR,
    ) -> None:
        self.watch_dir = Path(watch_dir)
        self.watch_dir.mkdir(parents=True, exist_ok=True)
        self.auto_quarantine = auto_quarantine
        self.quarantine_dir = Path(quarantine_dir)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self._observer: Observer | None = None
        self._events: deque[dict] = deque(maxlen=200)
        self._recent_paths: dict[str, float] = {}
        self._lock = threading.Lock()

    def enqueue(self, path: Path) -> None:
        ext = path.suffix.lstrip(".").lower()
        if ext in _TEMP_EXTENSIONS or path.name.startswith("."):
            return
        key = str(path.resolve())
        now = time.time()
        with self._lock:
            if now - self._recent_paths.get(key, 0.0) < 3.0:
                return
            self._recent_paths[key] = now
        threading.Thread(target=self._process_file, args=(path,), daemon=True).start()

    def _process_file(self, path: Path) -> dict | None:
        if not _wait_until_stable(path):
            return None
        try:
            report = inspect_file(path, check_signature=True).to_dict()
        except Exception as exc:
            report = {"path": str(path), "filename": path.name, "error": str(exc), "decision": "warn", "risk_score": 0.5}
        report["detected_at"] = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._events.append(report)

        decision = report.get("decision", "allow")
        report["quarantined"] = False
        report["quarantine_path"] = None

        if decision == "block" and self.auto_quarantine and path.exists():
            q_name = f"{int(time.time())}_{path.name}.quarantined"
            q_dest = self.quarantine_dir / q_name
            try:
                shutil.move(str(path), str(q_dest))
                report["quarantined"] = True
                report["quarantine_path"] = str(q_dest)
                report.setdefault("reasons", []).insert(
                    0, f"BLOCKED & QUARANTINED unauthorized download/installer without user permission -> {q_name}"
                )
            except Exception as exc:
                report["quarantine_error"] = str(exc)

        if decision in ("warn", "block"):
            sev = "critical" if decision == "block" else "high"
            reasons = report.get("reasons") or ["Suspicious downloaded file"]
            title = (
                f"BLOCKED & Quarantined Unauthorized Installer: {path.name}"
                if report["quarantined"]
                else f"Risky Download Alert: {path.name}"
            )
            AlertManager.get().emit(
                category="download",
                severity=sev,
                decision=decision,
                title=title,
                message=f"Background download/install attempt without user intimation — {reasons[0]}",
                indicator=str(report["quarantine_path"] or path),
                details=report,
            )
        return report

    def list_quarantine(self) -> list[dict]:
        items = []
        for p in sorted(self.quarantine_dir.glob("*.quarantined"), key=lambda x: x.stat().st_mtime, reverse=True):
            items.append({"filename": p.name, "path": str(p), "size_bytes": p.stat().st_size})
        return items

    def scan_existing(self, limit: int = 20) -> list[dict]:
        """Inspect the most recent files already present in the watch directory."""
        files = [p for p in self.watch_dir.iterdir() if p.is_file() and p.suffix.lstrip(".").lower() not in _TEMP_EXTENSIONS]
        files.sort(key=lambda p: p.stat().st_mtime, reverse=True)
        out = []
        for p in files[:limit]:
            try:
                out.append(inspect_file(p, check_signature=False).to_dict())
            except Exception:
                pass
        return out

    def start(self) -> None:
        if self._observer and self._observer.is_alive():
            return
        self._observer = Observer()
        self._observer.schedule(_DownloadHandler(self), str(self.watch_dir), recursive=False)
        self._observer.daemon = True
        self._observer.start()

    def stop(self) -> None:
        if self._observer:
            self._observer.stop()
            self._observer.join(timeout=2)
            self._observer = None

    @property
    def running(self) -> bool:
        return bool(self._observer and self._observer.is_alive())

    def recent_downloads(self, limit: int = 50) -> list[dict]:
        with self._lock:
            return list(self._events)[-limit:][::-1]


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description="Watch Downloads directory for risky files (APK, EXE, MSI, scripts)")
    ap.add_argument("--dir", default=str(DOWNLOADS_DIR), help="Directory to watch")
    ap.add_argument("--scan-existing", action="store_true", help="Inspect recent existing files and exit")
    args = ap.parse_args(argv)
    mon = DownloadMonitor(args.dir)
    if args.scan_existing:
        print(json.dumps(mon.scan_existing(), indent=2))
        return
    mon.start()
    print(f"[download_monitor] watching {mon.watch_dir} ...", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        mon.stop()


if __name__ == "__main__":
    main()

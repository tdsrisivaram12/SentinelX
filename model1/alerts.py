"""Security alerting & event log (Feature 15).

Persists structured security alerts to ``model1/logs/alerts.jsonl``, keeps an
in-memory ring buffer for the real-time API / browser extension, and optionally
emits native Windows desktop toast notifications (via PowerShell WinRT toast
or console fallback) so users are immediately notified of malicious URLs,
suspicious processes launched after a click, or risky downloaded files.
"""
from __future__ import annotations

import json
import subprocess
import sys
import threading
import uuid
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from .config import DESKTOP_NOTIFICATIONS, LOGS_DIR

ALERTS_FILE = LOGS_DIR / "alerts.jsonl"


@dataclass
class SecurityAlert:
    id: str
    timestamp: str
    category: str           # url | qr | process | download | file | protocol
    severity: str           # low | medium | high | critical
    decision: str           # allow | warn | block | info
    title: str
    message: str
    indicator: str = ""     # URL, file path, or process name
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


class AlertManager:
    _instance: "AlertManager | None" = None
    _lock = threading.Lock()

    def __init__(self, log_path: Path = ALERTS_FILE, max_memory: int = 500) -> None:
        self.log_path = log_path
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._buffer: deque[SecurityAlert] = deque(maxlen=max_memory)
        self._subscribers: list[Callable[[SecurityAlert], None]] = []
        self._io_lock = threading.Lock()
        self._load_recent()

    @classmethod
    def get(cls) -> "AlertManager":
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    def _load_recent(self) -> None:
        if not self.log_path.exists():
            return
        try:
            lines = self.log_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            for line in lines[-200:]:
                if not line.strip():
                    continue
                data = json.loads(line)
                self._buffer.append(SecurityAlert(**data))
        except Exception:
            pass

    def subscribe(self, callback: Callable[[SecurityAlert], None]) -> None:
        self._subscribers.append(callback)

    def emit(
        self,
        *,
        category: str,
        severity: str,
        decision: str,
        title: str,
        message: str,
        indicator: str = "",
        details: dict | None = None,
        notify_desktop: bool = True,
    ) -> SecurityAlert:
        alert = SecurityAlert(
            id=uuid.uuid4().hex[:12],
            timestamp=datetime.now(timezone.utc).isoformat(),
            category=category,
            severity=severity,
            decision=decision,
            title=title,
            message=message,
            indicator=indicator,
            details=details or {},
        )
        with self._io_lock:
            self._buffer.append(alert)
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(alert.to_dict(), ensure_ascii=False) + "\n")

        for cb in list(self._subscribers):
            try:
                cb(alert)
            except Exception:
                pass

        if notify_desktop and DESKTOP_NOTIFICATIONS and severity in ("high", "critical"):
            threading.Thread(target=_send_desktop_notification, args=(alert.title, alert.message), daemon=True).start()
        return alert

    def recent(self, limit: int = 50, category: str | None = None, severity: str | None = None) -> list[dict]:
        items = list(self._buffer)
        if category:
            items = [a for a in items if a.category == category]
        if severity:
            items = [a for a in items if a.severity == severity]
        return [a.to_dict() for a in reversed(items[-limit:])]


def _send_desktop_notification(title: str, message: str) -> None:
    """Best-effort OS notification (Windows PowerShell balloon/toast, non-blocking)."""
    if sys.platform != "win32":
        return
    t = title.replace("'", " ").replace('"', " ")[:100]
    m = message.replace("'", " ").replace('"', " ")[:220]
    ps = (
        "Add-Type -AssemblyName System.Windows.Forms; "
        "$n = New-Object System.Windows.Forms.NotifyIcon; "
        "$n.Icon = [System.Drawing.SystemIcons]::Warning; "
        "$n.BalloonTipIcon = 'Warning'; "
        f"$n.BalloonTipTitle = '{t}'; "
        f"$n.BalloonTipText = '{m}'; "
        "$n.Visible = $true; $n.ShowBalloonTip(5000); Start-Sleep -Milliseconds 5200; $n.Dispose()"
    )
    try:
        subprocess.Popen(
            ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception:
        pass

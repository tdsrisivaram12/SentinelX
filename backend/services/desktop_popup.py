"""Non-blocking cross-app Windows desktop alert notification helper.

Fires a native Windows balloon/toast alert even when the user is working in other apps.
Disabled automatically during automated tests when SENTINEL_DISABLE_POPUPS=1.
"""
from __future__ import annotations

import os
import subprocess
import sys
import threading


def show_desktop_alert(title: str, message: str) -> None:
    if os.getenv("SENTINEL_DISABLE_POPUPS", "0") == "1":
        return
    if sys.platform != "win32":
        return

    safe_title = title.replace("'", " ").replace('"', " ")[:80]
    safe_msg = message.replace("'", " ").replace('"', " ")[:220]

    def _run() -> None:
        ps = (
            "Add-Type -AssemblyName System.Windows.Forms; "
            "$n = New-Object System.Windows.Forms.NotifyIcon; "
            "$n.Icon = [System.Drawing.SystemIcons]::Shield; "
            "$n.BalloonTipIcon = [System.Windows.Forms.ToolTipIcon]::Warning; "
            f"$n.BalloonTipTitle = '{safe_title}'; "
            f"$n.BalloonTipText = '{safe_msg}'; "
            "$n.Visible = $true; "
            "$n.ShowBalloonTip(8000); "
            "Start-Sleep -Seconds 9; "
            "$n.Dispose();"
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

    threading.Thread(target=_run, daemon=True).start()

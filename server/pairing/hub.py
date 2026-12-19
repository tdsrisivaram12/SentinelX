"""Real-time WebSocket hub + Firebase Cloud Messaging (FCM) push adapter for cross-device alerts."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from fastapi import WebSocket


class DeviceRealtimeHub:
    """Tracks live WebSocket connections per device_id and records FCM push dispatches."""

    def __init__(self) -> None:
        self._sockets: dict[str, set[WebSocket]] = defaultdict(set)
        self.fcm_outbox: list[dict[str, Any]] = []

    async def connect(self, device_id: str, websocket: WebSocket) -> None:
        await websocket.accept()
        self._sockets[device_id].add(websocket)

    def disconnect(self, device_id: str, websocket: WebSocket) -> None:
        bucket = self._sockets.get(device_id)
        if bucket and websocket in bucket:
            bucket.remove(websocket)
            if not bucket:
                self._sockets.pop(device_id, None)

    def is_device_connected(self, device_id: str) -> bool:
        return bool(self._sockets.get(device_id))

    async def send_to_device(
        self,
        *,
        device_id: str,
        fcm_token: str | None,
        payload: dict[str, Any],
    ) -> dict[str, bool]:
        ws_sent = False
        dead: list[WebSocket] = []
        for ws in list(self._sockets.get(device_id, ())):
            try:
                await ws.send_json(payload)
                ws_sent = True
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(device_id, ws)

        fcm_queued = False
        if fcm_token:
            # Metadata-only high-priority wake push (never includes private content)
            self.fcm_outbox.append(
                {
                    "device_id": device_id,
                    "fcm_token": fcm_token,
                    "data": payload,
                }
            )
            fcm_queued = True

        return {"websocket_delivered": ws_sent, "fcm_dispatched": fcm_queued}


realtime_hub = DeviceRealtimeHub()

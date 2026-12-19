# Sentinel Rural X / SentinelX v2 — Person 5 Monitoring Agent API Contract

This document defines the canonical HTTP/JSON telemetry contract between **Person 5 (Monitoring Agent: Browser Extension, Windows Agent, Android Agent)**, **Person 3 (FastAPI Backend)**, **Person 1 (Frontend)**, **Person 2 (ML Module)**, and **Person 4 (Evidence Book)**.

---

## 1. Design & Privacy Rules

1. **Privacy by Construction**: Never transmit full URL query strings, credentials, PINs, OTPs, cookies, or private file contents. URLs are normalized to domain or scheme+domain+sanitized-path (query/fragment stripped).
2. **Honest Telemetry Semantics**:
   - An outbound network connection (`NETWORK_CONNECT`) is **observed network activity only** — never labeled as confirmed data theft.
   - An APK download (`ANDROID_APK_DOWNLOAD`) is strictly distinct from confirmed package installation (`ANDROID_PKG_INSTALL`) or update (`ANDROID_PKG_UPDATE`).
   - A downloaded file (`FILE_CREATED`) is strictly distinct from an executed program (`PROCESS_START`).
3. **Idempotency & Offline Resilience**: Every event carries a client-generated UUIDv4 `event_id`. Submitting the same `event_id` multiple times is safe and deduplicated server-side (`status: "duplicate"`).

---

## 2. Unified Monitoring Event Envelope

Schema: [shared/schemas/monitoring_events.schema.json](file:///c:/Users/karth/Downloads/SENTINELX1/shared/schemas/monitoring_events.schema.json)

```json
{
  "event_id": "550e8400-e29b-41d4-a716-446655440000",
  "correlation_id": "corr-9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
  "device_id": "win-laptop-01",
  "source": "BROWSER_EXTENSION | WINDOWS_AGENT | ANDROID_AGENT",
  "event_type": "BROWSER_CLICK | BROWSER_NAV | BROWSER_REDIRECT | BROWSER_PROTOCOL_LAUNCH | BROWSER_DOWNLOAD | FILE_CREATED | FILE_QUARANTINED | PROCESS_START | PROCESS_EXIT | NETWORK_CONNECT | DNS_QUERY | ANDROID_APK_DOWNLOAD | ANDROID_PKG_INSTALL | ANDROID_PKG_UPDATE | ANDROID_PRIVILEGED_SERVICE",
  "timestamp_utc": "2026-12-18T10:00:00.000Z",
  "severity": "INFO | LOW | MEDIUM | HIGH",
  "payload": {}
}
```

---

## 3. Endpoints (FastAPI Backend — Person 3)

| Method | Path | Purpose | Auth |
| :--- | :--- | :--- | :--- |
| `POST` | `/monitoring/events` | Ingest a single validated monitoring event (idempotent by `event_id`). | Optional Bearer JWT (associates user/device if provided) |
| `POST` | `/monitoring/events/batch` | Ingest up to 200 queued events in one batch (offline queue flush). | Optional Bearer JWT |
| `GET` | `/monitoring/events` | List recent monitoring events filtered by `device_id`, `correlation_id`, `event_type`, `source`, `limit`. | Public local / Bearer JWT |
| `GET` | `/monitoring/chains` | Return chronological correlated event chains grouped by `correlation_id` (for Person 1 Frontend & Person 4 Evidence Book). | Public local / Bearer JWT |
| `GET` | `/monitoring/chains/{correlation_id}` | Retrieve full ordered timeline for a single `correlation_id`. | Public local / Bearer JWT |
| `GET` | `/monitoring/summary` | Aggregate counts by `event_type`, `source`, active `device_id`s, and total correlated chains. | Public local / Bearer JWT |

---

## 4. Local Extension ↔ Windows Agent IPC Contract

- **URL**: `http://127.0.0.1:17420/ipc/browser-event` (`POST`) and `http://127.0.0.1:17420/ipc/health` (`GET`)
- **Header**: `X-SentinelX-IPC-Token: <shared-local-token>`
- **Purpose**: Chrome/Edge MV3 Extension forwards `BROWSER_CLICK`, `BROWSER_NAV`, `BROWSER_REDIRECT`, `BROWSER_PROTOCOL_LAUNCH`, and `BROWSER_DOWNLOAD` events to the local Windows Monitoring Agent for real-time correlation with filesystem, process, and network telemetry.

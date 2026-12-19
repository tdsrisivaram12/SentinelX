import { DEFAULT_BACKEND_URL, syncSignedThreatBundle } from "./backendClient.ts";
import { randomUuid } from "./portableCrypto.ts";
import { UrlHoldController } from "./urlHoldController.ts";

declare const chrome: any;

export const LOCAL_AGENT_IPC_URL = "http://127.0.0.1:17420/ipc/browser-event";
export const LOCAL_AGENT_IPC_TOKEN = "sentinelx-local-ipc-v2";

function extractExtension(fileName: string): string {
  const idx = fileName.lastIndexOf(".");
  return idx >= 0 ? fileName.slice(idx).toLowerCase() : "";
}

function safeDomain(rawUrl?: string): string {
  if (!rawUrl) return "unknown";
  try {
    return UrlHoldController.normalizeDomainOnly(rawUrl);
  } catch {
    return "unknown";
  }
}

/**
 * Sends a privacy-safe MonitoringEventEnvelope to the local Windows Monitoring Agent IPC
 * (for live correlation with process/network/file events), falling back to FastAPI /monitoring/events.
 */
export async function emitBrowserTelemetryEvent(params: {
  eventType:
    | "BROWSER_CLICK"
    | "BROWSER_NAV"
    | "BROWSER_REDIRECT"
    | "BROWSER_PROTOCOL_LAUNCH"
    | "BROWSER_DOWNLOAD";
  payload: Record<string, unknown>;
  severity?: "INFO" | "LOW" | "MEDIUM" | "HIGH";
  deviceId?: string;
}): Promise<void> {
  const envelope = {
    event_id: randomUuid(),
    correlation_id: null,
    device_id: params.deviceId ?? "win-browser-extension",
    source: "BROWSER_EXTENSION",
    event_type: params.eventType,
    timestamp_utc: new Date().toISOString(),
    severity: params.severity ?? "INFO",
    payload: params.payload
  };

  try {
    const ipcResp = await fetch(LOCAL_AGENT_IPC_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-SentinelX-IPC-Token": LOCAL_AGENT_IPC_TOKEN
      },
      body: JSON.stringify(envelope)
    });
    if (ipcResp.ok) return;
  } catch {
    // Fall through to backend direct reporting when desktop IPC is not running
  }

  try {
    await fetch(`${DEFAULT_BACKEND_URL}/monitoring/events`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(envelope)
    });
  } catch {
    // Offline fail-safe
  }
}

/**
 * Chrome / Edge Manifest V3 Service Worker wiring [UrlHoldController] + full Person 5 browser telemetry:
 * - Pre-navigation URL hold & interstitial redirection (webNavigation.onBeforeNavigate)
 * - Navigation & redirect chain tracking (webNavigation.onCommitted transitionQualifiers)
 * - Download detection with filename & extension collection (chrome.downloads.onCreated / onChanged)
 * - Content script link-click & external protocol launch forwarding (chrome.runtime.onMessage)
 * - Local Windows Agent IPC bridge forwarding
 */
export function attachMv3NavigationListeners(controller: UrlHoldController): void {
  if (typeof chrome === "undefined" || !chrome.webNavigation) {
    return;
  }

  const lastTabDomain = new Map<number, string>();

  chrome.webNavigation.onBeforeNavigate.addListener(
    async (details: { frameId: number; tabId: number; url: string }) => {
      if (details.frameId !== 0) return;

      const domain = safeDomain(details.url);
      if (!details.url.startsWith("http://") && !details.url.startsWith("https://") && !details.url.startsWith("chrome")) {
        void emitBrowserTelemetryEvent({
          eventType: "BROWSER_PROTOCOL_LAUNCH",
          severity: "MEDIUM",
          payload: {
            tabId: details.tabId,
            protocol: details.url.split(":")[0] + ":",
            domain
          }
        });
      }

      const decision = await controller.evaluateNavigation(details.url);
      if (
        (decision.action === "REDIRECT_TO_HOLD_INTERSTITIAL" || decision.action === "BLOCKED_FOREVER") &&
        decision.interstitialUrl
      ) {
        chrome.tabs.update(details.tabId, { url: decision.interstitialUrl });
      }
    }
  );

  if (chrome.webNavigation.onCommitted) {
    chrome.webNavigation.onCommitted.addListener(
      (details: {
        frameId: number;
        tabId: number;
        url: string;
        transitionType?: string;
        transitionQualifiers?: string[];
      }) => {
        if (details.frameId !== 0) return;
        const domain = safeDomain(details.url);
        const prevDomain = lastTabDomain.get(details.tabId) ?? null;
        lastTabDomain.set(details.tabId, domain);

        const qualifiers = details.transitionQualifiers ?? [];
        const isRedirect =
          qualifiers.includes("server_redirect") || qualifiers.includes("client_redirect");

        void emitBrowserTelemetryEvent({
          eventType: isRedirect ? "BROWSER_REDIRECT" : "BROWSER_NAV",
          payload: {
            tabId: details.tabId,
            domain,
            fromDomain: prevDomain,
            transitionType: details.transitionType ?? "link",
            transitionQualifiers: qualifiers
          }
        });
      }
    );
  }

  if (chrome.downloads?.onCreated) {
    chrome.downloads.onCreated.addListener(
      (item: {
        id: number;
        filename?: string;
        finalUrl?: string;
        url?: string;
        referrer?: string;
        mime?: string;
        fileSize?: number;
      }) => {
        const fileName = item.filename ? item.filename.split(/[\\/]/).pop() ?? item.filename : "pending_download";
        void emitBrowserTelemetryEvent({
          eventType: "BROWSER_DOWNLOAD",
          severity: "LOW",
          payload: {
            downloadId: item.id,
            fileName,
            filePath: item.filename ?? null,
            extension: extractExtension(fileName),
            sourceDomain: safeDomain(item.finalUrl || item.url || item.referrer),
            mime: item.mime ?? null,
            fileSizeBytes: item.fileSize ?? null,
            state: "CREATED"
          }
        });
      }
    );
  }

  if (chrome.downloads?.onChanged) {
    chrome.downloads.onChanged.addListener(
      (delta: { id: number; filename?: { current?: string }; state?: { current?: string } }) => {
        if (!delta.filename?.current && delta.state?.current !== "complete") return;
        const filePath = delta.filename?.current ?? null;
        const fileName = filePath ? filePath.split(/[\\/]/).pop() ?? filePath : "";
        void emitBrowserTelemetryEvent({
          eventType: "BROWSER_DOWNLOAD",
          severity: "LOW",
          payload: {
            downloadId: delta.id,
            fileName,
            filePath,
            extension: extractExtension(fileName),
            state: delta.state?.current ?? "UPDATED"
          }
        });
      }
    );
  }

  chrome.runtime.onMessage.addListener(
    (
      message: {
        type: string;
        holdId?: string;
        pin?: string;
        panic?: boolean;
        url?: string;
        payload?: Record<string, unknown>;
      },
      sender: { tab?: { id?: number } },
      sendResponse: (resp: unknown) => void
    ) => {
      if (message.type === "TELEMETRY_LINK_CLICK" && message.payload) {
        void emitBrowserTelemetryEvent({
          eventType: "BROWSER_CLICK",
          payload: { ...message.payload, tabId: sender?.tab?.id ?? null }
        });
        sendResponse({ ok: true });
        return true;
      }
      if (message.type === "TELEMETRY_PROTOCOL_LAUNCH" && message.payload) {
        void emitBrowserTelemetryEvent({
          eventType: "BROWSER_PROTOCOL_LAUNCH",
          severity: "MEDIUM",
          payload: { ...message.payload, tabId: sender?.tab?.id ?? null }
        });
        sendResponse({ ok: true });
        return true;
      }
      if (message.type === "HOLD_GET_RECORD" && message.holdId) {
        sendResponse({ record: controller.getHeldRecord(message.holdId) ?? null });
        return true;
      }
      if (message.type === "HOLD_BLOCK_FOREVER" && message.holdId) {
        sendResponse({ ok: controller.blockForeverLocal(message.holdId) });
        return true;
      }
      if (message.type === "HOLD_ALLOW_ONCE_PIN" && message.holdId && message.pin) {
        const res = controller.allowOnceLocalWithPin(message.holdId, message.pin);
        sendResponse(res);
        return true;
      }
      if (message.type === "SHIELD_GET_STATUS") {
        sendResponse({
          isPanicHoldActive: controller.isPanicHoldActive,
          isOfflineCacheStale: controller.isOfflineCacheStale,
          threatCacheSize: controller.getThreatCacheSize(),
          blockedDomains: controller.listBlockedDomains()
        });
        return true;
      }
      if (message.type === "SHIELD_SET_PANIC" && typeof message.panic === "boolean") {
        if (!message.panic) {
          const check = controller.verifyPin(message.pin ?? "");
          if (!check.ok) {
            sendResponse({ ok: false, lockedOut: check.lockedOut, remainingAttempts: check.remainingAttempts });
            return true;
          }
        }
        controller.isPanicHoldActive = message.panic;
        sendResponse({ ok: true, isPanicHoldActive: controller.isPanicHoldActive });
        return true;
      }
      return false;
    }
  );
}

if (typeof chrome !== "undefined" && chrome.runtime && typeof chrome.runtime.getURL === "function") {
  const baseUrl = String(chrome.runtime.getURL("")).replace(/\/$/, "");
  const mv3Controller = new UrlHoldController({ extensionBaseUrl: baseUrl });
  mv3Controller.configurePin("4829");
  attachMv3NavigationListeners(mv3Controller);
  void syncSignedThreatBundle(mv3Controller, () => {});
}

import { randomUUID } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

import { EventCorrelator } from "../../desktop-agent/src/correlation/eventCorrelator.ts";
import { DesktopPinVault } from "../../desktop-agent/src/crypto/deviceSecurity.ts";
import { LocalExtensionIpcBridge } from "../../desktop-agent/src/ipc/localExtensionBridge.ts";
import {
  computeFileSha256Streaming,
  verifyAuthenticodeSignature
} from "../../desktop-agent/src/monitors/processMonitor.ts";
import type { MonitoringEventEnvelope } from "../../desktop-agent/src/monitors/types.ts";
import { OfflineEventQueueClient } from "../../desktop-agent/src/sync/eventQueueClient.ts";
import { DownloadsQuarantineWatcher } from "../../desktop-agent/src/watcher/downloadsQuarantineWatcher.ts";

/**
 * Live Person 5 Monitoring Agent End-to-End Demo:
 * Runs a harmless correlated chain (Browser Click -> Redirect -> Download -> Windows File Quarantine
 * -> Real Windows Binary SHA-256 + Authenticode -> Network Connection -> Android Install Confirmation)
 * and flushes it into the live FastAPI backend at http://127.0.0.1:8001.
 */
async function runLiveDemo(): Promise<void> {
  const backendUrl = process.env.SENTINELX_BACKEND_URL ?? "http://127.0.0.1:8001";
  const tmp = mkdtempSync(path.join(os.tmpdir(), "sx-p5-live-"));
  const downloadsDir = path.join(tmp, "Downloads");
  const quarantineDir = path.join(tmp, "Quarantine");
  const queueFile = path.join(tmp, "event_queue.jsonl");

  const correlator = new EventCorrelator();
  const queueClient = new OfflineEventQueueClient({ backendBaseUrl: backendUrl, queueFilePath: queueFile });
  const push = (ev: MonitoringEventEnvelope) => {
    const correlated = correlator.correlate(ev);
    if (correlated.correlation_id) queueClient.enqueue(correlated);
    return correlated;
  };

  const ipc = new LocalExtensionIpcBridge({
    port: 0,
    onBrowserEvent: (ev) => {
      push(ev);
    }
  });

  try {
    const ipcPort = await ipc.start();
    const deviceId = `win-${os.hostname().toLowerCase()}`;
    const t0 = Date.now();
    const sampleScript = path.join(downloadsDir, "sentinelx_demo_helper.bat");

    for (const browserEv of [
      {
        event_id: randomUUID(),
        correlation_id: null,
        device_id: deviceId,
        source: "BROWSER_EXTENSION",
        event_type: "BROWSER_CLICK",
        timestamp_utc: new Date(t0).toISOString(),
        severity: "INFO",
        payload: { tabId: 12, sourceDomain: "demo-inbox.test", domain: "promo-redirect.test" }
      },
      {
        event_id: randomUUID(),
        correlation_id: null,
        device_id: deviceId,
        source: "BROWSER_EXTENSION",
        event_type: "BROWSER_REDIRECT",
        timestamp_utc: new Date(t0 + 250).toISOString(),
        severity: "LOW",
        payload: { tabId: 12, fromDomain: "promo-redirect.test", domain: "evil-phish-login.test" }
      },
      {
        event_id: randomUUID(),
        correlation_id: null,
        device_id: deviceId,
        source: "BROWSER_EXTENSION",
        event_type: "BROWSER_DOWNLOAD",
        timestamp_utc: new Date(t0 + 600).toISOString(),
        severity: "LOW",
        payload: {
          tabId: 12,
          sourceDomain: "evil-phish-login.test",
          fileName: "sentinelx_demo_helper.bat",
          filePath: sampleScript,
          extension: ".bat"
        }
      }
    ] as MonitoringEventEnvelope[]) {
      await fetch(`http://127.0.0.1:${ipcPort}/ipc/browser-event`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-SentinelX-IPC-Token": ipc.ipcToken
        },
        body: JSON.stringify(browserEv)
      });
    }

    const pinVault = new DesktopPinVault();
    pinVault.setPin("4829");
    const watcher = new DownloadsQuarantineWatcher({
      downloadsDir,
      quarantineDir,
      pinVault,
      deviceId,
      onFileTelemetryEvent: (ev) => {
        push(ev);
      }
    });
    writeFileSync(sampleScript, "@echo off\r\necho SentinelX Person 5 Safe Demo\r\n", "utf8");
    const held = await watcher.inspectAndQuarantineFile(sampleScript);

    const cmdExe = path.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "cmd.exe");
    const cmdSha = await computeFileSha256Streaming(cmdExe);
    const cmdSig = await verifyAuthenticodeSignature(cmdExe);

    push({
      event_id: randomUUID(),
      correlation_id: null,
      device_id: deviceId,
      source: "WINDOWS_AGENT",
      event_type: "PROCESS_START",
      timestamp_utc: new Date(t0 + 1500).toISOString(),
      severity: "MEDIUM",
      payload: {
        pid: process.pid,
        ppid: process.ppid,
        processName: "cmd.exe",
        executablePath: cmdExe,
        commandLine: `cmd.exe /c "${sampleScript}"`,
        processGuid: `{LIVE-DEMO-${process.pid}}`,
        parentProcessGuid: null,
        sha256: cmdSha ?? held?.sha256Hex ?? null,
        signature: cmdSig,
        telemetrySource: "windows_cim",
        lifecycle: "START"
      }
    });

    push({
      event_id: randomUUID(),
      correlation_id: null,
      device_id: deviceId,
      source: "WINDOWS_AGENT",
      event_type: "NETWORK_CONNECT",
      timestamp_utc: new Date(t0 + 2100).toISOString(),
      severity: "INFO",
      payload: {
        pid: process.pid,
        processName: "cmd.exe",
        processGuid: `{LIVE-DEMO-${process.pid}}`,
        protocol: "tcp",
        destinationIp: "127.0.0.1",
        destinationPort: 8001,
        domain: "localhost",
        state: "Established",
        telemetrySource: "windows_netstack",
        observationNote: "Observed outbound network connection telemetry only — not confirmed data theft."
      }
    });

    // Android correlated APK download + confirmed install chain
    push({
      event_id: randomUUID(),
      correlation_id: null,
      device_id: "android-primary-phone",
      source: "ANDROID_AGENT",
      event_type: "ANDROID_APK_DOWNLOAD",
      timestamp_utc: new Date(t0 + 3000).toISOString(),
      severity: "MEDIUM",
      payload: {
        fileName: "dummy_risky.apk",
        packageName: "com.testfixture.riskyhelper",
        confirmedInstalled: false
      }
    });
    push({
      event_id: randomUUID(),
      correlation_id: null,
      device_id: "android-primary-phone",
      source: "ANDROID_AGENT",
      event_type: "ANDROID_PKG_INSTALL",
      timestamp_utc: new Date(t0 + 4500).toISOString(),
      severity: "HIGH",
      payload: {
        packageName: "com.testfixture.riskyhelper",
        versionName: "1.0.4",
        versionCode: 104,
        isUpdate: false,
        confirmedInstalled: true,
        riskyPermissions: ["android.permission.READ_SMS", "android.permission.SYSTEM_ALERT_WINDOW"]
      }
    });

    const flushRes = await queueClient.flushNow();
    console.log(
      `[Person 5 Live Demo] Flushed ${flushRes.acceptedCount} correlated events to ${backendUrl} (duplicates=${flushRes.duplicateCount}, remaining=${flushRes.remainingCount})`
    );
  } finally {
    queueClient.stop();
    await ipc.stop();
    rmSync(tmp, { recursive: true, force: true });
  }
}

void runLiveDemo();

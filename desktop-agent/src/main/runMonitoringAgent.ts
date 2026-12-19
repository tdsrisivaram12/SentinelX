import os from "node:os";
import path from "node:path";
import { EventCorrelator } from "../correlation/eventCorrelator.ts";
import { DesktopPinVault } from "../crypto/deviceSecurity.ts";
import { LocalExtensionIpcBridge } from "../ipc/localExtensionBridge.ts";
import { WindowsNetworkMonitor } from "../monitors/networkMonitor.ts";
import { WindowsProcessMonitor } from "../monitors/processMonitor.ts";
import type { MonitoringEventEnvelope } from "../monitors/types.ts";
import { OfflineEventQueueClient } from "../sync/eventQueueClient.ts";
import { DownloadsQuarantineWatcher } from "../watcher/downloadsQuarantineWatcher.ts";

export interface MonitoringAgentRuntime {
  deviceId: string;
  correlator: EventCorrelator;
  queueClient: OfflineEventQueueClient;
  ipcBridge: LocalExtensionIpcBridge;
  processMonitor: WindowsProcessMonitor;
  networkMonitor: WindowsNetworkMonitor;
  downloadsWatcher: DownloadsQuarantineWatcher;
  start: () => Promise<void>;
  stop: () => Promise<void>;
}

/**
 * Complete Standalone Windows Monitoring Agent Runtime (Person 5):
 * Unites:
 *  - LocalExtensionIpcBridge (127.0.0.1:17420) for Chrome/Edge MV3 browser telemetry
 *  - DownloadsQuarantineWatcher (%USERPROFILE%\Downloads)
 *  - WindowsProcessMonitor (Sysmon Event IDs 1/5 + live Win32_Process CIM + Authenticode)
 *  - WindowsNetworkMonitor (Sysmon Event IDs 3/22 + live Windows TCP + DNS cache)
 *  - EventCorrelator (click -> nav -> download -> process -> network)
 *  - OfflineEventQueueClient (persistent JSONL queue + retry backoff -> FastAPI /monitoring/events/batch)
 */
export function createWindowsMonitoringAgentRuntime(options?: {
  deviceId?: string;
  backendBaseUrl?: string;
  ipcPort?: number;
  downloadsDir?: string;
  quarantineDir?: string;
  queueFilePath?: string;
  localPin4?: string;
}): MonitoringAgentRuntime {
  const home = os.homedir();
  const localAppData = process.env.LOCALAPPDATA ?? path.join(home, "AppData", "Local");
  const deviceId = options?.deviceId ?? `win-${os.hostname().toLowerCase()}`;
  const backendBaseUrl = options?.backendBaseUrl ?? process.env.SENTINELX_BACKEND_URL ?? "http://127.0.0.1:8001";
  const downloadsDir = options?.downloadsDir ?? path.join(home, "Downloads");
  const quarantineDir = options?.quarantineDir ?? path.join(localAppData, "SentinelX", "Quarantine");
  const queueFilePath = options?.queueFilePath ?? path.join(localAppData, "SentinelX", "event_queue.jsonl");

  const pinVault = new DesktopPinVault();
  pinVault.setPin(options?.localPin4 ?? "4829");

  const correlator = new EventCorrelator();
  const queueClient = new OfflineEventQueueClient({ backendBaseUrl, queueFilePath });

  const handleTelemetry = (raw: MonitoringEventEnvelope): void => {
    const correlated = correlator.correlate(raw);
    if (correlated.correlation_id || correlated.event_type === "FILE_QUARANTINED" || correlated.source === "BROWSER_EXTENSION") {
      queueClient.enqueue(correlated);
      void queueClient.flushNow();
    }
  };

  const processMonitor = new WindowsProcessMonitor({
    deviceId,
    onProcessEvent: (ev) => handleTelemetry(ev)
  });

  const networkMonitor = new WindowsNetworkMonitor({
    deviceId,
    resolveProcessName: (pid) => processMonitor.getActiveProcessByPid(pid)?.processName ?? null,
    onNetworkEvent: (ev) => handleTelemetry(ev)
  });

  const downloadsWatcher = new DownloadsQuarantineWatcher({
    downloadsDir,
    quarantineDir,
    pinVault,
    deviceId,
    onFileTelemetryEvent: (ev) => handleTelemetry(ev)
  });

  const ipcBridge = new LocalExtensionIpcBridge({
    port: options?.ipcPort ?? 17420,
    onBrowserEvent: (ev) => handleTelemetry(ev)
  });

  return {
    deviceId,
    correlator,
    queueClient,
    ipcBridge,
    processMonitor,
    networkMonitor,
    downloadsWatcher,
    async start(): Promise<void> {
      const boundPort = await ipcBridge.start();
      downloadsWatcher.startWatching();
      processMonitor.start(2500);
      networkMonitor.start(3500);
      console.log(
        `[SentinelX Person 5 Windows Monitoring Agent] Running for device=${deviceId} | IPC=http://127.0.0.1:${boundPort} | Backend=${backendBaseUrl}`
      );
    },
    async stop(): Promise<void> {
      processMonitor.stop();
      networkMonitor.stop();
      downloadsWatcher.stopWatching();
      queueClient.stop();
      await ipcBridge.stop();
    }
  };
}

// Run directly when executed as entrypoint
if (process.argv[1] && path.basename(process.argv[1]).startsWith("runMonitoringAgent")) {
  const runtime = createWindowsMonitoringAgentRuntime();
  void runtime.start();
  process.on("SIGINT", () => {
    void runtime.stop().finally(() => process.exit(0));
  });
}

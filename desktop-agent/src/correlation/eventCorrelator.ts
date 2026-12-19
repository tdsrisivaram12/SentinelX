import { randomUUID } from "node:crypto";
import path from "node:path";
import type { MonitoringEventEnvelope } from "../monitors/types.ts";

interface TabCorrelationEntry {
  correlationId: string;
  lastDomain: string | null;
  lastUrl: string | null;
  updatedAtMs: number;
}

interface DownloadCorrelationEntry {
  correlationId: string;
  fileNameLower: string;
  normalizedPathLower: string | null;
  sha256: string | null;
  executed: boolean;
  createdAtMs: number;
}

interface ProcessCorrelationEntry {
  correlationId: string;
  pid: number;
  processGuid: string | null;
  processName: string;
  startedAtMs: number;
}

const DEFAULT_BACKGROUND_NOISE_PROCESSES = new Set([
  "svchost.exe",
  "explorer.exe",
  "searchindexer.exe",
  "searchhost.exe",
  "runtimebroker.exe",
  "dwm.exe",
  "csrss.exe",
  "lsass.exe",
  "services.exe",
  "taskhostw.exe",
  "sihost.exe",
  "ctfmon.exe",
  "conhost.exe",
  "fontdrvhost.exe",
  "audiodg.exe",
  "spoolsv.exe"
]);

/**
 * Cross-Stage Event Correlation Engine (Person 5 Area F):
 * Links related telemetry into a single chronological chain using a shared `correlation_id`:
 *   BROWSER_CLICK -> BROWSER_NAV -> BROWSER_REDIRECT -> BROWSER_DOWNLOAD
 *     -> FILE_CREATED / FILE_QUARANTINED (downloaded_only)
 *     -> PROCESS_START (distinguishes executed downloaded program via path/SHA-256)
 *     -> child PROCESS_START (via PPID / parentProcessGuid)
 *     -> NETWORK_CONNECT / DNS_QUERY (via exact PID / processGuid)
 *
 * Strictly prevents false correlation with unrelated background Windows processes.
 */
export class EventCorrelator {
  private readonly windowMs: number;
  private readonly tabChains = new Map<number, TabCorrelationEntry>();
  private readonly domainChains = new Map<string, { correlationId: string; updatedAtMs: number }>();
  private readonly downloadChains: DownloadCorrelationEntry[] = [];
  private readonly processByPid = new Map<number, ProcessCorrelationEntry>();
  private readonly processByGuid = new Map<string, ProcessCorrelationEntry>();
  private readonly chainsById = new Map<string, MonitoringEventEnvelope[]>();

  constructor(options?: { correlationWindowMs?: number }) {
    this.windowMs = options?.correlationWindowMs ?? 10 * 60 * 1000;
  }

  private parseTimeMs(iso: string): number {
    const ms = Date.parse(iso);
    return Number.isFinite(ms) ? ms : Date.now();
  }

  private pruneExpired(nowMs: number): void {
    for (const [tabId, entry] of this.tabChains.entries()) {
      if (nowMs - entry.updatedAtMs > this.windowMs) this.tabChains.delete(tabId);
    }
    for (const [dom, entry] of this.domainChains.entries()) {
      if (nowMs - entry.updatedAtMs > this.windowMs) this.domainChains.delete(dom);
    }
    while (this.downloadChains.length > 0 && nowMs - this.downloadChains[0].createdAtMs > this.windowMs) {
      this.downloadChains.shift();
    }
  }

  private normalizePath(raw: unknown): string | null {
    if (typeof raw !== "string" || !raw.trim()) return null;
    return path.resolve(raw.trim()).toLowerCase();
  }

  private recordChainEvent(ev: MonitoringEventEnvelope): void {
    if (!ev.correlation_id) return;
    const list = this.chainsById.get(ev.correlation_id) ?? [];
    list.push(ev);
    this.chainsById.set(ev.correlation_id, list);
  }

  public getChain(correlationId: string): MonitoringEventEnvelope[] {
    return this.chainsById.get(correlationId) ?? [];
  }

  public listAllChains(): Array<{ correlationId: string; events: MonitoringEventEnvelope[] }> {
    return Array.from(this.chainsById.entries()).map(([correlationId, events]) => ({
      correlationId,
      events
    }));
  }

  /**
   * Assigns or preserves `correlation_id` on an incoming event and updates correlation state.
   */
  public correlate(event: MonitoringEventEnvelope): MonitoringEventEnvelope {
    const nowMs = this.parseTimeMs(event.timestamp_utc);
    this.pruneExpired(nowMs);

    const payload = event.payload ?? {};
    let corrId = event.correlation_id;

    switch (event.event_type) {
      case "BROWSER_CLICK":
      case "BROWSER_NAV":
      case "BROWSER_REDIRECT":
      case "BROWSER_PROTOCOL_LAUNCH": {
        const tabId = typeof payload.tabId === "number" ? payload.tabId : null;
        const domain = typeof payload.domain === "string" ? payload.domain.toLowerCase() : null;
        const fromDomain = typeof payload.fromDomain === "string" ? payload.fromDomain.toLowerCase() : null;

        if (!corrId && tabId !== null) {
          const existingTab = this.tabChains.get(tabId);
          if (existingTab && nowMs - existingTab.updatedAtMs <= this.windowMs) {
            corrId = existingTab.correlationId;
          }
        }
        if (!corrId && fromDomain) {
          corrId = this.domainChains.get(fromDomain)?.correlationId ?? null;
        }
        if (!corrId && domain) {
          corrId = this.domainChains.get(domain)?.correlationId ?? null;
        }
        if (!corrId) {
          corrId = `corr-${randomUUID()}`;
        }

        if (tabId !== null) {
          this.tabChains.set(tabId, {
            correlationId: corrId,
            lastDomain: domain,
            lastUrl: typeof payload.url === "string" ? payload.url : null,
            updatedAtMs: nowMs
          });
        }
        if (domain) {
          this.domainChains.set(domain, { correlationId: corrId, updatedAtMs: nowMs });
        }
        break;
      }

      case "BROWSER_DOWNLOAD": {
        const tabId = typeof payload.tabId === "number" ? payload.tabId : null;
        const sourceDomain =
          typeof payload.sourceDomain === "string"
            ? payload.sourceDomain.toLowerCase()
            : typeof payload.domain === "string"
              ? payload.domain.toLowerCase()
              : null;
        const fileName = typeof payload.fileName === "string" ? path.basename(payload.fileName).toLowerCase() : "";
        const normPath = this.normalizePath(payload.filePath);

        if (!corrId && tabId !== null) {
          corrId = this.tabChains.get(tabId)?.correlationId ?? null;
        }
        if (!corrId && sourceDomain) {
          corrId = this.domainChains.get(sourceDomain)?.correlationId ?? null;
        }
        if (!corrId) {
          corrId = `corr-${randomUUID()}`;
        }

        if (fileName) {
          this.downloadChains.push({
            correlationId: corrId,
            fileNameLower: fileName,
            normalizedPathLower: normPath,
            sha256: typeof payload.sha256 === "string" ? payload.sha256.toLowerCase() : null,
            executed: false,
            createdAtMs: nowMs
          });
        }
        break;
      }

      case "FILE_CREATED":
      case "FILE_QUARANTINED": {
        const fileName =
          typeof payload.fileName === "string"
            ? path.basename(payload.fileName).toLowerCase()
            : typeof payload.originalFilePath === "string"
              ? path.basename(payload.originalFilePath).toLowerCase()
              : "";
        const normPath = this.normalizePath(payload.originalFilePath ?? payload.filePath);
        const sha256 =
          typeof payload.sha256Hex === "string"
            ? payload.sha256Hex.toLowerCase()
            : typeof payload.sha256 === "string"
              ? payload.sha256.toLowerCase()
              : null;
        const motwDomain =
          typeof payload.zoneIdentifierHostUrl === "string"
            ? payload.zoneIdentifierHostUrl.replace(/^https?:\/\//i, "").toLowerCase()
            : null;

        // Match recent browser download by filename or exact path
        let matchedDl: DownloadCorrelationEntry | undefined;
        for (let i = this.downloadChains.length - 1; i >= 0; i--) {
          const dl = this.downloadChains[i];
          if (
            (normPath && dl.normalizedPathLower === normPath) ||
            (fileName && dl.fileNameLower === fileName && nowMs - dl.createdAtMs <= 30_000)
          ) {
            matchedDl = dl;
            break;
          }
        }

        if (!corrId && matchedDl) {
          corrId = matchedDl.correlationId;
        } else if (!corrId && motwDomain) {
          corrId = this.domainChains.get(motwDomain)?.correlationId ?? null;
        }
        if (!corrId) {
          corrId = `corr-${randomUUID()}`;
        }

        if (matchedDl) {
          if (normPath) matchedDl.normalizedPathLower = normPath;
          if (sha256) matchedDl.sha256 = sha256;
        } else if (fileName || normPath || sha256) {
          this.downloadChains.push({
            correlationId: corrId,
            fileNameLower: fileName,
            normalizedPathLower: normPath,
            sha256,
            executed: false,
            createdAtMs: nowMs
          });
        }
        break;
      }

      case "PROCESS_START": {
        const pid = typeof payload.pid === "number" ? payload.pid : null;
        const ppid = typeof payload.ppid === "number" ? payload.ppid : null;
        const processGuid = typeof payload.processGuid === "string" ? payload.processGuid : null;
        const parentProcessGuid =
          typeof payload.parentProcessGuid === "string" ? payload.parentProcessGuid : null;
        const procName = typeof payload.processName === "string" ? payload.processName.toLowerCase() : "";
        const exePath = this.normalizePath(payload.executablePath);
        const cmdLineLower = typeof payload.commandLine === "string" ? payload.commandLine.toLowerCase() : "";
        const sha256 = typeof payload.sha256 === "string" ? payload.sha256.toLowerCase() : null;

        // 1. Check parent process lineage first (child spawned by an already-tracked process)
        const parentRec =
          (parentProcessGuid ? this.processByGuid.get(parentProcessGuid) : undefined) ??
          (ppid !== null ? this.processByPid.get(ppid) : undefined);

        if (!corrId && parentRec) {
          corrId = parentRec.correlationId;
        }

        // 2. Check if this process executes a tracked downloaded file (by path, SHA-256, or script arg in commandLine)
        if (!corrId) {
          for (let i = this.downloadChains.length - 1; i >= 0; i--) {
            const dl = this.downloadChains[i];
            const pathHit = Boolean(exePath && dl.normalizedPathLower && exePath === dl.normalizedPathLower);
            const hashHit = Boolean(sha256 && dl.sha256 && sha256 === dl.sha256);
            const scriptArgHit = Boolean(
              dl.normalizedPathLower &&
                cmdLineLower.includes(dl.normalizedPathLower) &&
                !DEFAULT_BACKGROUND_NOISE_PROCESSES.has(procName)
            );
            if (pathHit || hashHit || scriptArgHit) {
              corrId = dl.correlationId;
              dl.executed = true;
              event.payload = {
                ...payload,
                matchedDownloadedFile: dl.fileNameLower,
                executionDistinction: "EXECUTED_FROM_DOWNLOAD"
              };
              break;
            }
          }
        }

        // 3. Strictly avoid falsely correlating unrelated background Windows OS processes
        if (!corrId) {
          if (DEFAULT_BACKGROUND_NOISE_PROCESSES.has(procName)) {
            return { ...event, correlation_id: null };
          }
          return { ...event, correlation_id: null };
        }

        if (pid !== null) {
          const entry: ProcessCorrelationEntry = {
            correlationId: corrId,
            pid,
            processGuid,
            processName: procName,
            startedAtMs: nowMs
          };
          this.processByPid.set(pid, entry);
          if (processGuid) this.processByGuid.set(processGuid, entry);
        }
        break;
      }

      case "PROCESS_EXIT": {
        const pid = typeof payload.pid === "number" ? payload.pid : null;
        const processGuid = typeof payload.processGuid === "string" ? payload.processGuid : null;
        const procRec =
          (processGuid ? this.processByGuid.get(processGuid) : undefined) ??
          (pid !== null ? this.processByPid.get(pid) : undefined);

        if (!corrId && procRec) {
          corrId = procRec.correlationId;
        }
        if (pid !== null) this.processByPid.delete(pid);
        if (processGuid) this.processByGuid.delete(processGuid);
        break;
      }

      case "NETWORK_CONNECT":
      case "DNS_QUERY": {
        const pid = typeof payload.pid === "number" ? payload.pid : null;
        const processGuid = typeof payload.processGuid === "string" ? payload.processGuid : null;
        const procRec =
          (processGuid ? this.processByGuid.get(processGuid) : undefined) ??
          (pid !== null ? this.processByPid.get(pid) : undefined);

        if (!corrId && procRec) {
          corrId = procRec.correlationId;
        }
        // Do NOT attach unrelated background system network traffic to an active chain
        break;
      }

      case "ANDROID_APK_DOWNLOAD":
      case "ANDROID_PKG_INSTALL":
      case "ANDROID_PKG_UPDATE":
      case "ANDROID_PRIVILEGED_SERVICE": {
        const pkg = typeof payload.packageName === "string" ? payload.packageName.toLowerCase() : null;
        if (!corrId && pkg) {
          corrId = this.domainChains.get(`android:${pkg}`)?.correlationId ?? null;
        }
        if (!corrId) {
          corrId = `corr-${randomUUID()}`;
        }
        if (pkg) {
          this.domainChains.set(`android:${pkg}`, { correlationId: corrId, updatedAtMs: nowMs });
        }
        break;
      }
    }

    const enriched: MonitoringEventEnvelope = {
      ...event,
      correlation_id: corrId
    };
    this.recordChainEvent(enriched);
    return enriched;
  }
}

import { execFile } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { createReadStream, existsSync, statSync } from "node:fs";
import path from "node:path";
import { promisify } from "node:util";
import type {
  AuthenticodeSignatureResult,
  MonitoringEventEnvelope,
  ProcessEventPayload
} from "./types.ts";

const execFileAsync = promisify(execFile);

interface CachedFileInfo<T> {
  mtimeMs: number;
  size: number;
  value: T;
}

const sha256Cache = new Map<string, CachedFileInfo<string>>();
const signatureCache = new Map<string, CachedFileInfo<AuthenticodeSignatureResult>>();

/**
 * Streaming SHA-256 hash calculation (avoids loading large binaries into RAM) with (path, mtime, size) cache.
 */
export async function computeFileSha256Streaming(filePath: string): Promise<string | null> {
  if (!filePath || !existsSync(filePath)) return null;
  try {
    const st = statSync(filePath);
    if (!st.isFile()) return null;
    const key = path.resolve(filePath).toLowerCase();
    const cached = sha256Cache.get(key);
    if (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) {
      return cached.value;
    }
    const digest = await new Promise<string>((resolve, reject) => {
      const hash = createHash("sha256");
      const stream = createReadStream(filePath);
      stream.on("data", (chunk) => hash.update(chunk));
      stream.on("end", () => resolve(hash.digest("hex")));
      stream.on("error", reject);
    });
    sha256Cache.set(key, { mtimeMs: st.mtimeMs, size: st.size, value: digest });
    return digest;
  } catch {
    return null;
  }
}

/**
 * Verifies Windows Authenticode digital signature using PowerShell Get-AuthenticodeSignature (cached).
 */
export async function verifyAuthenticodeSignature(
  exePath: string | null
): Promise<AuthenticodeSignatureResult> {
  if (!exePath || !existsSync(exePath)) {
    return { signed: false, status: "Unavailable", signerSubject: null, thumbprint: null };
  }
  try {
    const st = statSync(exePath);
    const key = path.resolve(exePath).toLowerCase();
    const cached = signatureCache.get(key);
    if (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) {
      return cached.value;
    }

    if (process.platform !== "win32") {
      return { signed: false, status: "Unavailable", signerSubject: null, thumbprint: null };
    }

    const escaped = exePath.replace(/'/g, "''");
    const psCmd =
      `$sig = Get-AuthenticodeSignature -LiteralPath '${escaped}'; ` +
      `[PSCustomObject]@{ Status = [string]$sig.Status; Subject = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { $null }; Thumbprint = if ($sig.SignerCertificate) { $sig.SignerCertificate.Thumbprint } else { $null } } | ConvertTo-Json -Compress`;

    const { stdout } = await execFileAsync(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-Command", psCmd],
      { timeout: 6000, windowsHide: true }
    );
    const parsed = JSON.parse(stdout.trim()) as {
      Status?: string;
      Subject?: string | null;
      Thumbprint?: string | null;
    };
    const status = parsed.Status ?? "UnknownError";
    const result: AuthenticodeSignatureResult = {
      signed: status === "Valid",
      status,
      signerSubject: parsed.Subject ?? null,
      thumbprint: parsed.Thumbprint ?? null
    };
    signatureCache.set(key, { mtimeMs: st.mtimeMs, size: st.size, value: result });
    return result;
  } catch {
    return { signed: false, status: "UnknownError", signerSubject: null, thumbprint: null };
  }
}

function extractXmlTag(xml: string, tag: string): string | null {
  const m = xml.match(new RegExp(`<${tag}[^>]*>([^<]*)</${tag}>`, "i"));
  return m ? m[1].trim() : null;
}

function extractSysmonDataField(xml: string, name: string): string | null {
  const m = xml.match(new RegExp(`<Data\\s+Name=['"]${name}['"]>([\\s\\S]*?)</Data>`, "i"));
  return m
    ? m[1]
        .replace(/&amp;/g, "&")
        .replace(/&lt;/g, "<")
        .replace(/&gt;/g, ">")
        .replace(/&quot;/g, '"')
        .trim()
    : null;
}

function extractSha256FromSysmonHashes(hashesField: string | null): string | null {
  if (!hashesField) return null;
  const m = hashesField.match(/SHA256=([0-9A-Fa-f]{64})/);
  return m ? m[1].toLowerCase() : null;
}

/**
 * Parses Windows Sysmon Event ID 1 (ProcessCreate) and Event ID 5 (ProcessTerminate) XML blocks.
 * Captures short-lived processes reliably with EventRecordID bookmarking & ProcessGuid dedup.
 */
export function parseSysmonProcessXml(
  xmlText: string,
  deviceId: string
): Array<{ recordId: number; event: MonitoringEventEnvelope<ProcessEventPayload> }> {
  const results: Array<{ recordId: number; event: MonitoringEventEnvelope<ProcessEventPayload> }> = [];
  const eventBlocks = xmlText.match(/<Event\b[\s\S]*?<\/Event>/gi) ?? [];

  for (const block of eventBlocks) {
    const eventIdNum = Number(extractXmlTag(block, "EventID") ?? "0");
    if (eventIdNum !== 1 && eventIdNum !== 5) continue;

    const recordId = Number(extractXmlTag(block, "EventRecordID") ?? "0");
    const pid = Number(extractSysmonDataField(block, "ProcessId") ?? "0");
    const ppidRaw = extractSysmonDataField(block, "ParentProcessId");
    const image = extractSysmonDataField(block, "Image");
    const commandLine = extractSysmonDataField(block, "CommandLine");
    const processGuid = extractSysmonDataField(block, "ProcessGuid");
    const parentProcessGuid = extractSysmonDataField(block, "ParentProcessGuid");
    const hashes = extractSysmonDataField(block, "Hashes");
    const signedRaw = extractSysmonDataField(block, "Signed");
    const signatureRaw = extractSysmonDataField(block, "Signature");
    const utcTime = extractSysmonDataField(block, "UtcTime");

    const timestampUtc = utcTime
      ? new Date(utcTime.replace(" ", "T") + (utcTime.endsWith("Z") ? "" : "Z")).toISOString()
      : new Date().toISOString();

    const isStart = eventIdNum === 1;
    const payload: ProcessEventPayload = {
      pid,
      ppid: ppidRaw ? Number(ppidRaw) : null,
      processName: image ? path.basename(image) : "unknown",
      executablePath: image,
      commandLine,
      processGuid,
      parentProcessGuid,
      sha256: extractSha256FromSysmonHashes(hashes),
      signature: {
        signed: signedRaw?.toLowerCase() === "true",
        status: signedRaw?.toLowerCase() === "true" ? "Valid" : signedRaw ? "NotSigned" : "Unavailable",
        signerSubject: signatureRaw,
        thumbprint: null
      },
      telemetrySource: "sysmon",
      lifecycle: isStart ? "START" : "EXIT"
    };

    results.push({
      recordId,
      event: {
        event_id: randomUUID(),
        correlation_id: null,
        device_id: deviceId,
        source: "WINDOWS_AGENT",
        event_type: isStart ? "PROCESS_START" : "PROCESS_EXIT",
        timestamp_utc: timestampUtc,
        severity: isStart && !payload.signature.signed ? "LOW" : "INFO",
        payload
      }
    });
  }
  return results;
}

interface TrackedProcessRecord {
  pid: number;
  ppid: number | null;
  processName: string;
  executablePath: string | null;
  commandLine: string | null;
  processGuid: string;
  sha256: string | null;
  signature: AuthenticodeSignatureResult;
}

/**
 * Windows Process Monitor (Person 5 Area B):
 * - Primary source: Windows Sysmon Operational Event Log (Event IDs 1 & 5) when installed.
 * - Automatic zero-admin fallback: Live Windows CIM (Win32_Process) diffing + streaming SHA-256
 *   + PowerShell Get-AuthenticodeSignature verification.
 */
export class WindowsProcessMonitor {
  private readonly deviceId: string;
  private readonly onProcessEvent?: (ev: MonitoringEventEnvelope<ProcessEventPayload>) => void;
  private readonly activeProcesses = new Map<number, TrackedProcessRecord>();
  private readonly seenSysmonRecordIds = new Set<number>();
  private lastSysmonRecordId = 0;
  private timer: NodeJS.Timeout | null = null;
  private isPrimed = false;

  constructor(options: {
    deviceId: string;
    onProcessEvent?: (ev: MonitoringEventEnvelope<ProcessEventPayload>) => void;
  }) {
    this.deviceId = options.deviceId;
    this.onProcessEvent = options.onProcessEvent;
  }

  public getActiveProcessByPid(pid: number): TrackedProcessRecord | undefined {
    return this.activeProcesses.get(pid);
  }

  public async pollSysmonOnce(): Promise<Array<MonitoringEventEnvelope<ProcessEventPayload>>> {
    if (process.platform !== "win32") return [];
    try {
      const query = `*[System[(EventID=1 or EventID=5) and EventRecordID>${this.lastSysmonRecordId}]]`;
      const { stdout } = await execFileAsync(
        "wevtutil.exe",
        ["qe", "Microsoft-Windows-Sysmon/Operational", `/q:${query}`, "/f:xml", "/c:50"],
        { timeout: 5000, windowsHide: true }
      );
      if (!stdout.trim()) return [];
      const parsed = parseSysmonProcessXml(stdout, this.deviceId);
      const emitted: Array<MonitoringEventEnvelope<ProcessEventPayload>> = [];
      for (const item of parsed) {
        if (item.recordId > 0 && this.seenSysmonRecordIds.has(item.recordId)) continue;
        if (item.recordId > 0) {
          this.seenSysmonRecordIds.add(item.recordId);
          if (item.recordId > this.lastSysmonRecordId) this.lastSysmonRecordId = item.recordId;
        }
        emitted.push(item.event);
        this.onProcessEvent?.(item.event);
      }
      return emitted;
    } catch {
      return [];
    }
  }

  /**
   * Captures current Windows processes via CIM, diffs against previous snapshot,
   * and emits PROCESS_START / PROCESS_EXIT with SHA-256 & Authenticode signature verification.
   */
  public async pollWindowsCimOnce(options?: {
    emitInitialSnapshot?: boolean;
    verifySignatures?: boolean;
  }): Promise<Array<MonitoringEventEnvelope<ProcessEventPayload>>> {
    if (process.platform !== "win32") return [];

    const psCmd =
      "try { " +
      "Get-CimInstance Win32_Process -ErrorAction Stop | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine | ConvertTo-Json -Compress " +
      "} catch { " +
      "Get-Process | ForEach-Object { $p = $null; try { $p = $_.Path } catch {}; [PSCustomObject]@{ ProcessId=$_.Id; ParentProcessId=$null; Name=($_.ProcessName + '.exe'); ExecutablePath=$p; CommandLine=$null } } | ConvertTo-Json -Compress " +
      "}";
    const { stdout } = await execFileAsync(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-Command", psCmd],
      { timeout: 10000, maxBuffer: 16 * 1024 * 1024, windowsHide: true }
    );
    const trimmed = stdout.trim();
    if (!trimmed) return [];

    const raw = JSON.parse(trimmed) as
      | Array<{
          ProcessId: number;
          ParentProcessId: number;
          Name: string;
          ExecutablePath?: string | null;
          CommandLine?: string | null;
        }>
      | {
          ProcessId: number;
          ParentProcessId: number;
          Name: string;
          ExecutablePath?: string | null;
          CommandLine?: string | null;
        };
    const rows = Array.isArray(raw) ? raw : [raw];
    const currentPids = new Set<number>();
    const emitted: Array<MonitoringEventEnvelope<ProcessEventPayload>> = [];
    const nowIso = new Date().toISOString();
    const shouldEmitStarts = this.isPrimed || Boolean(options?.emitInitialSnapshot);

    for (const row of rows) {
      const pid = Number(row.ProcessId);
      if (!Number.isFinite(pid) || pid <= 0) continue;
      currentPids.add(pid);

      if (!this.activeProcesses.has(pid)) {
        const exePath = row.ExecutablePath ?? null;
        const sha256 = shouldEmitStarts && exePath ? await computeFileSha256Streaming(exePath) : null;
        const signature =
          shouldEmitStarts && options?.verifySignatures !== false && exePath
            ? await verifyAuthenticodeSignature(exePath)
            : { signed: false, status: "Unavailable", signerSubject: null, thumbprint: null };

        const rec: TrackedProcessRecord = {
          pid,
          ppid: Number.isFinite(Number(row.ParentProcessId)) ? Number(row.ParentProcessId) : null,
          processName: row.Name || (exePath ? path.basename(exePath) : "unknown"),
          executablePath: exePath,
          commandLine: row.CommandLine ?? null,
          processGuid: `win-cim-${pid}-${Date.now()}`,
          sha256,
          signature
        };
        this.activeProcesses.set(pid, rec);

        if (shouldEmitStarts) {
          const ev: MonitoringEventEnvelope<ProcessEventPayload> = {
            event_id: randomUUID(),
            correlation_id: null,
            device_id: this.deviceId,
            source: "WINDOWS_AGENT",
            event_type: "PROCESS_START",
            timestamp_utc: nowIso,
            severity: exePath && !signature.signed ? "LOW" : "INFO",
            payload: {
              pid: rec.pid,
              ppid: rec.ppid,
              processName: rec.processName,
              executablePath: rec.executablePath,
              commandLine: rec.commandLine,
              processGuid: rec.processGuid,
              parentProcessGuid: rec.ppid ? this.activeProcesses.get(rec.ppid)?.processGuid ?? null : null,
              sha256: rec.sha256,
              signature: rec.signature,
              telemetrySource: "windows_cim",
              lifecycle: "START"
            }
          };
          emitted.push(ev);
          this.onProcessEvent?.(ev);
        }
      }
    }

    // Detect terminated processes
    for (const [oldPid, oldRec] of Array.from(this.activeProcesses.entries())) {
      if (!currentPids.has(oldPid)) {
        this.activeProcesses.delete(oldPid);
        if (this.isPrimed) {
          const exitEv: MonitoringEventEnvelope<ProcessEventPayload> = {
            event_id: randomUUID(),
            correlation_id: null,
            device_id: this.deviceId,
            source: "WINDOWS_AGENT",
            event_type: "PROCESS_EXIT",
            timestamp_utc: nowIso,
            severity: "INFO",
            payload: {
              pid: oldRec.pid,
              ppid: oldRec.ppid,
              processName: oldRec.processName,
              executablePath: oldRec.executablePath,
              commandLine: oldRec.commandLine,
              processGuid: oldRec.processGuid,
              parentProcessGuid: null,
              sha256: oldRec.sha256,
              signature: oldRec.signature,
              telemetrySource: "windows_cim",
              lifecycle: "EXIT"
            }
          };
          emitted.push(exitEv);
          this.onProcessEvent?.(exitEv);
        }
      }
    }

    this.isPrimed = true;
    return emitted;
  }

  public start(intervalMs = 2000): void {
    if (this.timer) return;
    void this.pollWindowsCimOnce({ emitInitialSnapshot: false, verifySignatures: false });
    this.timer = setInterval(() => {
      void this.pollSysmonOnce().then((sysmonEvents) => {
        if (sysmonEvents.length === 0) {
          return this.pollWindowsCimOnce({ verifySignatures: true });
        }
        return sysmonEvents;
      });
    }, intervalMs);
    this.timer.unref();
  }

  public stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }
}

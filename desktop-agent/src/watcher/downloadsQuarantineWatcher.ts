import { randomBytes, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, rmSync, statSync, unlinkSync, watch, writeFileSync } from "node:fs";
import type { FSWatcher } from "node:fs";
import path from "node:path";
import {
  DesktopPinVault,
  decryptQuarantinePayload,
  encryptQuarantinePayload,
  sha256HexBuffer
} from "../crypto/deviceSecurity.ts";
import type { MonitoringEventEnvelope } from "../monitors/types.ts";

export interface HeldDesktopDownload {
  holdId: string;
  originalFilePath: string;
  fileName: string;
  extension: string;
  fileSizeBytes: number;
  createdAtIso: string;
  modifiedAtIso: string;
  zoneIdentifierHostUrl: string | null;
  executionState: "DOWNLOADED_ONLY";
  quarantineFilePath: string;
  sha256Hex: string;
  isEicar: boolean;
  whyDangerous: string;
  quarantineLatencyMs: number;
  state: "HELD" | "BLOCKED_DELETED" | "ALLOWED_RESTORED";
  remoteEventId?: string;
}

/** Reads Windows NTFS Mark-of-the-Web (:Zone.Identifier) HostUrl if present (domain sanitized). */
export function readZoneIdentifierHostDomain(filePath: string): string | null {
  if (process.platform !== "win32") return null;
  try {
    const adsContent = readFileSync(`${filePath}:Zone.Identifier`, "utf8");
    const match = adsContent.match(/^HostUrl=(.+)$/im);
    if (!match) return null;
    const parsed = new URL(match[1].trim());
    return `${parsed.protocol}//${parsed.hostname}`;
  } catch {
    return null;
  }
}

const WATCHED_EXTENSIONS = new Set([
  ".exe",
  ".msi",
  ".bat",
  ".cmd",
  ".ps1",
  ".vbs",
  ".scr",
  ".zip",
  ".apk",
  ".xapk",
  ".apks"
]);

const TEMP_INFLIGHT_EXTENSIONS = [".crdownload", ".part", ".tmp", ".opdownload"];

/**
 * Windows Downloads Folder Quarantine Watcher (Section 2, Section 4, Phase 6):
 * - Immediately moves newly downloaded executables/installers/archives/APKs (and EICAR test files)
 *   out of %USERPROFILE%\Downloads into AES-256-GCM encrypted private quarantine (< 1s).
 * - Blocked SHA-256 files are auto-deleted on every retry with grouped notifications.
 * - Supports BOTH remote Primary phone Ed25519-signed BLOCK/ALLOW_ONCE commands AND local offline
 *   decisions (1-tap Block, 4-digit PIN Allow-Once).
 */
export class DownloadsQuarantineWatcher {
  private readonly downloadsDir: string;
  private readonly quarantineDir: string;
  private readonly pinVault: DesktopPinVault;
  private readonly aesKey: Buffer;
  private readonly blockedSha256Retries = new Map<string, number>();
  private readonly heldById = new Map<string, HeldDesktopDownload>();
  private readonly singleRestoreExemptions = new Map<string, string>(); // resolvedPath -> sha256
  private readonly knownBadSha256 = new Map<string, string>();
  private fsWatcher: FSWatcher | null = null;
  private readonly pendingDebounceTimers = new Map<string, NodeJS.Timeout>();
  private readonly deviceId: string;

  public readonly onHoldCreated?: (record: HeldDesktopDownload) => Promise<string | undefined>;
  public readonly onGroupedRetryDeleted?: (fileName: string, sha256: string, count: number) => void;
  public readonly onFileTelemetryEvent?: (ev: MonitoringEventEnvelope) => void;

  constructor(options: {
    downloadsDir: string;
    quarantineDir: string;
    pinVault: DesktopPinVault;
    deviceId?: string;
    aesKey?: Buffer;
    onHoldCreated?: (record: HeldDesktopDownload) => Promise<string | undefined>;
    onGroupedRetryDeleted?: (fileName: string, sha256: string, count: number) => void;
    onFileTelemetryEvent?: (ev: MonitoringEventEnvelope) => void;
  }) {
    this.downloadsDir = options.downloadsDir;
    this.quarantineDir = options.quarantineDir;
    this.pinVault = options.pinVault;
    this.deviceId = options.deviceId ?? "win-laptop-local";
    this.aesKey = options.aesKey ?? randomBytes(32);
    this.onHoldCreated = options.onHoldCreated;
    this.onGroupedRetryDeleted = options.onGroupedRetryDeleted;
    this.onFileTelemetryEvent = options.onFileTelemetryEvent;
    mkdirSync(this.downloadsDir, { recursive: true });
    mkdirSync(this.quarantineDir, { recursive: true });
  }

  public addKnownBadHash(sha256: string, reason: string): void {
    this.knownBadSha256.set(sha256.toLowerCase(), reason);
  }

  public static isTargetDownload(fileName: string): boolean {
    const lower = fileName.toLowerCase();
    if (TEMP_INFLIGHT_EXTENSIONS.some((ext) => lower.endsWith(ext))) {
      return false;
    }
    if (lower === "eicar.com.txt") return true;
    const ext = path.extname(lower);
    return WATCHED_EXTENSIONS.has(ext);
  }

  public startWatching(): void {
    if (this.fsWatcher) return;
    this.fsWatcher = watch(this.downloadsDir, (_eventType, filename) => {
      if (!filename) return;
      const nameStr = filename.toString();
      const fullPath = path.join(this.downloadsDir, nameStr);
      if (!DownloadsQuarantineWatcher.isTargetDownload(nameStr)) return;

      // Debounce rapid Windows fs.watch events so browser finishes flushing file handle
      const existingTimer = this.pendingDebounceTimers.get(fullPath);
      if (existingTimer) clearTimeout(existingTimer);
      const timer = setTimeout(() => {
        this.pendingDebounceTimers.delete(fullPath);
        if (existsSync(fullPath)) {
          void this.inspectAndQuarantineFile(fullPath).catch(() => {
            // Gracefully ignore transient EBUSY/EACCES/ENOENT while external writer holds lock
          });
        }
      }, 250);
      timer.unref();
      this.pendingDebounceTimers.set(fullPath, timer);
    });
  }

  public stopWatching(): void {
    for (const timer of this.pendingDebounceTimers.values()) {
      clearTimeout(timer);
    }
    this.pendingDebounceTimers.clear();
    this.fsWatcher?.close();
    this.fsWatcher = null;
  }

  public async inspectAndQuarantineFile(filePath: string): Promise<HeldDesktopDownload | null> {
    if (!existsSync(filePath)) return null;
    const fileName = path.basename(filePath);
    if (!DownloadsQuarantineWatcher.isTargetDownload(fileName)) return null;

    const t0 = performance.now();
    const resolved = path.resolve(filePath);
    let st: ReturnType<typeof statSync>;
    try {
      st = statSync(resolved);
    } catch {
      return null;
    }
    // Guard against OOM or locking user backup archives (> 50 MB)
    if (st.size > 50 * 1024 * 1024) {
      return null;
    }
    const zoneIdentifierHostUrl = readZoneIdentifierHostDomain(resolved);
    let raw: Buffer;
    try {
      raw = readFileSync(resolved);
    } catch {
      // File is still locked (EBUSY/EACCES) by browser or Windows Explorer
      return null;
    }
    const sha256 = sha256HexBuffer(raw);

    // 0. Exemption if just restored ONCE via PIN or signed Primary ALLOW_ONCE
    const exemptSha = this.singleRestoreExemptions.get(resolved);
    if (exemptSha === sha256) {
      this.singleRestoreExemptions.delete(resolved);
      return null;
    }

    // 1. Previously blocked SHA-256 -> instant auto-delete + grouped notification
    if (this.blockedSha256Retries.has(sha256)) {
      rmSync(resolved, { force: true });
      const count = (this.blockedSha256Retries.get(sha256) ?? 0) + 1;
      this.blockedSha256Retries.set(sha256, count);
      this.onGroupedRetryDeleted?.(fileName, sha256, count);
      return null;
    }

    // 2. Move into AES-256-GCM encrypted private quarantine immediately
    const holdId = randomUUID();
    const qPath = path.join(this.quarantineDir, `${holdId}.qbin`);
    const encryptedBlob = encryptQuarantinePayload(raw, this.aesKey);
    writeFileSync(qPath, encryptedBlob);
    unlinkSync(resolved);

    const headAscii = raw.subarray(0, 128).toString("latin1");
    const isEicar = headAscii.includes("EICAR-STANDARD-ANTIVIRUS-TEST-FILE");
    const knownReason = this.knownBadSha256.get(sha256);

    const whyDangerous = isEicar
      ? "Standard EICAR antivirus test file detected."
      : knownReason
        ? knownReason
        : `Unverified executable or installer (${path.extname(fileName) || fileName}) downloaded from the web.`;

    const latencyMs = Math.round(performance.now() - t0);
    const record: HeldDesktopDownload = {
      holdId,
      originalFilePath: resolved,
      fileName,
      extension: path.extname(fileName).toLowerCase(),
      fileSizeBytes: st.size,
      createdAtIso: st.birthtime.toISOString(),
      modifiedAtIso: st.mtime.toISOString(),
      zoneIdentifierHostUrl,
      executionState: "DOWNLOADED_ONLY",
      quarantineFilePath: qPath,
      sha256Hex: sha256,
      isEicar,
      whyDangerous,
      quarantineLatencyMs: latencyMs,
      state: "HELD"
    };
    this.heldById.set(holdId, record);

    this.onFileTelemetryEvent?.({
      event_id: randomUUID(),
      correlation_id: null,
      device_id: this.deviceId,
      source: "WINDOWS_AGENT",
      event_type: "FILE_QUARANTINED",
      timestamp_utc: new Date().toISOString(),
      severity: isEicar ? "HIGH" : "MEDIUM",
      payload: {
        holdId: record.holdId,
        fileName: record.fileName,
        extension: record.extension,
        originalFilePath: record.originalFilePath,
        fileSizeBytes: record.fileSizeBytes,
        createdAtIso: record.createdAtIso,
        modifiedAtIso: record.modifiedAtIso,
        zoneIdentifierHostUrl: record.zoneIdentifierHostUrl,
        sha256Hex: record.sha256Hex,
        isEicar: record.isEicar,
        executionState: record.executionState,
        quarantineLatencyMs: record.quarantineLatencyMs
      }
    });

    if (this.onHoldCreated) {
      record.remoteEventId = await this.onHoldCreated(record);
    }
    return record;
  }

  /** One-tap local BLOCK (no PIN) */
  public blockForeverLocal(holdId: string): boolean {
    const rec = this.heldById.get(holdId);
    if (!rec) return false;
    rmSync(rec.quarantineFilePath, { force: true });
    rec.state = "BLOCKED_DELETED";
    this.blockedSha256Retries.set(rec.sha256Hex, 0);
    return true;
  }

  /** Local ALLOW ONCE (requires 4-digit PIN — works even when Primary phone is offline) */
  public allowOnceLocalWithPin(holdId: string, pin4: string): boolean {
    const rec = this.heldById.get(holdId);
    if (!rec || rec.state !== "HELD") return false;
    if (!this.pinVault.verify(pin4).verified) return false;
    this.restoreFromQuarantine(rec);
    return true;
  }

  /** Applies an Ed25519-verified remote command from the Primary phone */
  public applyVerifiedRemoteCommand(remoteEventId: string, action: "BLOCK" | "ALLOW_ONCE"): boolean {
    for (const rec of this.heldById.values()) {
      if (rec.remoteEventId === remoteEventId && rec.state === "HELD") {
        if (action === "BLOCK") {
          return this.blockForeverLocal(rec.holdId);
        }
        this.restoreFromQuarantine(rec);
        return true;
      }
    }
    return false;
  }

  private restoreFromQuarantine(rec: HeldDesktopDownload): void {
    const encrypted = readFileSync(rec.quarantineFilePath);
    const plain = decryptQuarantinePayload(encrypted, this.aesKey);
    this.singleRestoreExemptions.set(rec.originalFilePath, rec.sha256Hex);
    writeFileSync(rec.originalFilePath, plain);
    rmSync(rec.quarantineFilePath, { force: true });
    rec.state = "ALLOWED_RESTORED";
  }

  public getRetryDeletedCount(sha256: string): number {
    return this.blockedSha256Retries.get(sha256) ?? 0;
  }
}

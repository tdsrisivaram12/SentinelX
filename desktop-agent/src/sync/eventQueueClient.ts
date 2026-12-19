import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import type { MonitoringEventEnvelope } from "../monitors/types.ts";

export interface OfflineQueueOptions {
  backendBaseUrl: string;
  queueFilePath: string;
  accessTokenProvider?: () => string | null;
  maxBatchSize?: number;
  baseRetryMs?: number;
  maxRetryMs?: number;
}

/**
 * Persistent Offline Telemetry Queue with Exponential Retry Backoff & Duplicate Protection (Person 5 Area G):
 * - Persists queued MonitoringEventEnvelope records to disk (JSONL) so zero events are lost offline.
 * - Deduplicates by `event_id` both locally before enqueue and server-side on `/monitoring/events/batch`.
 * - Flushes automatically with exponential retry backoff when backend recovers.
 */
export class OfflineEventQueueClient {
  private readonly backendBaseUrl: string;
  private readonly queueFilePath: string;
  private readonly accessTokenProvider?: () => string | null;
  private readonly maxBatchSize: number;
  private readonly baseRetryMs: number;
  private readonly maxRetryMs: number;

  private queue: MonitoringEventEnvelope[] = [];
  private readonly seenEventIds = new Set<string>();
  private consecutiveFailures = 0;
  private retryTimer: NodeJS.Timeout | null = null;
  private flushing = false;

  constructor(options: OfflineQueueOptions) {
    this.backendBaseUrl = options.backendBaseUrl.replace(/\/$/, "");
    this.queueFilePath = options.queueFilePath;
    this.accessTokenProvider = options.accessTokenProvider;
    this.maxBatchSize = options.maxBatchSize ?? 100;
    this.baseRetryMs = options.baseRetryMs ?? 1000;
    this.maxRetryMs = options.maxRetryMs ?? 30_000;

    mkdirSync(path.dirname(this.queueFilePath), { recursive: true });
    this.loadFromDisk();
  }

  private loadFromDisk(): void {
    if (!existsSync(this.queueFilePath)) return;
    try {
      const lines = readFileSync(this.queueFilePath, "utf8")
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      for (const line of lines) {
        const parsed = JSON.parse(line) as MonitoringEventEnvelope;
        if (parsed.event_id && !this.seenEventIds.has(parsed.event_id)) {
          this.seenEventIds.add(parsed.event_id);
          this.queue.push(parsed);
        }
      }
    } catch {
      // Ignore corrupt partial line on startup
    }
  }

  private persistToDisk(): void {
    const content = this.queue.map((ev) => JSON.stringify(ev)).join("\n");
    writeFileSync(this.queueFilePath, content ? `${content}\n` : "", "utf8");
  }

  public getPendingCount(): number {
    return this.queue.length;
  }

  public enqueue(event: MonitoringEventEnvelope): boolean {
    if (!event.event_id || this.seenEventIds.has(event.event_id)) {
      return false;
    }
    this.seenEventIds.add(event.event_id);
    this.queue.push(event);
    this.persistToDisk();
    return true;
  }

  public async flushNow(): Promise<{
    ok: boolean;
    acceptedCount: number;
    duplicateCount: number;
    remainingCount: number;
  }> {
    if (this.flushing || this.queue.length === 0) {
      return { ok: true, acceptedCount: 0, duplicateCount: 0, remainingCount: this.queue.length };
    }
    this.flushing = true;
    try {
      const batch = this.queue.slice(0, this.maxBatchSize);
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      const token = this.accessTokenProvider?.();
      if (token) headers.Authorization = `Bearer ${token}`;

      const resp = await fetch(`${this.backendBaseUrl}/monitoring/events/batch`, {
        method: "POST",
        headers,
        body: JSON.stringify({ events: batch })
      });

      if (!resp.ok) {
        this.consecutiveFailures += 1;
        this.scheduleRetry();
        return { ok: false, acceptedCount: 0, duplicateCount: 0, remainingCount: this.queue.length };
      }

      const data = (await resp.json()) as {
        accepted_count?: number;
        duplicate_count?: number;
      };
      this.queue = this.queue.slice(batch.length);
      this.persistToDisk();
      this.consecutiveFailures = 0;

      return {
        ok: true,
        acceptedCount: data.accepted_count ?? batch.length,
        duplicateCount: data.duplicate_count ?? 0,
        remainingCount: this.queue.length
      };
    } catch {
      this.consecutiveFailures += 1;
      this.scheduleRetry();
      return { ok: false, acceptedCount: 0, duplicateCount: 0, remainingCount: this.queue.length };
    } finally {
      this.flushing = false;
    }
  }

  private scheduleRetry(): void {
    if (this.retryTimer) return;
    const delayMs = Math.min(this.maxRetryMs, this.baseRetryMs * Math.pow(2, this.consecutiveFailures - 1));
    this.retryTimer = setTimeout(() => {
      this.retryTimer = null;
      void this.flushNow();
    }, delayMs);
    this.retryTimer.unref();
  }

  public stop(): void {
    if (this.retryTimer) {
      clearTimeout(this.retryTimer);
      this.retryTimer = null;
    }
  }
}

import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import path from "node:path";
import { promisify } from "node:util";
import type { MonitoringEventEnvelope, NetworkEventPayload } from "./types.ts";

const execFileAsync = promisify(execFile);

const HONEST_NETWORK_NOTE =
  "Observed outbound network connection telemetry only — not confirmed data theft.";

function extractXmlTag(xml: string, tag: string): string | null {
  const m = xml.match(new RegExp(`<${tag}[^>]*>([^<]*)</${tag}>`, "i"));
  return m ? m[1].trim() : null;
}

function extractSysmonDataField(xml: string, name: string): string | null {
  const m = xml.match(new RegExp(`<Data\\s+Name=['"]${name}['"]>([\\s\\S]*?)</Data>`, "i"));
  return m ? m[1].trim() : null;
}

/**
 * Parses Sysmon Event ID 3 (NetworkConnect) and Event ID 22 (DnsQuery) XML blocks.
 */
export function parseSysmonNetworkXml(
  xmlText: string,
  deviceId: string
): Array<{ recordId: number; event: MonitoringEventEnvelope<NetworkEventPayload> }> {
  const results: Array<{ recordId: number; event: MonitoringEventEnvelope<NetworkEventPayload> }> = [];
  const blocks = xmlText.match(/<Event\b[\s\S]*?<\/Event>/gi) ?? [];

  for (const block of blocks) {
    const eventIdNum = Number(extractXmlTag(block, "EventID") ?? "0");
    if (eventIdNum !== 3 && eventIdNum !== 22) continue;

    const recordId = Number(extractXmlTag(block, "EventRecordID") ?? "0");
    const pid = Number(extractSysmonDataField(block, "ProcessId") ?? "0");
    const processGuid = extractSysmonDataField(block, "ProcessGuid");
    const image = extractSysmonDataField(block, "Image");
    const utcTime = extractSysmonDataField(block, "UtcTime");
    const timestampUtc = utcTime
      ? new Date(utcTime.replace(" ", "T") + (utcTime.endsWith("Z") ? "" : "Z")).toISOString()
      : new Date().toISOString();

    if (eventIdNum === 3) {
      const protocolRaw = (extractSysmonDataField(block, "Protocol") ?? "tcp").toLowerCase();
      const protocol: "tcp" | "udp" = protocolRaw === "udp" ? "udp" : "tcp";
      const destIp = extractSysmonDataField(block, "DestinationIp");
      const destPort = Number(extractSysmonDataField(block, "DestinationPort") ?? "0");
      const localIp = extractSysmonDataField(block, "SourceIp");
      const localPort = Number(extractSysmonDataField(block, "SourcePort") ?? "0");
      const destHost = extractSysmonDataField(block, "DestinationHostname");

      results.push({
        recordId,
        event: {
          event_id: randomUUID(),
          correlation_id: null,
          device_id: deviceId,
          source: "WINDOWS_AGENT",
          event_type: "NETWORK_CONNECT",
          timestamp_utc: timestampUtc,
          severity: "INFO",
          payload: {
            pid: pid || null,
            processName: image ? path.basename(image) : null,
            processGuid,
            protocol,
            localIp,
            localPort: localPort || null,
            destinationIp: destIp,
            destinationPort: destPort || null,
            domain: destHost && destHost !== "-" ? destHost.toLowerCase() : null,
            state: "Established",
            telemetrySource: "sysmon",
            observationNote: HONEST_NETWORK_NOTE
          }
        }
      });
    } else {
      const queryName = extractSysmonDataField(block, "QueryName");
      results.push({
        recordId,
        event: {
          event_id: randomUUID(),
          correlation_id: null,
          device_id: deviceId,
          source: "WINDOWS_AGENT",
          event_type: "DNS_QUERY",
          timestamp_utc: timestampUtc,
          severity: "INFO",
          payload: {
            pid: pid || null,
            processName: image ? path.basename(image) : null,
            processGuid,
            protocol: "dns",
            localIp: null,
            localPort: null,
            destinationIp: null,
            destinationPort: 53,
            domain: queryName ? queryName.toLowerCase().replace(/\.$/, "") : null,
            state: "Queried",
            telemetrySource: "sysmon",
            observationNote: HONEST_NETWORK_NOTE
          }
        }
      });
    }
  }
  return results;
}

/**
 * Windows Network Monitor (Person 5 Area C):
 * - Primary: Sysmon Event IDs 3 (NetworkConnect) & 22 (DnsQuery) when installed.
 * - Zero-admin live fallback: Windows Get-NetTCPConnection + Get-DnsClientCache mapped to OwningProcess PID.
 * - Deduplicates active sockets by (pid, protocol, localPort, destinationIp, destinationPort).
 */
export class WindowsNetworkMonitor {
  private readonly deviceId: string;
  private readonly resolveProcessName?: (pid: number) => string | null;
  private readonly onNetworkEvent?: (ev: MonitoringEventEnvelope<NetworkEventPayload>) => void;
  private readonly seenSocketKeys = new Set<string>();
  private readonly seenSysmonRecordIds = new Set<number>();
  private lastSysmonRecordId = 0;
  private timer: NodeJS.Timeout | null = null;

  constructor(options: {
    deviceId: string;
    resolveProcessName?: (pid: number) => string | null;
    onNetworkEvent?: (ev: MonitoringEventEnvelope<NetworkEventPayload>) => void;
  }) {
    this.deviceId = options.deviceId;
    this.resolveProcessName = options.resolveProcessName;
    this.onNetworkEvent = options.onNetworkEvent;
  }

  public async pollSysmonNetworkOnce(): Promise<Array<MonitoringEventEnvelope<NetworkEventPayload>>> {
    if (process.platform !== "win32") return [];
    try {
      const query = `*[System[(EventID=3 or EventID=22) and EventRecordID>${this.lastSysmonRecordId}]]`;
      const { stdout } = await execFileAsync(
        "wevtutil.exe",
        ["qe", "Microsoft-Windows-Sysmon/Operational", `/q:${query}`, "/f:xml", "/c:50"],
        { timeout: 5000, windowsHide: true }
      );
      if (!stdout.trim()) return [];
      const parsed = parseSysmonNetworkXml(stdout, this.deviceId);
      const emitted: Array<MonitoringEventEnvelope<NetworkEventPayload>> = [];
      for (const item of parsed) {
        if (item.recordId > 0 && this.seenSysmonRecordIds.has(item.recordId)) continue;
        if (item.recordId > 0) {
          this.seenSysmonRecordIds.add(item.recordId);
          if (item.recordId > this.lastSysmonRecordId) this.lastSysmonRecordId = item.recordId;
        }
        emitted.push(item.event);
        this.onNetworkEvent?.(item.event);
      }
      return emitted;
    } catch {
      return [];
    }
  }

  public async pollWindowsTcpOnce(options?: {
    filterPid?: number;
    includeLoopback?: boolean;
  }): Promise<Array<MonitoringEventEnvelope<NetworkEventPayload>>> {
    if (process.platform !== "win32") return [];

    const psCmd =
      "$dnsMap = @{}; " +
      "try { Get-DnsClientCache -ErrorAction SilentlyContinue | ForEach-Object { if ($_.Data -and $_.Entry) { $dnsMap[$_.Data] = $_.Entry } } } catch {}; " +
      "$conns = Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $_.State -in @('Established','SynSent','TimeWait','CloseWait') -and $_.RemotePort -gt 0 }; " +
      "$out = foreach ($c in $conns) { [PSCustomObject]@{ LocalAddress=$c.LocalAddress; LocalPort=$c.LocalPort; RemoteAddress=$c.RemoteAddress; RemotePort=$c.RemotePort; State=[string]$c.State; OwningProcess=$c.OwningProcess; Domain=$dnsMap[$c.RemoteAddress] } }; " +
      "$out | ConvertTo-Json -Compress";

    let rows: Array<{
      LocalAddress: string;
      LocalPort: number;
      RemoteAddress: string;
      RemotePort: number;
      State: string;
      OwningProcess: number;
      Domain?: string | null;
    }> = [];

    try {
      const { stdout } = await execFileAsync(
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-Command", psCmd],
        { timeout: 10000, maxBuffer: 16 * 1024 * 1024, windowsHide: true }
      );
      const trimmed = stdout.trim();
      if (trimmed) {
        const parsed = JSON.parse(trimmed);
        rows = Array.isArray(parsed) ? parsed : [parsed];
      }
    } catch {
      rows = [];
    }

    // Automatic fallback to native netstat.exe -ano -p tcp when WMI/CIM NetTCPIP is restricted
    if (rows.length === 0) {
      try {
        const { stdout: nsOut } = await execFileAsync("netstat.exe", ["-ano", "-p", "tcp"], {
          timeout: 6000,
          maxBuffer: 8 * 1024 * 1024,
          windowsHide: true
        });
        for (const line of nsOut.split(/\r?\n/)) {
          const m = line.trim().match(/^TCP\s+(\S+):(\d+)\s+(\S+):(\d+)\s+(\S+)\s+(\d+)$/i);
          if (!m) continue;
          const remotePort = Number(m[4]);
          if (remotePort <= 0) continue;
          rows.push({
            LocalAddress: m[1].replace(/^\[|\]$/g, ""),
            LocalPort: Number(m[2]),
            RemoteAddress: m[3].replace(/^\[|\]$/g, ""),
            RemotePort: remotePort,
            State: m[5],
            OwningProcess: Number(m[6]),
            Domain: null
          });
        }
      } catch {
        // Ignore if netstat unavailable
      }
    }

    if (rows.length === 0) return [];
    const emitted: Array<MonitoringEventEnvelope<NetworkEventPayload>> = [];
    const nowIso = new Date().toISOString();

    for (const row of rows) {
      const pid = Number(row.OwningProcess);
      if (options?.filterPid !== undefined && pid !== options.filterPid) continue;
      if (
        !options?.includeLoopback &&
        (row.RemoteAddress === "127.0.0.1" || row.RemoteAddress === "::1" || row.RemoteAddress === "0.0.0.0")
      ) {
        continue;
      }

      const socketKey = `${pid}|tcp|${row.LocalPort}|${row.RemoteAddress}|${row.RemotePort}`;
      if (this.seenSocketKeys.has(socketKey)) continue;
      this.seenSocketKeys.add(socketKey);

      const ev: MonitoringEventEnvelope<NetworkEventPayload> = {
        event_id: randomUUID(),
        correlation_id: null,
        device_id: this.deviceId,
        source: "WINDOWS_AGENT",
        event_type: "NETWORK_CONNECT",
        timestamp_utc: nowIso,
        severity: "INFO",
        payload: {
          pid: Number.isFinite(pid) ? pid : null,
          processName: Number.isFinite(pid) ? this.resolveProcessName?.(pid) ?? null : null,
          processGuid: null,
          protocol: "tcp",
          localIp: row.LocalAddress,
          localPort: Number(row.LocalPort),
          destinationIp: row.RemoteAddress,
          destinationPort: Number(row.RemotePort),
          domain: row.Domain ? row.Domain.toLowerCase() : null,
          state: row.State,
          telemetrySource: "windows_netstack",
          observationNote: HONEST_NETWORK_NOTE
        }
      };
      emitted.push(ev);
      this.onNetworkEvent?.(ev);
    }

    return emitted;
  }

  public async pollWindowsUdpOnce(options?: {
    filterPid?: number;
  }): Promise<Array<MonitoringEventEnvelope<NetworkEventPayload>>> {
    if (process.platform !== "win32") return [];

    let rows: Array<{ LocalAddress: string; LocalPort: number; OwningProcess: number }> = [];
    const psCmd =
      "Get-NetUDPEndpoint -ErrorAction Stop | Select-Object LocalAddress,LocalPort,OwningProcess | ConvertTo-Json -Compress";
    try {
      const { stdout } = await execFileAsync(
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-Command", psCmd],
        { timeout: 8000, maxBuffer: 8 * 1024 * 1024, windowsHide: true }
      );
      const trimmed = stdout.trim();
      if (trimmed) {
        const parsed = JSON.parse(trimmed);
        rows = Array.isArray(parsed) ? parsed : [parsed];
      }
    } catch {
      rows = [];
    }

    if (rows.length === 0) {
      try {
        const { stdout: nsOut } = await execFileAsync("netstat.exe", ["-ano", "-p", "udp"], {
          timeout: 6000,
          maxBuffer: 8 * 1024 * 1024,
          windowsHide: true
        });
        for (const line of nsOut.split(/\r?\n/)) {
          const m = line.trim().match(/^UDP\s+(\S+):(\d+)\s+\*:\*\s+(\d+)$/i);
          if (!m) continue;
          rows.push({
            LocalAddress: m[1].replace(/^\[|\]$/g, ""),
            LocalPort: Number(m[2]),
            OwningProcess: Number(m[3])
          });
        }
      } catch {
        // Ignore
      }
    }

    const emitted: Array<MonitoringEventEnvelope<NetworkEventPayload>> = [];
    const nowIso = new Date().toISOString();
    for (const row of rows) {
      const pid = Number(row.OwningProcess);
      if (options?.filterPid !== undefined && pid !== options.filterPid) continue;
      const socketKey = `${pid}|udp|${row.LocalPort}|*|0`;
      if (this.seenSocketKeys.has(socketKey)) continue;
      this.seenSocketKeys.add(socketKey);

      const ev: MonitoringEventEnvelope<NetworkEventPayload> = {
        event_id: randomUUID(),
        correlation_id: null,
        device_id: this.deviceId,
        source: "WINDOWS_AGENT",
        event_type: "NETWORK_CONNECT",
        timestamp_utc: nowIso,
        severity: "INFO",
        payload: {
          pid: Number.isFinite(pid) ? pid : null,
          processName: Number.isFinite(pid) ? this.resolveProcessName?.(pid) ?? null : null,
          processGuid: null,
          protocol: "udp",
          localIp: row.LocalAddress,
          localPort: Number(row.LocalPort),
          destinationIp: null,
          destinationPort: null,
          domain: null,
          state: "Bound",
          telemetrySource: "windows_netstack",
          observationNote: HONEST_NETWORK_NOTE
        }
      };
      emitted.push(ev);
      this.onNetworkEvent?.(ev);
    }
    return emitted;
  }

  public start(intervalMs = 3000): void {
    if (this.timer) return;
    this.timer = setInterval(() => {
      void this.pollSysmonNetworkOnce().then(async (sysmonEvs) => {
        if (sysmonEvs.length === 0) {
          await this.pollWindowsTcpOnce({ includeLoopback: false });
          await this.pollWindowsUdpOnce();
        }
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

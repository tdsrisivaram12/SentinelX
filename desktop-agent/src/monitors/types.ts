/**
 * Canonical Person 5 Monitoring Agent event contract matching docs/API_CONTRACT.md
 * and shared/schemas/monitoring_events.schema.json.
 */

export type MonitoringSource = "BROWSER_EXTENSION" | "WINDOWS_AGENT" | "ANDROID_AGENT";

export type MonitoringSeverity = "INFO" | "LOW" | "MEDIUM" | "HIGH";

export type MonitoringEventType =
  | "BROWSER_CLICK"
  | "BROWSER_NAV"
  | "BROWSER_REDIRECT"
  | "BROWSER_PROTOCOL_LAUNCH"
  | "BROWSER_DOWNLOAD"
  | "FILE_CREATED"
  | "FILE_QUARANTINED"
  | "PROCESS_START"
  | "PROCESS_EXIT"
  | "NETWORK_CONNECT"
  | "DNS_QUERY"
  | "ANDROID_APK_DOWNLOAD"
  | "ANDROID_PKG_INSTALL"
  | "ANDROID_PKG_UPDATE"
  | "ANDROID_PRIVILEGED_SERVICE";

export interface MonitoringEventEnvelope<TPayload extends Record<string, unknown> = Record<string, unknown>> {
  event_id: string;
  correlation_id: string | null;
  device_id: string;
  source: MonitoringSource;
  event_type: MonitoringEventType;
  timestamp_utc: string;
  severity: MonitoringSeverity;
  payload: TPayload;
}

export interface AuthenticodeSignatureResult {
  signed: boolean;
  status: string; // Valid | NotSigned | HashMismatch | UnknownError | Unavailable
  signerSubject: string | null;
  thumbprint: string | null;
}

export interface ProcessEventPayload extends Record<string, unknown> {
  pid: number;
  ppid: number | null;
  processName: string;
  executablePath: string | null;
  commandLine: string | null;
  processGuid: string | null;
  parentProcessGuid: string | null;
  sha256: string | null;
  signature: AuthenticodeSignatureResult;
  telemetrySource: "sysmon" | "windows_cim";
  lifecycle: "START" | "EXIT";
}

export interface NetworkEventPayload extends Record<string, unknown> {
  pid: number | null;
  processName: string | null;
  processGuid: string | null;
  protocol: "tcp" | "udp" | "dns";
  localIp: string | null;
  localPort: number | null;
  destinationIp: string | null;
  destinationPort: number | null;
  domain: string | null;
  state: string | null;
  telemetrySource: "sysmon" | "windows_netstack";
  observationNote: string;
}

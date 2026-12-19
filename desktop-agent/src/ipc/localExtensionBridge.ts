import http from "node:http";
import type { MonitoringEventEnvelope } from "../monitors/types.ts";

export interface BrowserIpcServerOptions {
  host?: string;
  port?: number;
  ipcToken?: string;
  onBrowserEvent: (ev: MonitoringEventEnvelope) => void;
}

/**
 * Authenticated local HTTP IPC bridge (127.0.0.1:17420) connecting the Chrome/Edge MV3 Extension
 * to the Windows Monitoring Agent & EventCorrelator (docs/API_CONTRACT.md Section 4).
 */
export class LocalExtensionIpcBridge {
  public readonly host: string;
  public readonly port: number;
  public readonly ipcToken: string;
  private readonly onBrowserEvent: (ev: MonitoringEventEnvelope) => void;
  private server: http.Server | null = null;

  constructor(options: BrowserIpcServerOptions) {
    this.host = options.host ?? "127.0.0.1";
    this.port = options.port ?? 17420;
    this.ipcToken = options.ipcToken ?? "sentinelx-local-ipc-v2";
    this.onBrowserEvent = options.onBrowserEvent;
  }

  public async start(): Promise<number> {
    if (this.server) {
      const addr = this.server.address();
      return typeof addr === "object" && addr ? addr.port : this.port;
    }

    this.server = http.createServer(async (req, res) => {
      const origin = req.headers.origin ?? "*";
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
      res.setHeader("Access-Control-Allow-Headers", "Content-Type,X-SentinelX-IPC-Token");

      if (req.method === "OPTIONS") {
        res.writeHead(204);
        res.end();
        return;
      }

      const url = new URL(req.url ?? "/", `http://${this.host}:${this.port}`);
      if (req.method === "GET" && url.pathname === "/ipc/health") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "ok", bridge: "sentinelx-desktop-ipc" }));
        return;
      }

      if (req.method === "POST" && url.pathname === "/ipc/browser-event") {
        const provided = String(req.headers["x-sentinelx-ipc-token"] ?? "");
        if (provided !== this.ipcToken) {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ detail: "Invalid IPC token" }));
          return;
        }

        const chunks: Buffer[] = [];
        for await (const c of req) chunks.push(c as Buffer);
        try {
          const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8")) as MonitoringEventEnvelope;
          if (!parsed.event_id || !parsed.event_type || !parsed.device_id) {
            res.writeHead(422, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ detail: "Missing required MonitoringEventEnvelope fields" }));
            return;
          }
          this.onBrowserEvent(parsed);
          res.writeHead(202, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ accepted: true, event_id: parsed.event_id }));
        } catch {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ detail: "Invalid JSON payload" }));
        }
        return;
      }

      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ detail: "Not found" }));
    });

    return await new Promise<number>((resolve, reject) => {
      this.server!.once("error", reject);
      this.server!.listen(this.port, this.host, () => {
        const addr = this.server!.address();
        resolve(typeof addr === "object" && addr ? addr.port : this.port);
      });
    });
  }

  public async stop(): Promise<void> {
    if (!this.server) return;
    await new Promise<void>((resolve) => this.server!.close(() => resolve()));
    this.server = null;
  }
}

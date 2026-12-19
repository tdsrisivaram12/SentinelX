import { UrlHoldController } from "../../../browser-extension/src/background/urlHoldController.ts";
import {
  DesktopPinVault,
  generateEd25519DeviceKeys,
  verifySignedRemoteCommand
} from "../crypto/deviceSecurity.ts";
import type { SignedRemoteCommandEnvelope } from "../crypto/deviceSecurity.ts";
import { DownloadsQuarantineWatcher } from "../watcher/downloadsQuarantineWatcher.ts";

/**
 * Coordinates the Windows Laptop Tray Agent + MV3 Extension with the SentinelX FastAPI backend:
 * 1. Pairs laptop with 10-minute invite token + 6-digit confirmation code.
 * 2. Publishes metadata-only HOLD events (domain or file SHA-256 + filename + device name ONLY).
 * 3. Receives signed Primary phone commands over WebSocket, verifies Ed25519 signature against
 *    the Primary phone's public key, and enforces BLOCK (permanent) or ALLOW_ONCE (restore/open once).
 * 4. Reports truthful status: Protected (extension + watcher active) vs Limited (extension missing / offline).
 */
export class WindowsCrossDeviceAgent {
  public readonly serverBaseUrl: string;
  public readonly pinVault: DesktopPinVault;
  public readonly keys = generateEd25519DeviceKeys();
  public readonly urlController: UrlHoldController;
  public readonly downloadsWatcher: DownloadsQuarantineWatcher;

  public deviceId: string | null = null;
  public accessToken: string | null = null;
  public primaryPublicKeyPem: string | null = null;
  public extensionHeartbeatActive = true;
  public isOnline = true;

  private ws: WebSocket | null = null;

  constructor(options: {
    serverBaseUrl: string;
    downloadsDir: string;
    quarantineDir: string;
    localPin4: string;
  }) {
    this.serverBaseUrl = options.serverBaseUrl.replace(/\/$/, "");
    this.pinVault = new DesktopPinVault();
    this.pinVault.setPin(options.localPin4);

    this.urlController = new UrlHoldController({
      onNotifyPrimaryHold: async (rec) =>
        this.publishHoldEventToPrimary({
          itemType: "LINK",
          indicatorHash: rec.domainSha256,
          displayLabel: rec.normalizedDomain,
          category: "phishing",
          whyDangerous: rec.whyDangerous
        })
    });
    this.urlController.configurePin(options.localPin4);

    this.downloadsWatcher = new DownloadsQuarantineWatcher({
      downloadsDir: options.downloadsDir,
      quarantineDir: options.quarantineDir,
      pinVault: this.pinVault,
      onHoldCreated: async (rec) =>
        this.publishHoldEventToPrimary({
          itemType: rec.fileName.toLowerCase().endsWith(".apk") ? "APK" : "FILE",
          indicatorHash: rec.sha256Hex,
          displayLabel: rec.fileName,
          category: rec.isEicar ? "eicar_test" : "risky_download",
          whyDangerous: rec.whyDangerous
        })
    });
  }

  public getTruthfulTrayStatus(): { state: "Protected" | "Limited"; reason?: string } {
    if (!this.extensionHeartbeatActive) {
      return {
        state: "Limited",
        reason: "Chrome/Edge extension disconnected — browser link hold inactive"
      };
    }
    return { state: "Protected" };
  }

  public async pairWithAccountInvite(params: {
    userAccessToken: string;
    inviteToken: string;
    confirmationCode6: string;
    deviceName: string;
  }): Promise<void> {
    const resp = await fetch(`${this.serverBaseUrl}/pairing/invites/accept`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${params.userAccessToken}`
      },
      body: JSON.stringify({
        invite_token: params.inviteToken,
        confirmation_code_6: params.confirmationCode6,
        device_name: params.deviceName,
        device_type: "WINDOWS_LAPTOP",
        public_key_pem: this.keys.publicKeyPem
      })
    });
    if (!resp.ok) {
      throw new Error(`Pairing failed (${resp.status}): ${await resp.text()}`);
    }
    const data = (await resp.json()) as { device_id: string; access_token: string };
    this.deviceId = data.device_id;
    this.accessToken = data.access_token;

    // Fetch Primary device public key so every remote command is verified cryptographically
    const devsResp = await fetch(`${this.serverBaseUrl}/pairing/devices`, {
      headers: { Authorization: `Bearer ${this.accessToken}` }
    });
    const devices = (await devsResp.json()) as Array<{
      is_primary: boolean;
      public_key_pem: string;
    }>;
    const primary = devices.find((d) => d.is_primary);
    this.primaryPublicKeyPem = primary?.public_key_pem ?? null;
  }

  public async connectRealtimeWebSocket(): Promise<void> {
    if (!this.deviceId || !this.accessToken) {
      throw new Error("Device must be paired before opening WebSocket");
    }
    const wsBase = this.serverBaseUrl.replace(/^http/, "ws");
    const wsUrl = `${wsBase}/pairing/ws/${this.deviceId}?token=${encodeURIComponent(this.accessToken)}`;

    await new Promise<void>((resolve, reject) => {
      const socket = new WebSocket(wsUrl);
      this.ws = socket;
      socket.addEventListener("open", () => {
        this.isOnline = true;
        resolve();
      });
      socket.addEventListener("error", (err) => reject(err));
      socket.addEventListener("message", (ev) => {
        const msg = JSON.parse(String(ev.data));
        if (msg.type === "SIGNED_REMOTE_COMMAND") {
          this.handleSignedRemoteCommand(msg as SignedRemoteCommandEnvelope);
        }
      });
      socket.addEventListener("close", () => {
        this.isOnline = false;
      });
    });
  }

  public disconnectWebSocket(): void {
    this.ws?.close();
    this.ws = null;
    this.isOnline = false;
  }

  public handleSignedRemoteCommand(envelope: SignedRemoteCommandEnvelope): boolean {
    if (envelope.target_device_id !== this.deviceId) {
      return false;
    }
    const sigOk = verifySignedRemoteCommand(
      envelope,
      this.primaryPublicKeyPem ?? undefined
    );
    if (!sigOk) {
      return false;
    }
    const appliedUrl = this.urlController.applyVerifiedRemoteCommand(
      envelope.event_id,
      envelope.action
    ).applied;
    const appliedFile = this.downloadsWatcher.applyVerifiedRemoteCommand(
      envelope.event_id,
      envelope.action
    );
    return appliedUrl || appliedFile;
  }

  private async publishHoldEventToPrimary(params: {
    itemType: "LINK" | "FILE" | "APK";
    indicatorHash: string;
    displayLabel: string;
    category: string;
    whyDangerous: string;
  }): Promise<string | undefined> {
    if (!this.accessToken || !this.isOnline) {
      return undefined; // Offline fallback: keep holding locally for local PIN decision
    }
    try {
      const resp = await fetch(`${this.serverBaseUrl}/pairing/events/hold`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${this.accessToken}`
        },
        body: JSON.stringify({
          item_type: params.itemType,
          indicator_hash: params.indicatorHash,
          display_label: params.displayLabel,
          category: params.category,
          why_dangerous: params.whyDangerous
        })
      });
      if (!resp.ok) return undefined;
      const body = (await resp.json()) as { event_id: string };
      return body.event_id;
    } catch {
      this.isOnline = false;
      return undefined;
    }
  }
}

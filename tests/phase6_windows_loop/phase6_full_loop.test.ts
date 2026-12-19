import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import http from "node:http";
import type { Duplex } from "node:stream";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { UrlHoldController } from "../../browser-extension/src/background/urlHoldController.ts";
import {
  buildCanonicalCommandBytes,
  generateEd25519DeviceKeys,
  sha256HexBuffer,
  signDeviceChallengeOrCommand
} from "../../desktop-agent/src/crypto/deviceSecurity.ts";
import { buildTrayMenuTemplate } from "../../desktop-agent/src/main/electronTrayMain.ts";
import { WindowsCrossDeviceAgent } from "../../desktop-agent/src/sync/windowsTrayCoordinator.ts";

/** Minimal RFC-6455 WebSocket frame helpers for zero-dependency in-sandbox TCP WebSocket testing */
function encodeWsTextFrame(jsonText: string): Buffer {
  const payload = Buffer.from(jsonText, "utf8");
  if (payload.length < 126) {
    return Buffer.concat([Buffer.from([0x81, payload.length]), payload]);
  }
  const header = Buffer.alloc(4);
  header[0] = 0x81;
  header[1] = 126;
  header.writeUInt16BE(payload.length, 2);
  return Buffer.concat([header, payload]);
}

test("Phase 6.1 — Chrome/Edge Manifest V3 contract & truthful Tray status", () => {
  const manifest = JSON.parse(
    readFileSync(path.resolve("browser-extension", "manifest.json"), "utf8")
  );
  assert.equal(manifest.manifest_version, 3);
  assert.ok(manifest.permissions.includes("declarativeNetRequest"));
  assert.ok(manifest.permissions.includes("webNavigation"));

  const tmp = mkdtempSync(path.join(os.tmpdir(), "sx-p6-status-"));
  try {
    const agent = new WindowsCrossDeviceAgent({
      serverBaseUrl: "http://127.0.0.1:9999",
      downloadsDir: path.join(tmp, "Downloads"),
      quarantineDir: path.join(tmp, "Quarantine"),
      localPin4: "4829"
    });
    assert.equal(agent.getTruthfulTrayStatus().state, "Protected");
    agent.extensionHeartbeatActive = false;
    assert.equal(agent.getTruthfulTrayStatus().state, "Limited");
    const menuTe = buildTrayMenuTemplate(agent, "te");
    assert.ok(menuTe[0].label.includes("Limited"));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Phase 6.2 — Full Windows Cross-Device Loop (Laptop Hold -> Phone Popup -> Ed25519 Signed Block/Allow -> Laptop Obeys) + Offline PIN Fallback", async () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "sx-p6-loop-"));
  const downloadsDir = path.join(tmp, "Downloads");
  const quarantineDir = path.join(tmp, "Quarantine");

  // Simulated Primary Android Phone Ed25519 keys & alert inbox
  const primaryPhoneKeys = generateEd25519DeviceKeys();
  const primaryPhoneId = "phone-primary-001";
  const primaryPhonePopups: Array<{
    event_id: string;
    item_type: string;
    display_label: string;
    headline: string;
  }> = [];

  let pairedLaptopId = "";
  const wsClients = new Map<string, Duplex>();

  // Local HTTP + RFC-6455 WebSocket server representing the SentinelX backend relay
  const server = http.createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const bodyText = Buffer.concat(chunks).toString("utf8");
    const url = new URL(req.url ?? "/", "http://127.0.0.1");

    if (req.method === "POST" && url.pathname === "/pairing/invites/accept") {
      const payload = JSON.parse(bodyText);
      if (payload.confirmation_code_6 !== "614920") {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ detail: "6-digit confirmation code mismatch" }));
        return;
      }
      pairedLaptopId = "laptop-win-002";
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          device_id: pairedLaptopId,
          device_name: payload.device_name,
          is_primary: false,
          access_token: "laptop-jwt-token",
          refresh_token: "laptop-refresh-token"
        })
      );
      return;
    }

    if (req.method === "GET" && url.pathname === "/pairing/devices") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify([
          {
            device_id: primaryPhoneId,
            name: "Karthik Primary Phone",
            device_type: "ANDROID_PHONE",
            is_primary: true,
            status: "PROTECTED",
            public_key_pem: primaryPhoneKeys.publicKeyPem
          }
        ])
      );
      return;
    }

    if (req.method === "POST" && url.pathname === "/pairing/events/hold") {
      const payload = JSON.parse(bodyText);
      // Enforce Section 9 privacy rule: never accept full URLs with paths/queries
      if (payload.display_label.includes("://") || payload.display_label.includes("?")) {
        res.writeHead(422);
        res.end();
        return;
      }
      const eventId = randomUUID();
      const verb = payload.item_type === "LINK" ? "open" : "download";
      primaryPhonePopups.push({
        event_id: eventId,
        item_type: payload.item_type,
        display_label: payload.display_label,
        headline: `Your Karthik Windows Laptop is trying to ${verb} ${payload.display_label}. Held.`
      });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ event_id: eventId, state: "HELD" }));
      return;
    }

    res.writeHead(404);
    res.end();
  });

  server.on("upgrade", (req, socket) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const devId = url.pathname.split("/").pop() ?? "";
    const key = req.headers["sec-websocket-key"];
    const accept = createHash("sha1")
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");
    socket.write(
      [
        "HTTP/1.1 101 Switching Protocols",
        "Upgrade: websocket",
        "Connection: Upgrade",
        `Sec-WebSocket-Accept: ${accept}`,
        "",
        ""
      ].join("\r\n")
    );
    wsClients.set(devId, socket);
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const agent = new WindowsCrossDeviceAgent({
      serverBaseUrl: baseUrl,
      downloadsDir,
      quarantineDir,
      localPin4: "4829"
    });

    // Load known bad domain into extension's local threat cache
    agent.urlController.loadThreatCache([
      {
        indicatorHash: UrlHoldController.sha256Hex("evil-phish-login.test"),
        trustTier: "KNOWN_BAD",
        category: "phishing",
        whyDangerous: "Known phishing site reported by 42 users"
      }
    ]);

    // 1. Pair Windows Laptop with Primary Phone's 6-digit invite code
    await agent.pairWithAccountInvite({
      userAccessToken: "user-session-jwt",
      inviteToken: "valid-10m-single-use-invite-token",
      confirmationCode6: "614920",
      deviceName: "Karthik Windows Laptop"
    });
    await agent.connectRealtimeWebSocket();

    // 2. LOOP A — Browser opens flagged URL -> Held on interstitial -> Phone popup -> Phone taps BLOCK -> Laptop blocks forever
    const nav1 = await agent.urlController.evaluateNavigation(
      "https://evil-phish-login.test/signin?otp=887766&user=secret"
    );
    assert.equal(nav1.action, "REDIRECT_TO_HOLD_INTERSTITIAL");
    assert.equal(primaryPhonePopups.length, 1);
    assert.equal(
      primaryPhonePopups[0].headline,
      "Your Karthik Windows Laptop is trying to open evil-phish-login.test. Held."
    );

    // Forged command signed by an attacker key MUST be rejected by Laptop!
    const attackerKeys = generateEd25519DeviceKeys();
    const ts1 = new Date().toISOString();
    const forgedSig = signDeviceChallengeOrCommand(
      attackerKeys.privateKeyPem,
      buildCanonicalCommandBytes({
        eventId: primaryPhonePopups[0].event_id,
        targetDeviceId: pairedLaptopId,
        action: "ALLOW_ONCE",
        signerDeviceId: primaryPhoneId,
        issuedAtIso: ts1
      })
    );
    assert.equal(
      agent.handleSignedRemoteCommand({
        event_id: primaryPhonePopups[0].event_id,
        target_device_id: pairedLaptopId,
        action: "ALLOW_ONCE",
        indicator_hash: UrlHoldController.sha256Hex("evil-phish-login.test"),
        display_label: "evil-phish-login.test",
        signer_device_id: primaryPhoneId,
        signer_public_key_pem: attackerKeys.publicKeyPem,
        issued_at_iso: ts1,
        signature_b64: forgedSig
      }),
      false,
      "Laptop must reject command signed by untrusted Ed25519 key"
    );

    // Genuine BLOCK signed by Primary Phone delivered over live WebSocket
    const validBlockSig = signDeviceChallengeOrCommand(
      primaryPhoneKeys.privateKeyPem,
      buildCanonicalCommandBytes({
        eventId: primaryPhonePopups[0].event_id,
        targetDeviceId: pairedLaptopId,
        action: "BLOCK",
        signerDeviceId: primaryPhoneId,
        issuedAtIso: ts1
      })
    );
    wsClients.get(pairedLaptopId)!.write(
      encodeWsTextFrame(
        JSON.stringify({
          type: "SIGNED_REMOTE_COMMAND",
          event_id: primaryPhonePopups[0].event_id,
          target_device_id: pairedLaptopId,
          action: "BLOCK",
          indicator_hash: UrlHoldController.sha256Hex("evil-phish-login.test"),
          display_label: "evil-phish-login.test",
          signer_device_id: primaryPhoneId,
          signer_public_key_pem: primaryPhoneKeys.publicKeyPem,
          issued_at_iso: ts1,
          signature_b64: validBlockSig
        })
      )
    );
    await new Promise((r) => setTimeout(r, 60));

    // Repeated navigations in Chrome/Edge are now permanently blocked!
    for (let i = 0; i < 3; i++) {
      const retry = await agent.urlController.evaluateNavigation("https://evil-phish-login.test/");
      assert.equal(retry.action, "BLOCKED_FOREVER");
    }
    assert.equal(agent.urlController.getRetryBlockedCount("evil-phish-login.test"), 3);

    // 3. LOOP B — Windows Downloads folder catches dummy_risky.apk (<1s) -> Phone popup -> Phone taps ALLOW (PIN) -> Restored once
    const fixtureApk = path.resolve("shared", "fixtures", "dummy_risky.apk");
    const expectedSha = sha256HexBuffer(readFileSync(fixtureApk));
    const dlApkPath = path.join(downloadsDir, "dummy_risky.apk");
    copyFileSync(fixtureApk, dlApkPath);

    const heldFile = await agent.downloadsWatcher.inspectAndQuarantineFile(dlApkPath);
    assert.ok(heldFile);
    assert.ok(heldFile.quarantineLatencyMs < 1000, `Expected <1000ms, got ${heldFile.quarantineLatencyMs}ms`);
    assert.equal(existsSync(dlApkPath), false, "Original removed from Windows Downloads immediately");
    assert.equal(existsSync(heldFile.quarantineFilePath), true, "AES-256-GCM quarantine file created");

    assert.equal(primaryPhonePopups.length, 2);
    assert.equal(
      primaryPhonePopups[1].headline,
      "Your Karthik Windows Laptop is trying to download dummy_risky.apk. Held."
    );

    // Primary Phone verifies PIN and sends Ed25519-signed ALLOW_ONCE over WebSocket
    const ts2 = new Date().toISOString();
    const validAllowSig = signDeviceChallengeOrCommand(
      primaryPhoneKeys.privateKeyPem,
      buildCanonicalCommandBytes({
        eventId: primaryPhonePopups[1].event_id,
        targetDeviceId: pairedLaptopId,
        action: "ALLOW_ONCE",
        signerDeviceId: primaryPhoneId,
        issuedAtIso: ts2
      })
    );
    wsClients.get(pairedLaptopId)!.write(
      encodeWsTextFrame(
        JSON.stringify({
          type: "SIGNED_REMOTE_COMMAND",
          event_id: primaryPhonePopups[1].event_id,
          target_device_id: pairedLaptopId,
          action: "ALLOW_ONCE",
          indicator_hash: expectedSha,
          display_label: "dummy_risky.apk",
          signer_device_id: primaryPhoneId,
          signer_public_key_pem: primaryPhoneKeys.publicKeyPem,
          issued_at_iso: ts2,
          signature_b64: validAllowSig
        })
      )
    );
    await new Promise((r) => setTimeout(r, 60));

    assert.equal(existsSync(dlApkPath), true, "File restored to Windows Downloads after signed ALLOW_ONCE");
    assert.equal(sha256HexBuffer(readFileSync(dlApkPath)), expectedSha, "Restored SHA-256 matches byte-for-byte");

    // 4. LOOP C — Offline Primary Fallback with EICAR test file (local PIN required for Allow; local 1-tap Block auto-deletes retries)
    agent.disconnectWebSocket();
    const fixtureEicar = path.resolve("shared", "fixtures", "eicar.com.txt");
    const eicarSha = sha256HexBuffer(readFileSync(fixtureEicar));
    const dlEicar = path.join(downloadsDir, "eicar.com.txt");
    copyFileSync(fixtureEicar, dlEicar);

    const heldEicar = await agent.downloadsWatcher.inspectAndQuarantineFile(dlEicar);
    assert.ok(heldEicar && heldEicar.isEicar);
    assert.equal(agent.downloadsWatcher.allowOnceLocalWithPin(heldEicar.holdId, "0000"), false);
    assert.equal(existsSync(dlEicar), false);

    // Local 1-tap Block shreds EICAR and auto-deletes any re-download
    assert.equal(agent.downloadsWatcher.blockForeverLocal(heldEicar.holdId), true);
    const retryEicar = path.join(downloadsDir, "eicar.com.txt");
    copyFileSync(fixtureEicar, retryEicar);
    const retryResult = await agent.downloadsWatcher.inspectAndQuarantineFile(retryEicar);
    assert.equal(retryResult, null, "Blocked EICAR SHA-256 auto-deleted immediately on retry");
    assert.equal(existsSync(retryEicar), false);
    assert.equal(agent.downloadsWatcher.getRetryDeletedCount(eicarSha), 1);
  } finally {
    for (const sock of wsClients.values()) sock.destroy();
    server.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

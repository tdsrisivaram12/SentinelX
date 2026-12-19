import { copyFileSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { UrlHoldController } from "../../browser-extension/src/background/urlHoldController.ts";
import {
  DesktopPinVault,
  buildCanonicalCommandBytes,
  generateEd25519DeviceKeys,
  sha256HexBuffer,
  signDeviceChallengeOrCommand,
  verifySignedRemoteCommand
} from "../../desktop-agent/src/crypto/deviceSecurity.ts";
import { DownloadsQuarantineWatcher } from "../../desktop-agent/src/watcher/downloadsQuarantineWatcher.ts";

async function runPhase6Demo(): Promise<void> {
  console.log("=== SentinelX v2 — Phase 6 Windows MV3 Extension + Tray Agent Full-Loop Demo ===");
  const tmp = mkdtempSync(path.join(os.tmpdir(), "sx-demo6-"));
  const downloads = path.join(tmp, "Downloads");
  const quarantine = path.join(tmp, "Quarantine");

  try {
    const primaryPhoneKeys = generateEd25519DeviceKeys();
    const pinVault = new DesktopPinVault();
    pinVault.setPin("4829");

    const ext = new UrlHoldController({
      onNotifyPrimaryHold: async (rec) => {
        console.log(
          `\n[1] Chrome/Edge MV3 Extension HELD '${rec.normalizedDomain}' -> Interstitial opened.`
        );
        console.log(
          `    -> Primary Phone Popup: "Your Windows Laptop is trying to open ${rec.normalizedDomain}. Held."`
        );
        return "evt-link-101";
      }
    });
    ext.configurePin("4829");

    await ext.evaluateNavigation("https://steal-otp-bank-verify.test/login?secret=ignored");

    const ts = new Date().toISOString();
    const sig = signDeviceChallengeOrCommand(
      primaryPhoneKeys.privateKeyPem,
      buildCanonicalCommandBytes({
        eventId: "evt-link-101",
        targetDeviceId: "win-laptop-01",
        action: "BLOCK",
        signerDeviceId: "phone-primary-01",
        issuedAtIso: ts
      })
    );
    const verified = verifySignedRemoteCommand(
      {
        event_id: "evt-link-101",
        target_device_id: "win-laptop-01",
        action: "BLOCK",
        indicator_hash: UrlHoldController.sha256Hex("steal-otp-bank-verify.test"),
        display_label: "steal-otp-bank-verify.test",
        signer_device_id: "phone-primary-01",
        signer_public_key_pem: primaryPhoneKeys.publicKeyPem,
        issued_at_iso: ts,
        signature_b64: sig
      },
      primaryPhoneKeys.publicKeyPem
    );
    ext.applyVerifiedRemoteCommand("evt-link-101", "BLOCK");
    const retry = await ext.evaluateNavigation("https://steal-otp-bank-verify.test/");
    console.log(
      `[2] Primary Phone tapped BLOCK -> Ed25519 Verified=${verified} -> Laptop retry result: ${retry.action}`
    );

    const watcher = new DownloadsQuarantineWatcher({
      downloadsDir: downloads,
      quarantineDir: quarantine,
      pinVault
    });
    const eicarSrc = path.resolve("shared", "fixtures", "eicar.com.txt");
    const eicarDest = path.join(downloads, "eicar.com.txt");
    copyFileSync(eicarSrc, eicarDest);

    const heldFile = await watcher.inspectAndQuarantineFile(eicarDest);
    console.log(
      `\n[3] Windows Tray Agent caught '${heldFile?.fileName}' in ${heldFile?.quarantineLatencyMs} ms (AES-256-GCM quarantined).`
    );
    watcher.blockForeverLocal(heldFile!.holdId);
    copyFileSync(eicarSrc, eicarDest);
    await watcher.inspectAndQuarantineFile(eicarDest);
    console.log(
      `[4] Blocked EICAR re-downloaded -> Auto-deleted immediately! Retry count=${watcher.getRetryDeletedCount(
        sha256HexBuffer(readFileSync(eicarSrc))
      )}`
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
  console.log("\n=== Phase 6 Demo Complete ===");
}

void runPhase6Demo();

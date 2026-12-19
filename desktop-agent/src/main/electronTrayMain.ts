import os from "node:os";
import path from "node:path";
import { TRANSLATIONS } from "../../../browser-extension/src/i18n/messages.ts";
import type { SupportedLocale } from "../../../browser-extension/src/i18n/messages.ts";
import { WindowsCrossDeviceAgent } from "../sync/windowsTrayCoordinator.ts";

/**
 * Windows Electron Tray Entrypoint (Sections 2, 6, 7):
 * - Calm system tray menu mirroring Android Home states (Protected / Limited + reason / Panic / Off).
 * - Watches %USERPROFILE%\Downloads for dangerous installers/archives/APKs.
 * - Quitting or turning protection Off requires the 4-digit PIN.
 */
export function buildTrayMenuTemplate(
  agent: WindowsCrossDeviceAgent,
  locale: SupportedLocale = "en"
): Array<{ label: string; enabled?: boolean }> {
  const t = TRANSLATIONS[locale];
  const truthful = agent.getTruthfulTrayStatus();
  const statusLine =
    truthful.state === "Protected"
      ? `${t.appName}: ${t.statusProtected}`
      : `${t.appName}: ${t.statusLimited} (${truthful.reason})`;

  return [
    { label: statusLine, enabled: false },
    { label: t.honestDesktopLimit, enabled: false },
    { label: "Panic: Hold all new links & downloads" },
    { label: "Pause / Quit (Requires 4-digit PIN)" }
  ];
}

export function createDefaultWindowsAgent(
  serverBaseUrl = "https://127.0.0.1:8443",
  localPin4 = "4829"
): WindowsCrossDeviceAgent {
  const home = os.homedir();
  const downloadsDir = path.join(home, "Downloads");
  const localAppData = process.env.LOCALAPPDATA ?? path.join(home, "AppData", "Local");
  const quarantineDir = path.join(localAppData, "SentinelX", "Quarantine");

  return new WindowsCrossDeviceAgent({
    serverBaseUrl,
    downloadsDir,
    quarantineDir,
    localPin4
  });
}

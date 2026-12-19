import {
  checkBackendHealth,
  createPersistedBrowserController,
  fetchPairedDevices,
  generatePairingInvite,
  loadBackendSession,
  loadSavedLocale,
  lookupDomainViaKAnonymity,
  registerOrLoginBrowserDevice,
  saveLocale,
  syncSignedThreatBundle
} from "../background/backendClient.ts";
import type { SignedBundleIndicator } from "../background/backendClient.ts";
import { UrlHoldController } from "../background/urlHoldController.ts";
import { TRANSLATIONS } from "../i18n/messages.ts";
import type { SupportedLocale } from "../i18n/messages.ts";

function getEl<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing element #${id}`);
  return el as T;
}

async function initShieldConsole(): Promise<void> {
  const baseOrigin = window.location.origin;
  const { controller, persist } = createPersistedBrowserController(baseOrigin);

  const langSelect = getEl<HTMLSelectElement>("popup-lang-select");
  const btnSyncBundle = getEl<HTMLButtonElement>("btn-sync-bundle");
  const statusDot = getEl<HTMLElement>("status-dot");
  const shieldStatusEl = getEl<HTMLElement>("shield-status");
  const shieldNoteEl = getEl<HTMLElement>("shield-note");
  const btnPanic = getEl<HTMLButtonElement>("btn-panic");
  const panicPinDrawer = getEl<HTMLElement>("panic-pin-drawer");
  const panicPinInput = getEl<HTMLInputElement>("panic-pin-input");
  const btnConfirmExitPanic = getEl<HTMLButtonElement>("btn-confirm-exit-panic");
  const panicPinError = getEl<HTMLElement>("panic-pin-error");
  const pillBackend = getEl<HTMLElement>("pill-backend");
  const pillBundle = getEl<HTMLElement>("pill-bundle");
  const pillCache = getEl<HTMLElement>("pill-cache");
  const pillAccount = getEl<HTMLElement>("pill-account");
  const honestLimitText = getEl<HTMLElement>("honest-limit-text");

  const inspectUrlInput = getEl<HTMLInputElement>("inspect-url-input");
  const btnInspectUrl = getEl<HTMLButtonElement>("btn-inspect-url");
  const inspectResultBox = getEl<HTMLElement>("inspect-result-box");

  const authEmail = getEl<HTMLInputElement>("auth-email");
  const authPassword = getEl<HTMLInputElement>("auth-password");
  const authDeviceName = getEl<HTMLInputElement>("auth-device-name");
  const btnConnectAccount = getEl<HTMLButtonElement>("btn-connect-account");
  const btnCreateInvite = getEl<HTMLButtonElement>("btn-create-invite");
  const authStatusBox = getEl<HTMLElement>("auth-status-box");
  const inviteOutputBox = getEl<HTMLElement>("invite-output-box");
  const pairedDevicesList = getEl<HTMLUListElement>("paired-devices-list");

  const newPinInput = getEl<HTMLInputElement>("new-pin-input");
  const btnUpdatePin = getEl<HTMLButtonElement>("btn-update-pin");
  const trustDomainInput = getEl<HTMLInputElement>("trust-domain-input");
  const trustPinInput = getEl<HTMLInputElement>("trust-pin-input");
  const btnAddTrusted = getEl<HTMLButtonElement>("btn-add-trusted");
  const pinStatusBox = getEl<HTMLElement>("pin-status-box");
  const trustedDomainsList = getEl<HTMLUListElement>("trusted-domains-list");

  const localActivityList = getEl<HTMLUListElement>("local-activity-list");
  const sharedBundleList = getEl<HTMLUListElement>("shared-bundle-list");
  const btnTestLiveIpc = getEl<HTMLButtonElement>("btn-test-live-ipc");
  const btnRefreshMonitoring = getEl<HTMLButtonElement>("btn-refresh-monitoring");
  const pillMonIpc = getEl<HTMLElement>("pill-mon-ipc");
  const pillMonEvents = getEl<HTMLElement>("pill-mon-events");
  const pillMonChains = getEl<HTMLElement>("pill-mon-chains");
  const pillMonDevices = getEl<HTMLElement>("pill-mon-devices");
  const ipcLiveStatus = getEl<HTMLElement>("ipc-live-status");
  const monitoringChainsList = getEl<HTMLUListElement>("monitoring-chains-list");

  let currentLocale: SupportedLocale = loadSavedLocale();
  langSelect.value = currentLocale;
  let backendOnline = false;
  let backendVersion = "2.0.0";
  let latestBundleIndicators: SignedBundleIndicator[] = [];

  const savedSess = loadBackendSession();
  if (savedSess.email) authEmail.value = savedSess.email;
  if (savedSess.deviceName) authDeviceName.value = savedSess.deviceName;

  function renderStatusAndLists(): void {
    const t = TRANSLATIONS[currentLocale];
    const sess = loadBackendSession();
    document.documentElement.lang = currentLocale;
    honestLimitText.textContent = t.honestDesktopLimit;

    if (controller.isPanicHoldActive) {
      shieldStatusEl.textContent = t.statusPanic;
      shieldStatusEl.className = "status state-panic";
      statusDot.style.background = "var(--danger)";
      shieldNoteEl.textContent =
        "Fail-closed Panic Hold is active: every new website navigation is held until you decide.";
      btnPanic.textContent = "Exit Panic Hold (Requires 4-digit PIN)";
      btnPanic.className = "";
    } else if (!backendOnline) {
      shieldStatusEl.textContent = t.statusLimited;
      shieldStatusEl.className = "status state-limited";
      statusDot.style.background = "var(--warn)";
      shieldNoteEl.textContent = t.staleOfflineNotice;
      btnPanic.textContent = "Panic: Hold all new links";
      btnPanic.className = "btn-danger";
      panicPinDrawer.hidden = true;
    } else {
      shieldStatusEl.textContent = t.statusProtected;
      shieldStatusEl.className = "status state-protected";
      statusDot.style.background = "var(--primary)";
      shieldNoteEl.textContent =
        "Browser link hold, Ed25519 signed Shared Threat DB & k-anonymity lookup active.";
      btnPanic.textContent = "Panic: Hold all new links";
      btnPanic.className = "btn-danger";
      panicPinDrawer.hidden = true;
    }

    pillBackend.textContent = backendOnline
      ? `FastAPI Backend: Online (v${backendVersion})`
      : "FastAPI Backend: Offline";
    pillBundle.textContent =
      sess.lastBundleVersion !== null
        ? `Ed25519 Bundle: v${sess.lastBundleVersion} (${sess.lastBundleVerified ? "Verified" : "Unverified"})`
        : "Ed25519 Bundle: Not synced";
    pillCache.textContent = `Cached Domain Hashes: ${controller.getThreatCacheSize()}`;
    pillAccount.textContent = sess.deviceId
      ? `Paired: ${sess.deviceName} (${sess.isPrimaryDevice ? "Primary" : "Secondary"})`
      : "Device: Unpaired (Local Hold Active)";

    // Render Trusted Domains
    const trusted = controller.listTrustedDomains();
    trustedDomainsList.innerHTML = "";
    if (trusted.length === 0) {
      const li = document.createElement("li");
      li.textContent = "No permanent trusted exceptions configured.";
      trustedDomainsList.appendChild(li);
    } else {
      for (const dom of trusted) {
        const li = document.createElement("li");
        li.innerHTML = `<span>${dom}</span><span class="mono">PIN-Trusted</span>`;
        trustedDomainsList.appendChild(li);
      }
    }

    // Render Local Blocked & Held Activity
    localActivityList.innerHTML = "";
    const blocked = controller.listBlockedDomains();
    const heldRecords = controller.listHeldRecords().slice(0, 8);
    if (blocked.length === 0 && heldRecords.length === 0) {
      const li = document.createElement("li");
      li.textContent = "No held or blocked links yet. Inspect a test URL above to see SentinelX Hold in action.";
      localActivityList.appendChild(li);
    } else {
      for (const b of blocked) {
        const li = document.createElement("li");
        li.innerHTML = `<span><strong>${b.domain}</strong></span><span class="mono">BLOCKED FOREVER (retries: ${b.retryCount})</span>`;
        localActivityList.appendChild(li);
      }
      for (const rec of heldRecords) {
        if (rec.state === "BLOCKED") continue;
        const li = document.createElement("li");
        const linkHtml =
          rec.state === "HELD"
            ? `<a href="../interstitial/hold.html?holdId=${encodeURIComponent(rec.holdId)}">Open Hold Screen</a>`
            : `<span class="mono">${rec.state}</span>`;
        li.innerHTML = `<span>${rec.normalizedDomain} <span class="mono">(${rec.tier})</span></span>${linkHtml}`;
        localActivityList.appendChild(li);
      }
    }

    // Render Shared Bundle Indicators
    sharedBundleList.innerHTML = "";
    if (latestBundleIndicators.length === 0) {
      const li = document.createElement("li");
      li.textContent = "Shared Threat DB bundle has 0 reported indicators so far. Block a held link while signed in to publish an indicator.";
      sharedBundleList.appendChild(li);
    } else {
      for (const ind of latestBundleIndicators.slice(0, 10)) {
        const li = document.createElement("li");
        li.innerHTML = `<span class="mono">${ind.indicator_type} · prefix:${ind.hash_prefix}…</span><span class="mono">${ind.trust_tier} (blocks: ${ind.independent_block_count})</span>`;
        sharedBundleList.appendChild(li);
      }
    }
  }

  async function refreshPairedDevices(): Promise<void> {
    const devices = await fetchPairedDevices();
    pairedDevicesList.innerHTML = "";
    for (const d of devices) {
      const li = document.createElement("li");
      li.innerHTML = `<span><strong>${d.name}</strong> <span class="mono">(${d.device_type})</span></span><span class="mono">${d.is_primary ? "PRIMARY · " : ""}${d.status}</span>`;
      pairedDevicesList.appendChild(li);
    }
  }

  async function refreshMonitoringTelemetry(): Promise<void> {
    const sess = loadBackendSession();
    try {
      const ipcHealth = await fetch("http://127.0.0.1:17420/ipc/health");
      pillMonIpc.textContent = ipcHealth.ok
        ? "Windows Agent IPC: Online (127.0.0.1:17420)"
        : "Windows Agent IPC: Offline";
    } catch {
      pillMonIpc.textContent = "Windows Agent IPC: Offline";
    }
    try {
      const [sumResp, chainsResp] = await Promise.all([
        fetch(`${sess.backendUrl}/monitoring/summary`),
        fetch(`${sess.backendUrl}/monitoring/chains?limit=10`)
      ]);
      if (!sumResp.ok || !chainsResp.ok) return;

      const summary = (await sumResp.json()) as {
        total_events: number;
        total_correlated_chains: number;
        active_devices: string[];
      };
      const chainsData = (await chainsResp.json()) as {
        chains: Array<{
          correlation_id: string;
          device_id: string;
          event_count: number;
          stages: string[];
          last_event_at_utc: string;
        }>;
      };

      pillMonEvents.textContent = `Monitoring Events: ${summary.total_events}`;
      pillMonChains.textContent = `Correlated Chains: ${summary.total_correlated_chains}`;
      pillMonDevices.textContent = `Active Agents: ${summary.active_devices.length}`;

      monitoringChainsList.innerHTML = "";
      if (chainsData.chains.length === 0) {
        const li = document.createElement("li");
        li.textContent = "No correlated monitoring chains recorded yet.";
        monitoringChainsList.appendChild(li);
      } else {
        for (const ch of chainsData.chains) {
          const li = document.createElement("li");
          li.innerHTML = `<span><strong>${ch.device_id}</strong> · <span class="mono">${ch.stages.join(" -> ")}</span></span><span class="mono">${ch.event_count} events (${ch.correlation_id.slice(0, 14)}…)</span>`;
          monitoringChainsList.appendChild(li);
        }
      }
    } catch {
      // Offline fail-safe
    }
  }

  async function refreshBackendAndBundle(): Promise<void> {
    const health = await checkBackendHealth();
    backendOnline = health.online;
    if (health.version) backendVersion = health.version;
    if (backendOnline) {
      const sync = await syncSignedThreatBundle(controller, persist);
      latestBundleIndicators = sync.indicators;
      await refreshPairedDevices();
      await refreshMonitoringTelemetry();
    } else {
      controller.isOfflineCacheStale = true;
      persist();
    }
    renderStatusAndLists();
  }

  langSelect.addEventListener("change", () => {
    const val = langSelect.value;
    if (val === "en" || val === "te" || val === "hi") {
      currentLocale = val;
      saveLocale(val);
      renderStatusAndLists();
    }
  });

  btnSyncBundle.addEventListener("click", () => {
    void refreshBackendAndBundle();
  });

  btnRefreshMonitoring.addEventListener("click", () => {
    void refreshMonitoringTelemetry();
  });

  btnTestLiveIpc.addEventListener("click", async () => {
    ipcLiveStatus.hidden = false;
    ipcLiveStatus.textContent =
      "Sending live BROWSER_CLICK -> BROWSER_REDIRECT -> BROWSER_PROTOCOL_LAUNCH -> BROWSER_DOWNLOAD to Windows Agent IPC (127.0.0.1:17420)…";
    const tabId = Math.floor(100 + Math.random() * 899);
    const now = Date.now();
    const events = [
      {
        event_id: crypto.randomUUID(),
        correlation_id: null,
        device_id: "win-browser-live",
        source: "BROWSER_EXTENSION",
        event_type: "BROWSER_CLICK",
        timestamp_utc: new Date(now).toISOString(),
        severity: "INFO",
        payload: { tabId, sourceDomain: "sentinelx-console.local", domain: "click-promo.test" }
      },
      {
        event_id: crypto.randomUUID(),
        correlation_id: null,
        device_id: "win-browser-live",
        source: "BROWSER_EXTENSION",
        event_type: "BROWSER_REDIRECT",
        timestamp_utc: new Date(now + 150).toISOString(),
        severity: "LOW",
        payload: { tabId, fromDomain: "click-promo.test", domain: "evil-phish-login.test" }
      },
      {
        event_id: crypto.randomUUID(),
        correlation_id: null,
        device_id: "win-browser-live",
        source: "BROWSER_EXTENSION",
        event_type: "BROWSER_PROTOCOL_LAUNCH",
        timestamp_utc: new Date(now + 300).toISOString(),
        severity: "MEDIUM",
        payload: { tabId, protocol: "ms-msdt:", domain: "evil-phish-login.test" }
      },
      {
        event_id: crypto.randomUUID(),
        correlation_id: null,
        device_id: "win-browser-live",
        source: "BROWSER_EXTENSION",
        event_type: "BROWSER_DOWNLOAD",
        timestamp_utc: new Date(now + 450).toISOString(),
        severity: "LOW",
        payload: {
          tabId,
          sourceDomain: "evil-phish-login.test",
          fileName: "live_browser_test.msi",
          extension: ".msi"
        }
      }
    ];

    try {
      for (const ev of events) {
        const resp = await fetch("http://127.0.0.1:17420/ipc/browser-event", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-SentinelX-IPC-Token": "sentinelx-local-ipc-v2"
          },
          body: JSON.stringify(ev)
        });
        if (!resp.ok) throw new Error(`IPC returned ${resp.status}`);
      }
      await new Promise((r) => setTimeout(r, 400));
      await refreshMonitoringTelemetry();
      ipcLiveStatus.textContent =
        "Live browser telemetry chain (Click -> Redirect -> Protocol Launch -> Download) correlated by Windows Agent IPC (127.0.0.1:17420) and synced to FastAPI /monitoring/chains!";
    } catch (err) {
      ipcLiveStatus.textContent = `IPC error: ${err instanceof Error ? err.message : "Windows Agent IPC unreachable"}`;
    }
  });

  btnPanic.addEventListener("click", () => {
    if (!controller.isPanicHoldActive) {
      controller.isPanicHoldActive = true;
      persist();
      renderStatusAndLists();
    } else {
      panicPinDrawer.hidden = false;
      panicPinError.textContent = "";
      panicPinInput.value = "";
      panicPinInput.focus();
    }
  });

  btnConfirmExitPanic.addEventListener("click", () => {
    const check = controller.verifyPin(panicPinInput.value.trim());
    persist();
    if (!check.ok) {
      panicPinError.textContent = check.lockedOut
        ? "Locked out for 5 minutes after 5 wrong PIN attempts."
        : `Wrong PIN (${check.remainingAttempts} tries left).`;
      panicPinInput.value = "";
      return;
    }
    controller.isPanicHoldActive = false;
    persist();
    panicPinDrawer.hidden = true;
    renderStatusAndLists();
  });

  async function inspectAndRouteUrl(rawUrl: string): Promise<void> {
    const trimmed = rawUrl.trim();
    if (!trimmed) return;

    let normalized = "";
    try {
      normalized = UrlHoldController.normalizeDomainOnly(trimmed);
    } catch {
      inspectResultBox.hidden = false;
      inspectResultBox.textContent = "Please enter a valid domain or URL (for example, https://evil-phish-login.test).";
      return;
    }

    const kAnon = await lookupDomainViaKAnonymity(trimmed, controller, persist);
    const decision = await controller.evaluateNavigation(trimmed);
    persist();
    renderStatusAndLists();

    if (decision.action === "REDIRECT_TO_HOLD_INTERSTITIAL" && decision.holdRecord) {
      window.location.href = `../interstitial/hold.html?holdId=${encodeURIComponent(decision.holdRecord.holdId)}`;
      return;
    }
    if (decision.action === "BLOCKED_FOREVER") {
      window.location.href = `../interstitial/hold.html?blocked=${encodeURIComponent(normalized)}`;
      return;
    }

    // Truthful allow output (Section 3: Unknown is never called "Safe")
    inspectResultBox.hidden = false;
    inspectResultBox.textContent = `Decision: ALLOW_NAVIGATION for '${normalized}' (k-anonymity 6-hex prefix '${kAnon.prefix}' checked; no known threat indicator matched. Note: SentinelX never labels unknown websites "Safe").`;
  }

  btnInspectUrl.addEventListener("click", () => {
    void inspectAndRouteUrl(inspectUrlInput.value);
  });

  inspectUrlInput.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      void inspectAndRouteUrl(inspectUrlInput.value);
    }
  });

  document.querySelectorAll<HTMLButtonElement>(".preset-url").forEach((chip) => {
    chip.addEventListener("click", () => {
      const targetUrl = chip.dataset.url ?? "";
      inspectUrlInput.value = targetUrl;
      void inspectAndRouteUrl(targetUrl);
    });
  });

  btnConnectAccount.addEventListener("click", async () => {
    authStatusBox.hidden = false;
    authStatusBox.textContent = "Generating WebCrypto Ed25519 device keypair and authenticating with FastAPI…";
    const res = await registerOrLoginBrowserDevice({
      email: authEmail.value,
      password: authPassword.value,
      deviceName: authDeviceName.value
    });
    if (!res.ok || !res.session) {
      authStatusBox.textContent = `Authentication error: ${res.error ?? "Failed"}`;
      return;
    }
    authStatusBox.textContent = `Connected as ${res.session.email} · Device '${res.session.deviceName}' registered (${
      res.session.isPrimaryDevice ? "Primary device" : "Secondary paired device"
    }).`;
    await refreshBackendAndBundle();
  });

  btnCreateInvite.addEventListener("click", async () => {
    inviteOutputBox.hidden = false;
    const sess = loadBackendSession();
    if (!sess.accessToken) {
      inviteOutputBox.textContent = "Click 'Connect & Pair Browser Device' first before generating a pairing invite.";
      return;
    }
    const invite = await generatePairingInvite();
    if (!invite) {
      inviteOutputBox.textContent = "Could not generate pairing invite (check backend session).";
      return;
    }
    inviteOutputBox.innerHTML = `<strong>10-Minute Single-Use Pairing Invite Created:</strong><br/>6-Digit Confirmation Code: <strong class="mono">${invite.confirmation_code_6}</strong><br/>Invite Link: <span class="mono">${invite.invite_link}</span>`;
  });

  btnUpdatePin.addEventListener("click", () => {
    const candidate = newPinInput.value.trim();
    pinStatusBox.hidden = false;
    if (!controller.configurePin(candidate)) {
      pinStatusBox.textContent = "PIN must be exactly 4 digits (0-9).";
      return;
    }
    persist();
    newPinInput.value = "";
    pinStatusBox.textContent = "4-digit security PIN updated and hashed in local PBKDF2 vault.";
  });

  btnAddTrusted.addEventListener("click", () => {
    const domain = trustDomainInput.value.trim();
    const pin = trustPinInput.value.trim();
    pinStatusBox.hidden = false;
    if (!domain) {
      pinStatusBox.textContent = "Enter a domain name to add to Trusted List.";
      return;
    }
    try {
      const ok = controller.addTrustedDomainWithPin(domain, pin);
      persist();
      if (!ok) {
        pinStatusBox.textContent = "Invalid 4-digit PIN — Trusted List was not modified.";
        return;
      }
      trustDomainInput.value = "";
      trustPinInput.value = "";
      pinStatusBox.textContent = `Added '${UrlHoldController.normalizeDomainOnly(domain)}' to PIN-protected Trusted List.`;
      renderStatusAndLists();
    } catch {
      pinStatusBox.textContent = "Invalid domain format.";
    }
  });

  await refreshBackendAndBundle();
}

void initShieldConsole();

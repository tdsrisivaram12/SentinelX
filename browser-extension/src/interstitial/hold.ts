import {
  createPersistedBrowserController,
  loadBackendSession,
  loadSavedLocale,
  reportDomainSignalToBackend,
  saveLocale,
  syncSignedThreatBundle
} from "../background/backendClient.ts";
import type { HeldNavigationRecord } from "../background/urlHoldController.ts";
import { UrlHoldController } from "../background/urlHoldController.ts";
import { TRANSLATIONS } from "../i18n/messages.ts";
import type { SupportedLocale } from "../i18n/messages.ts";

function getEl<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing element #${id}`);
  return el as T;
}

async function initHoldInterstitial(): Promise<void> {
  const baseOrigin = window.location.origin;
  const { controller, persist } = createPersistedBrowserController(baseOrigin);

  const langSelect = getEl<HTMLSelectElement>("lang-select");
  const tierBadge = getEl<HTMLElement>("threat-tier-badge");
  const holdTitle = getEl<HTMLElement>("hold-title");
  const targetDomainEl = getEl<HTMLElement>("target-domain");
  const whyDangerousEl = getEl<HTMLElement>("why-dangerous");
  const whatTryingEl = getEl<HTMLElement>("what-trying");
  const whatWeDidEl = getEl<HTMLElement>("what-we-did");
  const btnBlock = getEl<HTMLButtonElement>("btn-block");
  const btnAllow = getEl<HTMLButtonElement>("btn-allow");
  const pinDrawer = getEl<HTMLElement>("pin-drawer");
  const pinLabel = getEl<HTMLElement>("pin-label");
  const pinInput = getEl<HTMLInputElement>("pin-input");
  const btnConfirmPin = getEl<HTMLButtonElement>("btn-confirm-pin");
  const pinError = getEl<HTMLElement>("pin-error");
  const decisionBanner = getEl<HTMLElement>("decision-banner");
  const detailsSummary = getEl<HTMLElement>("details-summary");
  const detailsBody = getEl<HTMLElement>("details-body");
  const btnTestRetry = getEl<HTMLButtonElement>("btn-test-retry");

  let currentLocale: SupportedLocale = loadSavedLocale();
  langSelect.value = currentLocale;

  const params = new URLSearchParams(window.location.search);
  const holdIdParam = params.get("holdId");
  const blockedParam = params.get("blocked");
  const urlParam = params.get("url");

  let activeRecord: HeldNavigationRecord | undefined;
  let permanentlyBlockedDomain: string | null = blockedParam;

  if (holdIdParam) {
    activeRecord = controller.getHeldRecord(holdIdParam);
  }
  if (!activeRecord && !permanentlyBlockedDomain) {
    const candidateUrl = urlParam || "https://evil-phish-login.test/login";
    const decision = await controller.evaluateNavigation(candidateUrl);
    persist();
    if (decision.action === "BLOCKED_FOREVER") {
      permanentlyBlockedDomain = UrlHoldController.normalizeDomainOnly(candidateUrl);
    } else if (decision.holdRecord) {
      activeRecord = decision.holdRecord;
    }
  }

  function applyLocalization(): void {
    const t = TRANSLATIONS[currentLocale];
    document.documentElement.lang = currentLocale;
    holdTitle.textContent = t.heldTitle;
    whatWeDidEl.innerHTML = `<strong>${t.whatWeDid}</strong>`;
    btnBlock.textContent = t.btnBlockForever;
    btnAllow.textContent = t.btnAllowWithPin;
    detailsSummary.textContent = t.btnDetails;
    pinLabel.textContent = t.pinPromptLabel;
  }

  function renderRecordState(): void {
    applyLocalization();
    const sess = loadBackendSession();

    if (permanentlyBlockedDomain) {
      const retries = controller.getRetryBlockedCount(permanentlyBlockedDomain);
      const hashPrefix = UrlHoldController.sha256Hex(permanentlyBlockedDomain).slice(0, 6);
      tierBadge.textContent = `BLOCKED FOREVER · AUTO-BLOCKED RETRIES: ${retries}`;
      targetDomainEl.textContent = permanentlyBlockedDomain;
      whyDangerousEl.textContent =
        "You permanently blocked this domain. Every retry is blocked automatically without asking again.";
      whatTryingEl.textContent = "Repeated navigation attempt intercepted before connection.";
      btnBlock.disabled = true;
      btnAllow.disabled = true;
      pinDrawer.hidden = true;
      decisionBanner.hidden = false;
      decisionBanner.textContent = `Domain '${permanentlyBlockedDomain}' is permanently blocked (retries blocked: ${retries}). To create a permanent exception, add it to Trusted List with your 4-digit PIN in the Shield Console.`;
      detailsBody.textContent = `SHA-256 6-hex k-anonymity prefix: ${hashPrefix} · Full URL paths and query strings are never stored or sent to the server.`;
      return;
    }

    if (!activeRecord) {
      tierBadge.textContent = "NO ACTIVE HOLD";
      targetDomainEl.textContent = "No held link selected";
      btnBlock.disabled = true;
      btnAllow.disabled = true;
      return;
    }

    const hashPrefix = activeRecord.domainSha256.slice(0, 6);
    tierBadge.textContent = `${activeRecord.state} · ${activeRecord.tier}`;
    targetDomainEl.textContent = activeRecord.normalizedDomain;
    whyDangerousEl.textContent = activeRecord.whyDangerous;
    whatTryingEl.textContent = activeRecord.whatTryingToDo;

    const remoteInfo = activeRecord.remoteEventId
      ? `Cross-device Hold Event relayed to Primary device (${activeRecord.remoteEventId.slice(0, 8)}…).`
      : sess.accessToken
        ? "Paired session active on FastAPI backend."
        : "Local fail-closed hold active (sign in on Shield Console to sync cross-device alerts).";
    detailsBody.textContent = `Default state is fail-closed (HELD). Domain SHA-256 k-anonymity prefix: ${hashPrefix} (full URL never sent). ${remoteInfo}`;

    if (activeRecord.state === "BLOCKED") {
      btnBlock.disabled = true;
      btnAllow.disabled = true;
      pinDrawer.hidden = true;
    } else if (activeRecord.state === "ALLOWED_ONCE") {
      btnBlock.disabled = true;
      btnAllow.disabled = true;
      pinDrawer.hidden = true;
    } else {
      btnBlock.disabled = false;
      btnAllow.disabled = false;
    }
  }

  langSelect.addEventListener("change", () => {
    const val = langSelect.value;
    if (val === "en" || val === "te" || val === "hi") {
      currentLocale = val;
      saveLocale(val);
      renderRecordState();
    }
  });

  btnBlock.addEventListener("click", async () => {
    if (!activeRecord) return;
    const ok = controller.blockForeverLocal(activeRecord.holdId);
    persist();
    if (!ok) return;

    decisionBanner.hidden = false;
    decisionBanner.textContent = `Blocked '${activeRecord.normalizedDomain}' permanently. Reporting anonymized SHA-256 domain signal to SentinelX Shared Threat DB…`;

    const report = await reportDomainSignalToBackend({
      normalizedDomain: activeRecord.normalizedDomain,
      signal: "BLOCK"
    });
    const sync = await syncSignedThreatBundle(controller, persist);

    if (report.reported) {
      decisionBanner.textContent = `Blocked '${activeRecord.normalizedDomain}' forever! Shared Threat DB updated -> Tier: ${report.trustTier} (${report.blockCount} user block${report.blockCount === 1 ? "" : "s"}), Ed25519 Signed Bundle v${sync.bundleVersion ?? "?"} verified=${sync.verified}.`;
    } else {
      decisionBanner.textContent = `Blocked '${activeRecord.normalizedDomain}' forever on this browser! (Sign in on Shield Console to also contribute votes to the Shared Threat DB; current bundle v${sync.bundleVersion ?? "offline"}).`;
    }
    renderRecordState();
  });

  btnAllow.addEventListener("click", () => {
    if (!activeRecord || activeRecord.state !== "HELD") return;
    pinDrawer.hidden = false;
    pinError.textContent = "";
    pinInput.value = "";
    pinInput.focus();
  });

  async function submitAllowPin(): Promise<void> {
    if (!activeRecord) return;
    const candidate = pinInput.value.trim();
    const lockSecs = controller.getLockoutRemainingSeconds();
    if (lockSecs > 0) {
      pinError.textContent = `PIN entry locked for ${lockSecs}s after 5 failed tries. Link remains HELD.`;
      persist();
      return;
    }

    // Check PIN and release once (sets 30-second singleReleaseTokens entry in controller)
    const release = controller.allowOnceLocalWithPin(activeRecord.holdId, candidate);
    persist();
    if (!release.allowed) {
      if (release.lockedOut) {
        pinError.textContent = "5 incorrect PIN attempts — locked out for 5 minutes (300s). Link stays HELD.";
      } else {
        const rem = release.remainingAttempts ?? 0;
        pinError.textContent = `Incorrect 4-digit PIN. ${rem} attempt${rem === 1 ? "" : "s"} remaining before 5-minute lockout.`;
      }
      pinInput.value = "";
      return;
    }

    const counter = await reportDomainSignalToBackend({
      normalizedDomain: activeRecord.normalizedDomain,
      signal: "ALLOW_COUNTER"
    });
    await syncSignedThreatBundle(controller, persist);

    decisionBanner.hidden = false;
    decisionBanner.textContent = `4-digit PIN verified. Released '${activeRecord.normalizedDomain}' ONCE (30-second single-use token; not added to permanent Trusted List).${
      counter.reported ? ` Shared Threat DB Allow counter-signal recorded.` : ""
    }`;
    renderRecordState();
  }

  btnConfirmPin.addEventListener("click", () => {
    void submitAllowPin();
  });

  pinInput.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      void submitAllowPin();
    }
  });

  btnTestRetry.addEventListener("click", async () => {
    const domain = permanentlyBlockedDomain ?? activeRecord?.normalizedDomain ?? "evil-phish-login.test";
    const decision = await controller.evaluateNavigation(`https://${domain}/retry-check`);
    persist();
    if (decision.action === "BLOCKED_FOREVER") {
      permanentlyBlockedDomain = domain;
      activeRecord = undefined;
      renderRecordState();
    } else if (decision.holdRecord) {
      permanentlyBlockedDomain = null;
      activeRecord = decision.holdRecord;
      decisionBanner.hidden = false;
      decisionBanner.textContent = `New navigation to '${domain}' was intercepted and HELD again (previous single-use release or fresh check).`;
      renderRecordState();
    } else {
      decisionBanner.hidden = false;
      decisionBanner.textContent = `Navigation to '${domain}' was permitted (trusted or active single-use token).`;
    }
  });

  renderRecordState();
}

void initHoldInterstitial();

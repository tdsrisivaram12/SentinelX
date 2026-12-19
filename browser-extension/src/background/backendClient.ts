import type { ControllerStateSnapshot, ThreatCacheEntry } from "./urlHoldController.ts";
import { UrlHoldController } from "./urlHoldController.ts";
import type { SupportedLocale } from "../i18n/messages.ts";

export const DEFAULT_BACKEND_URL = "http://127.0.0.1:8001";
const STORAGE_STATE_KEY = "sentinelx_v2_controller_snapshot";
const STORAGE_SESSION_KEY = "sentinelx_v2_backend_session";
const STORAGE_LOCALE_KEY = "sentinelx_v2_locale";

export interface BackendSessionState {
  backendUrl: string;
  email: string | null;
  userId: string | null;
  deviceId: string | null;
  deviceName: string | null;
  isPrimaryDevice: boolean;
  accessToken: string | null;
  refreshToken: string | null;
  publicKeyPem: string | null;
  lastBundleVersion: number | null;
  lastBundleVerified: boolean;
  lastBundleIndicatorCount: number;
  lastSyncedAtIso: string | null;
}

export interface SignedBundleIndicator {
  category: string;
  hash_prefix: string;
  independent_block_count: number;
  indicator_hash: string;
  indicator_type: string;
  signing_cert_hash: string | null;
  trust_tier: "KNOWN_BAD" | "LIKELY" | "SUSPICIOUS";
}

export interface SignedBundleResponse {
  bundle: {
    bundle_version: number;
    generated_at: string;
    indicators: SignedBundleIndicator[];
  };
  signature_b64: string;
  public_key_pem: string;
}

export interface PairedDeviceInfo {
  device_id: string;
  name: string;
  device_type: string;
  is_primary: boolean;
  status: string;
  last_seen_at: string;
  public_key_pem: string;
}

export interface InviteInfo {
  invite_token: string;
  invite_link: string;
  qr_payload: string;
  confirmation_code_6: str_alias;
  require_confirmation_code: boolean;
  expires_in_seconds: number;
}
type str_alias = string;

function getBrowserStorage(): Storage | null {
  try {
    return typeof globalThis.localStorage !== "undefined" ? globalThis.localStorage : null;
  } catch {
    return null;
  }
}

export function loadSavedLocale(): SupportedLocale {
  const raw = getBrowserStorage()?.getItem(STORAGE_LOCALE_KEY);
  if (raw === "te" || raw === "hi" || raw === "en") return raw;
  return "en";
}

export function saveLocale(locale: SupportedLocale): void {
  getBrowserStorage()?.setItem(STORAGE_LOCALE_KEY, locale);
}

export function loadBackendSession(): BackendSessionState {
  const raw = getBrowserStorage()?.getItem(STORAGE_SESSION_KEY);
  if (raw) {
    try {
      const parsed = JSON.parse(raw) as Partial<BackendSessionState>;
      return {
        backendUrl: parsed.backendUrl || DEFAULT_BACKEND_URL,
        email: parsed.email ?? null,
        userId: parsed.userId ?? null,
        deviceId: parsed.deviceId ?? null,
        deviceName: parsed.deviceName ?? null,
        isPrimaryDevice: Boolean(parsed.isPrimaryDevice),
        accessToken: parsed.accessToken ?? null,
        refreshToken: parsed.refreshToken ?? null,
        publicKeyPem: parsed.publicKeyPem ?? null,
        lastBundleVersion: parsed.lastBundleVersion ?? null,
        lastBundleVerified: Boolean(parsed.lastBundleVerified),
        lastBundleIndicatorCount: parsed.lastBundleIndicatorCount ?? 0,
        lastSyncedAtIso: parsed.lastSyncedAtIso ?? null
      };
    } catch {
      // fall through to default
    }
  }
  return {
    backendUrl: DEFAULT_BACKEND_URL,
    email: null,
    userId: null,
    deviceId: null,
    deviceName: null,
    isPrimaryDevice: false,
    accessToken: null,
    refreshToken: null,
    publicKeyPem: null,
    lastBundleVersion: null,
    lastBundleVerified: false,
    lastBundleIndicatorCount: 0,
    lastSyncedAtIso: null
  };
}

export function saveBackendSession(session: BackendSessionState): void {
  getBrowserStorage()?.setItem(STORAGE_SESSION_KEY, JSON.stringify(session));
}

export function createPersistedBrowserController(baseOrigin: string): {
  controller: UrlHoldController;
  persist: () => void;
} {
  const controller = new UrlHoldController({
    extensionBaseUrl: baseOrigin,
    onNotifyPrimaryHold: async (rec) => {
      const sess = loadBackendSession();
      if (!sess.accessToken || !sess.deviceId) return undefined;
      try {
        const resp = await fetch(`${sess.backendUrl}/pairing/events/hold`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${sess.accessToken}`
          },
          body: JSON.stringify({
            item_type: "LINK",
            indicator_hash: rec.domainSha256,
            display_label: rec.normalizedDomain,
            category: "phishing",
            why_dangerous: rec.whyDangerous
          })
        });
        if (!resp.ok) return undefined;
        const data = (await resp.json()) as { event_id?: string };
        return data.event_id;
      } catch {
        return undefined;
      }
    }
  });

  const raw = getBrowserStorage()?.getItem(STORAGE_STATE_KEY);
  if (raw) {
    try {
      controller.hydrateSnapshot(JSON.parse(raw) as ControllerStateSnapshot);
    } catch {
      controller.configurePin("4829");
    }
  }
  if (!controller.isPinConfigured()) {
    controller.configurePin("4829");
  }

  const persist = () => {
    getBrowserStorage()?.setItem(STORAGE_STATE_KEY, JSON.stringify(controller.exportSnapshot()));
  };
  persist();
  return { controller, persist };
}

function canonicalizeValue(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeValue(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const pairs = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeValue(obj[k])}`);
  return `{${pairs.join(",")}}`;
}

function pemToArrayBuffer(pem: string): ArrayBuffer {
  const b64 = pem
    .replace(/-----BEGIN PUBLIC KEY-----/g, "")
    .replace(/-----END PUBLIC KEY-----/g, "")
    .replace(/\s+/g, "");
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes.buffer;
}

function base64ToArrayBuffer(b64: string): ArrayBuffer {
  const bin = atob(b64.trim());
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes.buffer;
}

function arrayBufferToPem(spkiBuffer: ArrayBuffer): string {
  const bytes = new Uint8Array(spkiBuffer);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  const b64 = btoa(bin);
  const wrapped = b64.match(/.{1,64}/g)?.join("\n") ?? b64;
  return `-----BEGIN PUBLIC KEY-----\n${wrapped}\n-----END PUBLIC KEY-----\n`;
}

export async function generateBrowserEd25519PublicKeyPem(): Promise<string> {
  const keyPair = (await globalThis.crypto.subtle.generateKey(
    { name: "Ed25519" },
    true,
    ["sign", "verify"]
  )) as CryptoKeyPair;
  const spki = await globalThis.crypto.subtle.exportKey("spki", keyPair.publicKey);
  return arrayBufferToPem(spki);
}

export async function verifyEd25519BundleWebCrypto(
  publicKeyPem: string,
  bundleObj: unknown,
  signatureB64: string
): Promise<boolean> {
  try {
    const key = await globalThis.crypto.subtle.importKey(
      "spki",
      pemToArrayBuffer(publicKeyPem),
      { name: "Ed25519" },
      false,
      ["verify"]
    );
    const canonicalBytes = new TextEncoder().encode(canonicalizeValue(bundleObj));
    return await globalThis.crypto.subtle.verify(
      { name: "Ed25519" },
      key,
      base64ToArrayBuffer(signatureB64),
      canonicalBytes
    );
  } catch {
    return false;
  }
}

export async function checkBackendHealth(
  backendUrl = DEFAULT_BACKEND_URL
): Promise<{ online: boolean; version?: string }> {
  try {
    const resp = await fetch(`${backendUrl}/health`, { method: "GET" });
    if (!resp.ok) return { online: false };
    const data = (await resp.json()) as { status?: string; version?: string };
    return { online: data.status === "ok", version: data.version };
  } catch {
    return { online: false };
  }
}

export async function syncSignedThreatBundle(
  controller: UrlHoldController,
  persist: () => void
): Promise<{
  online: boolean;
  verified: boolean;
  bundleVersion: number | null;
  indicators: SignedBundleIndicator[];
}> {
  const sess = loadBackendSession();
  try {
    const resp = await fetch(`${sess.backendUrl}/threats/bundle`, { method: "GET" });
    if (!resp.ok) {
      controller.isOfflineCacheStale = true;
      persist();
      return { online: false, verified: false, bundleVersion: null, indicators: [] };
    }
    const payload = (await resp.json()) as SignedBundleResponse;
    const verified = await verifyEd25519BundleWebCrypto(
      payload.public_key_pem,
      payload.bundle,
      payload.signature_b64
    );

    if (verified) {
      const entries: ThreatCacheEntry[] = payload.bundle.indicators
        .filter((i) => i.indicator_type === "DOMAIN_HASH")
        .map((i) => ({
          indicatorHash: i.indicator_hash,
          trustTier: i.trust_tier,
          category: i.category,
          whyDangerous: `Flagged in SentinelX Shared Threat DB (${i.trust_tier}, ${i.independent_block_count} report${i.independent_block_count === 1 ? "" : "s"}).`
        }));
      controller.loadThreatCache(entries);
      controller.isOfflineCacheStale = false;
      persist();

      sess.lastBundleVersion = payload.bundle.bundle_version;
      sess.lastBundleVerified = true;
      sess.lastBundleIndicatorCount = payload.bundle.indicators.length;
      sess.lastSyncedAtIso = payload.bundle.generated_at;
      saveBackendSession(sess);
    }

    return {
      online: true,
      verified,
      bundleVersion: payload.bundle.bundle_version,
      indicators: payload.bundle.indicators
    };
  } catch {
    controller.isOfflineCacheStale = true;
    persist();
    return { online: false, verified: false, bundleVersion: null, indicators: [] };
  }
}

/**
 * Privacy-preserving k-anonymity live prefix lookup (6-hex SHA-256 prefix ONLY).
 */
export async function lookupDomainViaKAnonymity(
  rawUrl: string,
  controller: UrlHoldController,
  persist: () => void
): Promise<{ prefix: string; matchedTier: string | null }> {
  const domain = UrlHoldController.normalizeDomainOnly(rawUrl);
  const fullHash = UrlHoldController.sha256Hex(domain);
  const prefix = fullHash.slice(0, 6);
  const sess = loadBackendSession();

  try {
    const resp = await fetch(`${sess.backendUrl}/threats/lookup/${prefix}`);
    if (!resp.ok) return { prefix, matchedTier: null };
    const data = (await resp.json()) as {
      prefix: string;
      matches: Array<{
        indicator_type: string;
        indicator_hash: string;
        category: string;
        trust_tier: "KNOWN_BAD" | "LIKELY" | "SUSPICIOUS";
        independent_block_count: number;
      }>;
    };
    const exact = data.matches.find(
      (m) => m.indicator_type === "DOMAIN_HASH" && m.indicator_hash === fullHash
    );
    if (exact) {
      controller.upsertThreatCacheEntry({
        indicatorHash: exact.indicator_hash,
        trustTier: exact.trust_tier,
        category: exact.category,
        whyDangerous: `Matched via 6-hex k-anonymity lookup (${exact.trust_tier}, category: ${exact.category}).`
      });
      persist();
      return { prefix, matchedTier: exact.trust_tier };
    }
    return { prefix, matchedTier: null };
  } catch {
    return { prefix, matchedTier: null };
  }
}

function formatFastApiError(detail: unknown, fallback: string): string {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    return detail
      .map((item) =>
        item && typeof item === "object" && "msg" in item
          ? String((item as { msg: unknown }).msg)
          : JSON.stringify(item)
      )
      .join("; ");
  }
  return fallback;
}

export async function registerOrLoginBrowserDevice(params: {
  email: string;
  password: string;
  deviceName: string;
}): Promise<{ ok: boolean; error?: string; session?: BackendSessionState }> {
  const sess = loadBackendSession();
  const cleanEmail = params.email.trim().toLowerCase();

  try {
    // Attempt registration first (409 if already registered is fine -> proceed to login)
    const regResp = await fetch(`${sess.backendUrl}/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: cleanEmail, password: params.password })
    });
    if (!regResp.ok && regResp.status !== 409) {
      const errBody = await regResp.json().catch(() => ({ detail: "Registration failed" }));
      return { ok: false, error: formatFastApiError(errBody.detail, "Registration failed") };
    }

    const publicKeyPem = sess.publicKeyPem ?? (await generateBrowserEd25519PublicKeyPem());
    const loginPayload: Record<string, unknown> = {
      email: cleanEmail,
      password: params.password
    };
    if (sess.deviceId && sess.email === cleanEmail) {
      loginPayload.device_id = sess.deviceId;
    } else {
      loginPayload.register_device = {
        name: params.deviceName.trim() || "Windows Browser Shield",
        device_type: "WINDOWS_LAPTOP",
        public_key_pem: publicKeyPem
      };
    }

    let loginResp = await fetch(`${sess.backendUrl}/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(loginPayload)
    });

    // If saved device_id belonged to a reset DB, register fresh device automatically
    if (loginResp.status === 401 && loginPayload.device_id) {
      delete loginPayload.device_id;
      loginPayload.register_device = {
        name: params.deviceName.trim() || "Windows Browser Shield",
        device_type: "WINDOWS_LAPTOP",
        public_key_pem: publicKeyPem
      };
      loginResp = await fetch(`${sess.backendUrl}/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(loginPayload)
      });
    }

    if (!loginResp.ok) {
      const errBody = await loginResp.json().catch(() => ({ detail: "Login failed" }));
      return { ok: false, error: formatFastApiError(errBody.detail, "Login failed") };
    }

    const tokens = (await loginResp.json()) as {
      access_token: string;
      refresh_token: string;
      user_id: string;
      device_id: string | null;
      is_primary_device: boolean;
    };

    const updated: BackendSessionState = {
      ...sess,
      email: cleanEmail,
      userId: tokens.user_id,
      deviceId: tokens.device_id,
      deviceName: params.deviceName.trim() || "Windows Browser Shield",
      isPrimaryDevice: tokens.is_primary_device,
      accessToken: tokens.access_token,
      refreshToken: tokens.refresh_token,
      publicKeyPem
    };
    saveBackendSession(updated);
    return { ok: true, session: updated };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : "Backend connection error" };
  }
}

export async function reportDomainSignalToBackend(params: {
  normalizedDomain: string;
  signal: "BLOCK" | "ALLOW_COUNTER";
  category?: string;
}): Promise<{ reported: boolean; trustTier?: string; blockCount?: number }> {
  const sess = loadBackendSession();
  if (!sess.accessToken) {
    return { reported: false };
  }
  try {
    const resp = await fetch(`${sess.backendUrl}/threats/report`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${sess.accessToken}`
      },
      body: JSON.stringify({
        indicator_type: "DOMAIN_HASH",
        domain: params.normalizedDomain,
        category: params.category ?? "phishing",
        signal: params.signal,
        scan_confirmed: false
      })
    });
    if (!resp.ok) return { reported: false };
    const out = (await resp.json()) as {
      trust_tier: string;
      independent_block_count: number;
    };
    return {
      reported: true,
      trustTier: out.trust_tier,
      blockCount: out.independent_block_count
    };
  } catch {
    return { reported: false };
  }
}

export async function fetchPairedDevices(): Promise<PairedDeviceInfo[]> {
  const sess = loadBackendSession();
  if (!sess.accessToken) return [];
  try {
    const resp = await fetch(`${sess.backendUrl}/pairing/devices`, {
      headers: { Authorization: `Bearer ${sess.accessToken}` }
    });
    if (!resp.ok) return [];
    return (await resp.json()) as PairedDeviceInfo[];
  } catch {
    return [];
  }
}

export async function generatePairingInvite(): Promise<InviteInfo | null> {
  const sess = loadBackendSession();
  if (!sess.accessToken) return null;
  try {
    const resp = await fetch(`${sess.backendUrl}/pairing/invites`, {
      method: "POST",
      headers: { Authorization: `Bearer ${sess.accessToken}` }
    });
    if (!resp.ok) return null;
    return (await resp.json()) as InviteInfo;
  } catch {
    return null;
  }
}

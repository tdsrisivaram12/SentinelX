import {
  bytesToHex,
  constantTimeEqual,
  derivePinDigestSync,
  hexToBytes,
  randomSalt16,
  randomUuid,
  sha256HexUtf8
} from "./portableCrypto.ts";

export type ExtensionTier =
  | "KNOWN_BAD"
  | "LIKELY_MALICIOUS"
  | "SUSPICIOUS"
  | "UNKNOWN"
  | "NO_KNOWN_THREAT";

export interface HeldNavigationRecord {
  holdId: string;
  normalizedDomain: string;
  domainSha256: string;
  originalUrl: string; // Kept strictly in local tab memory for 1-time release; NEVER sent to server
  tier: ExtensionTier;
  whyDangerous: string;
  whatTryingToDo: string;
  state: "HELD" | "BLOCKED" | "ALLOWED_ONCE";
  createdAtMs: number;
  remoteEventId?: string;
}

export interface NavigationDecision {
  action: "ALLOW_NAVIGATION" | "REDIRECT_TO_HOLD_INTERSTITIAL" | "BLOCKED_FOREVER";
  interstitialUrl?: string;
  holdRecord?: HeldNavigationRecord;
}

export interface ThreatCacheEntry {
  indicatorHash: string;
  trustTier: "KNOWN_BAD" | "LIKELY" | "SUSPICIOUS";
  category: string;
  whyDangerous: string;
}

export interface ControllerStateSnapshot {
  blockedDomains: Array<[string, number]>;
  trustedDomains: string[];
  singleReleaseTokens: Array<[string, number]>;
  heldRecords: HeldNavigationRecord[];
  threatCache: ThreatCacheEntry[];
  pinSaltHex: string | null;
  pinHashHex: string | null;
  failedPinAttempts: number;
  lockoutUntilMs: number;
  isPanicHoldActive: boolean;
  isOfflineCacheStale: boolean;
}

/**
 * Core Manifest V3 Link Hold Engine (Sections 2, 3, 4, 7, 9):
 * - Intercepts navigation before render; redirects flagged URLs to calm local Hold interstitial.
 * - Never logs or uploads full URLs with paths/query strings — only normalized domain / SHA-256 hash.
 * - Supports 1-tap permanent BLOCK, local 4-digit PIN ALLOW ONCE (5 tries = 5-min lockout),
 *   PIN-gated Trusted List, Panic Hold mode, and remote Primary phone BLOCK / ALLOW_ONCE enforcement.
 */
export class UrlHoldController {
  private readonly blockedDomains = new Map<string, number>(); // domain -> retry count
  private readonly trustedDomains = new Set<string>();
  private readonly singleReleaseTokens = new Map<string, number>(); // domain -> expiresAtMs
  private readonly heldById = new Map<string, HeldNavigationRecord>();
  private readonly threatCache = new Map<string, ThreatCacheEntry>(); // sha256 -> entry

  private pinSalt: Uint8Array | null = null;
  private pinHash: Uint8Array | null = null;
  private failedPinAttempts = 0;
  private lockoutUntilMs = 0;

  public isPanicHoldActive = false;
  public isOfflineCacheStale = false;
  private readonly extensionBaseUrl: string;
  private readonly nowMs: () => number;
  private readonly onNotifyPrimaryHold?: (record: HeldNavigationRecord) => Promise<string | undefined>;

  constructor(options?: {
    extensionBaseUrl?: string;
    nowMs?: () => number;
    onNotifyPrimaryHold?: (record: HeldNavigationRecord) => Promise<string | undefined>;
  }) {
    this.extensionBaseUrl = (options?.extensionBaseUrl ?? "chrome-extension://sentinelx").replace(/\/$/, "");
    this.nowMs = options?.nowMs ?? (() => Date.now());
    this.onNotifyPrimaryHold = options?.onNotifyPrimaryHold;
  }

  public configurePin(pin4: string): boolean {
    if (!/^\d{4}$/.test(pin4)) return false;
    this.pinSalt = randomSalt16();
    this.pinHash = derivePinDigestSync(pin4, this.pinSalt);
    this.failedPinAttempts = 0;
    this.lockoutUntilMs = 0;
    return true;
  }

  public isPinConfigured(): boolean {
    return this.pinSalt !== null && this.pinHash !== null;
  }

  public getLockoutRemainingSeconds(): number {
    const remMs = this.lockoutUntilMs - this.nowMs();
    return remMs > 0 ? Math.ceil(remMs / 1000) : 0;
  }

  public verifyPin(candidatePin: string): { ok: boolean; lockedOut: boolean; remainingAttempts: number } {
    const now = this.nowMs();
    if (now < this.lockoutUntilMs) {
      return { ok: false, lockedOut: true, remainingAttempts: 0 };
    }
    if (!this.pinSalt || !this.pinHash || !/^\d{4}$/.test(candidatePin)) {
      return this.recordPinFailure();
    }
    const derived = derivePinDigestSync(candidatePin, this.pinSalt);
    if (constantTimeEqual(this.pinHash, derived)) {
      this.failedPinAttempts = 0;
      this.lockoutUntilMs = 0;
      return { ok: true, lockedOut: false, remainingAttempts: 5 };
    }
    return this.recordPinFailure();
  }

  private recordPinFailure(): { ok: boolean; lockedOut: boolean; remainingAttempts: number } {
    this.failedPinAttempts += 1;
    if (this.failedPinAttempts >= 5) {
      this.lockoutUntilMs = this.nowMs() + 5 * 60 * 1000;
      this.failedPinAttempts = 0;
      return { ok: false, lockedOut: true, remainingAttempts: 0 };
    }
    return { ok: false, lockedOut: false, remainingAttempts: 5 - this.failedPinAttempts };
  }

  public loadThreatCache(entries: ThreatCacheEntry[]): void {
    this.threatCache.clear();
    for (const e of entries) {
      this.threatCache.set(e.indicatorHash, e);
    }
  }

  public upsertThreatCacheEntry(entry: ThreatCacheEntry): void {
    this.threatCache.set(entry.indicatorHash, entry);
  }

  public getThreatCacheSize(): number {
    return this.threatCache.size;
  }

  public static normalizeDomainOnly(rawUrl: string): string {
    const trimmed = rawUrl.trim();
    const parsed = new URL(trimmed.includes("://") ? trimmed : `https://${trimmed}`);
    return parsed.hostname.replace(/\.$/, "").toLowerCase();
  }

  public static sha256Hex(value: string): string {
    return sha256HexUtf8(value);
  }

  public async evaluateNavigation(rawUrl: string): Promise<NavigationDecision> {
    if (
      (this.extensionBaseUrl.length > 0 && rawUrl.startsWith(this.extensionBaseUrl)) ||
      rawUrl.startsWith("about:")
    ) {
      return { action: "ALLOW_NAVIGATION" };
    }

    const domain = UrlHoldController.normalizeDomainOnly(rawUrl);
    const domainHash = UrlHoldController.sha256Hex(domain);
    const now = this.nowMs();

    // 1. Permanently blocked domain -> block forever on every retry
    if (this.blockedDomains.has(domain)) {
      this.blockedDomains.set(domain, (this.blockedDomains.get(domain) ?? 0) + 1);
      return {
        action: "BLOCKED_FOREVER",
        interstitialUrl: `${this.extensionBaseUrl}/src/interstitial/hold.html?blocked=${encodeURIComponent(domain)}`
      };
    }

    // 2. PIN-protected Trusted List
    if (this.trustedDomains.has(domain)) {
      return { action: "ALLOW_NAVIGATION" };
    }

    // 3. Single-use PIN allow token (consumes once)
    const allowUntil = this.singleReleaseTokens.get(domain);
    if (allowUntil !== undefined) {
      this.singleReleaseTokens.delete(domain);
      if (now <= allowUntil) {
        return { action: "ALLOW_NAVIGATION" };
      }
    }

    // 4. Shared Threat Cache + Local Heuristic Model + Panic Hold
    const assessment = this.assessDomain(domain, domainHash);
    const shouldHold =
      this.isPanicHoldActive ||
      assessment.tier === "KNOWN_BAD" ||
      assessment.tier === "LIKELY_MALICIOUS" ||
      assessment.tier === "SUSPICIOUS";

    if (!shouldHold) {
      return { action: "ALLOW_NAVIGATION" };
    }

    const record: HeldNavigationRecord = {
      holdId: randomUuid(),
      normalizedDomain: domain,
      domainSha256: domainHash,
      originalUrl: rawUrl,
      tier: this.isPanicHoldActive && assessment.tier === "NO_KNOWN_THREAT" ? "SUSPICIOUS" : assessment.tier,
      whyDangerous:
        this.isPanicHoldActive && assessment.tier === "NO_KNOWN_THREAT"
          ? "Panic Hold is active — all new websites are held until you decide."
          : assessment.whyDangerous,
      whatTryingToDo:
        this.isPanicHoldActive && !assessment.whatTryingToDo
          ? "Open an unverified external webpage while Panic Hold is enabled."
          : assessment.whatTryingToDo,
      state: "HELD",
      createdAtMs: now
    };
    this.heldById.set(record.holdId, record);

    if (this.onNotifyPrimaryHold) {
      record.remoteEventId = await this.onNotifyPrimaryHold(record);
    }

    return {
      action: "REDIRECT_TO_HOLD_INTERSTITIAL",
      interstitialUrl: `${this.extensionBaseUrl}/src/interstitial/hold.html?holdId=${record.holdId}`,
      holdRecord: record
    };
  }

  private assessDomain(
    domain: string,
    domainHash: string
  ): { tier: ExtensionTier; whyDangerous: string; whatTryingToDo: string } {
    const cached = this.threatCache.get(domainHash);
    if (cached) {
      const mappedTier: ExtensionTier =
        cached.trustTier === "KNOWN_BAD"
          ? "KNOWN_BAD"
          : cached.trustTier === "LIKELY"
            ? "LIKELY_MALICIOUS"
            : "SUSPICIOUS";
      return {
        tier: mappedTier,
        whyDangerous: cached.whyDangerous,
        whatTryingToDo: "Open a website flagged in the SentinelX shared threat database."
      };
    }

    if (
      domain.endsWith(".sentinelx-bad.test") ||
      domain === "evil-phish-login.test" ||
      domain === "fake-upi-claim.test"
    ) {
      return {
        tier: "KNOWN_BAD",
        whyDangerous: "Known dangerous site in SentinelX threat list.",
        whatTryingToDo: "Impersonate a trusted page or trigger a risky payment/download."
      };
    }

    const tokens = domain.split(/[.-]/);
    const lures = new Set(["otp", "kyc", "verify", "login", "signin", "claim", "refund", "phish", "steal"]);
    const brands = new Set(["paypa1", "g00gle", "sbi", "hdfc", "upi", "bank", "account"]);
    const lureCount = tokens.filter((t) => lures.has(t)).length;
    const brandCount = tokens.filter((t) => brands.has(t)).length;

    if ((lureCount >= 1 && brandCount >= 1) || domain.includes("xn--")) {
      return {
        tier: "LIKELY_MALICIOUS",
        whyDangerous: "Looks like a fake sign-in or OTP verification website.",
        whatTryingToDo: "Steal your account password or one-time passcode."
      };
    }
    if (tokens.some((t) => t === "paypa1" || t === "g00gle" || t === "amaz0n")) {
      return {
        tier: "SUSPICIOUS",
        whyDangerous: "Lookalike brand spelling detected.",
        whatTryingToDo: "Mimic a well-known website address."
      };
    }
    return { tier: "NO_KNOWN_THREAT", whyDangerous: "", whatTryingToDo: "" };
  }

  /** One-tap local BLOCK (no PIN) */
  public blockForeverLocal(holdId: string): boolean {
    const rec = this.heldById.get(holdId);
    if (!rec) return false;
    rec.state = "BLOCKED";
    if (!this.blockedDomains.has(rec.normalizedDomain)) {
      this.blockedDomains.set(rec.normalizedDomain, 0);
    }
    return true;
  }

  /** Local ALLOW ONCE (requires 4-digit PIN) */
  public allowOnceLocalWithPin(
    holdId: string,
    pin4: string
  ): { allowed: boolean; targetUrl?: string; lockedOut?: boolean; remainingAttempts?: number } {
    const rec = this.heldById.get(holdId);
    if (!rec) return { allowed: false };
    const check = this.verifyPin(pin4);
    if (!check.ok) {
      return {
        allowed: false,
        lockedOut: check.lockedOut,
        remainingAttempts: check.remainingAttempts
      };
    }
    rec.state = "ALLOWED_ONCE";
    this.singleReleaseTokens.set(rec.normalizedDomain, this.nowMs() + 30_000);
    return { allowed: true, targetUrl: rec.originalUrl };
  }

  /** Applies an Ed25519-verified remote command received from the Primary phone */
  public applyVerifiedRemoteCommand(
    remoteEventId: string,
    action: "BLOCK" | "ALLOW_ONCE"
  ): { applied: boolean; releasedUrl?: string } {
    for (const rec of this.heldById.values()) {
      if (rec.remoteEventId === remoteEventId && rec.state === "HELD") {
        if (action === "BLOCK") {
          rec.state = "BLOCKED";
          this.blockedDomains.set(rec.normalizedDomain, 0);
          return { applied: true };
        }
        rec.state = "ALLOWED_ONCE";
        this.singleReleaseTokens.set(rec.normalizedDomain, this.nowMs() + 30_000);
        return { applied: true, releasedUrl: rec.originalUrl };
      }
    }
    return { applied: false };
  }

  public addTrustedDomainWithPin(rawDomain: string, pin4: string): boolean {
    if (!this.verifyPin(pin4).ok) return false;
    this.trustedDomains.add(UrlHoldController.normalizeDomainOnly(rawDomain));
    return true;
  }

  public getRetryBlockedCount(rawDomain: string): number {
    return this.blockedDomains.get(UrlHoldController.normalizeDomainOnly(rawDomain)) ?? 0;
  }

  public getHeldRecord(holdId: string): HeldNavigationRecord | undefined {
    return this.heldById.get(holdId);
  }

  public listHeldRecords(): HeldNavigationRecord[] {
    return Array.from(this.heldById.values()).sort((a, b) => b.createdAtMs - a.createdAtMs);
  }

  public listBlockedDomains(): Array<{ domain: string; retryCount: number }> {
    return Array.from(this.blockedDomains.entries()).map(([domain, retryCount]) => ({
      domain,
      retryCount
    }));
  }

  public listTrustedDomains(): string[] {
    return Array.from(this.trustedDomains.values()).sort();
  }

  public exportSnapshot(): ControllerStateSnapshot {
    return {
      blockedDomains: Array.from(this.blockedDomains.entries()),
      trustedDomains: Array.from(this.trustedDomains.values()),
      singleReleaseTokens: Array.from(this.singleReleaseTokens.entries()),
      heldRecords: Array.from(this.heldById.values()),
      threatCache: Array.from(this.threatCache.values()),
      pinSaltHex: this.pinSalt ? bytesToHex(this.pinSalt) : null,
      pinHashHex: this.pinHash ? bytesToHex(this.pinHash) : null,
      failedPinAttempts: this.failedPinAttempts,
      lockoutUntilMs: this.lockoutUntilMs,
      isPanicHoldActive: this.isPanicHoldActive,
      isOfflineCacheStale: this.isOfflineCacheStale
    };
  }

  public hydrateSnapshot(snap: ControllerStateSnapshot): void {
    this.blockedDomains.clear();
    for (const [domain, count] of snap.blockedDomains ?? []) {
      this.blockedDomains.set(domain, count);
    }
    this.trustedDomains.clear();
    for (const d of snap.trustedDomains ?? []) {
      this.trustedDomains.add(d);
    }
    this.singleReleaseTokens.clear();
    for (const [domain, exp] of snap.singleReleaseTokens ?? []) {
      this.singleReleaseTokens.set(domain, exp);
    }
    this.heldById.clear();
    for (const rec of snap.heldRecords ?? []) {
      this.heldById.set(rec.holdId, rec);
    }
    this.threatCache.clear();
    for (const entry of snap.threatCache ?? []) {
      this.threatCache.set(entry.indicatorHash, entry);
    }
    this.pinSalt = snap.pinSaltHex ? hexToBytes(snap.pinSaltHex) : null;
    this.pinHash = snap.pinHashHex ? hexToBytes(snap.pinHashHex) : null;
    this.failedPinAttempts = snap.failedPinAttempts ?? 0;
    this.lockoutUntilMs = snap.lockoutUntilMs ?? 0;
    this.isPanicHoldActive = Boolean(snap.isPanicHoldActive);
    this.isOfflineCacheStale = Boolean(snap.isOfflineCacheStale);
  }
}

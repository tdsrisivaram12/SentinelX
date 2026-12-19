import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  scryptSync,
  sign,
  timingSafeEqual,
  verify
} from "node:crypto";

export interface DeviceKeyPair {
  publicKeyPem: string;
  privateKeyPem: string;
}

export interface SignedRemoteCommandEnvelope {
  event_id: string;
  target_device_id: string;
  action: "BLOCK" | "ALLOW_ONCE";
  indicator_hash: string;
  display_label: string;
  signer_device_id: string;
  signer_public_key_pem: string;
  issued_at_iso: string;
  signature_b64: string;
}

/**
 * Cryptographic primitives for the Windows Tray Agent (Sections 3, 4, 5, 9):
 * - Ed25519 device keypair generation & signed remote command verification (matches FastAPI & Android byte-for-byte).
 * - Ed25519 signed Shared Threat Bundle verification.
 * - AES-256-GCM encrypted Downloads quarantine seal/unseal.
 * - Salted scrypt 4-digit PIN vault with 5-attempt / 5-minute lockout.
 */
export function generateEd25519DeviceKeys(): DeviceKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString()
  };
}

export function buildCanonicalCommandBytes(params: {
  eventId: string;
  targetDeviceId: string;
  action: "BLOCK" | "ALLOW_ONCE";
  signerDeviceId: string;
  issuedAtIso: string;
}): Buffer {
  return Buffer.from(
    `sentinelx-v2-cmd:${params.eventId}:${params.targetDeviceId}:${params.action}:${params.signerDeviceId}:${params.issuedAtIso}`,
    "utf8"
  );
}

export function verifySignedRemoteCommand(
  envelope: SignedRemoteCommandEnvelope,
  trustedPrimaryPublicKeyPem?: string
): boolean {
  try {
    const keyPem = trustedPrimaryPublicKeyPem ?? envelope.signer_public_key_pem;
    if (trustedPrimaryPublicKeyPem && trustedPrimaryPublicKeyPem.trim() !== envelope.signer_public_key_pem.trim()) {
      return false;
    }
    const pubKey = createPublicKey(keyPem);
    const msg = buildCanonicalCommandBytes({
      eventId: envelope.event_id,
      targetDeviceId: envelope.target_device_id,
      action: envelope.action,
      signerDeviceId: envelope.signer_device_id,
      issuedAtIso: envelope.issued_at_iso
    });
    return verify(null, msg, pubKey, Buffer.from(envelope.signature_b64, "base64"));
  } catch {
    return false;
  }
}

export function verifyEd25519SignedBundle(
  publicKeyPem: string,
  canonicalBundleJsonBytes: Buffer,
  signatureB64: string
): boolean {
  try {
    const pubKey = createPublicKey(publicKeyPem);
    return verify(null, canonicalBundleJsonBytes, pubKey, Buffer.from(signatureB64, "base64"));
  } catch {
    return false;
  }
}

export function signDeviceChallengeOrCommand(privateKeyPem: string, message: Buffer): string {
  return sign(null, message, privateKeyPem).toString("base64");
}

export function sha256HexBuffer(buf: Buffer): string {
  return createHash("sha256").update(buf).digest("hex");
}

export function encryptQuarantinePayload(plaintext: Buffer, aes256Key: Buffer): Buffer {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", aes256Key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return Buffer.concat([Buffer.from([iv.length]), iv, authTag, encrypted]);
}

export function decryptQuarantinePayload(sealed: Buffer, aes256Key: Buffer): Buffer {
  const ivLen = sealed[0];
  const iv = sealed.subarray(1, 1 + ivLen);
  const authTag = sealed.subarray(1 + ivLen, 1 + ivLen + 16);
  const body = sealed.subarray(1 + ivLen + 16);
  const decipher = createDecipheriv("aes-256-gcm", aes256Key, iv);
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(body), decipher.final()]);
}

export class DesktopPinVault {
  private salt: Buffer | null = null;
  private digest: Buffer | null = null;
  private failedTries = 0;
  private lockedUntilMs = 0;
  private readonly nowMs: () => number;

  constructor(nowMs: () => number = () => Date.now()) {
    this.nowMs = nowMs;
  }

  public setPin(pin4: string): boolean {
    if (!/^\d{4}$/.test(pin4)) return false;
    this.salt = randomBytes(16);
    this.digest = scryptSync(pin4, this.salt, 32);
    this.failedTries = 0;
    this.lockedUntilMs = 0;
    return true;
  }

  public verify(pin4: string): { verified: boolean; lockedOut: boolean; remainingTries: number } {
    if (this.nowMs() < this.lockedUntilMs) {
      return { verified: false, lockedOut: true, remainingTries: 0 };
    }
    if (!this.salt || !this.digest || !/^\d{4}$/.test(pin4)) {
      return this.fail();
    }
    const actual = scryptSync(pin4, this.salt, 32);
    if (timingSafeEqual(this.digest, actual)) {
      this.failedTries = 0;
      this.lockedUntilMs = 0;
      return { verified: true, lockedOut: false, remainingTries: 5 };
    }
    return this.fail();
  }

  private fail(): { verified: boolean; lockedOut: boolean; remainingTries: number } {
    this.failedTries += 1;
    if (this.failedTries >= 5) {
      this.lockedUntilMs = this.nowMs() + 5 * 60 * 1000;
      this.failedTries = 0;
      return { verified: false, lockedOut: true, remainingTries: 0 };
    }
    return { verified: false, lockedOut: false, remainingTries: 5 - this.failedTries };
  }
}

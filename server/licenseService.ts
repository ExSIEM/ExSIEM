import { createHmac, timingSafeEqual as cryptoTimingSafeEqual } from "crypto";
import { createChildLogger } from "./logger";
import { db } from "./db";
import { systemSettings } from "../shared/schema";
import { eq } from "drizzle-orm";

const log = createChildLogger("license");

// Support key for Arkus support engineers — never expires, built into the binary
const SUPPORT_KEY = "EXSIEM-SUPPORT-ARKUS626";

// Default HMAC signing secret; override with EXSIEM_LICENSE_SECRET env var on the issuing server
const DEFAULT_SIGNING_SECRET = "exsiem-lic-v1-4k9xP2mNqR7wL0jB3sV";

interface LicensePayload {
  type: "online" | "airgap";
  iat: number;
  exp: number | null;
  company?: string;
}

export interface LicenseStatus {
  valid: boolean;
  type: "support" | "online" | "airgap" | "none";
  company?: string;
  expiresAt: Date | null;
}

let _cache: { status: LicenseStatus; at: number } | null = null;
const CACHE_TTL_MS = 5 * 60 * 1000;

function signPayload(payloadB64: string): string {
  const secret = process.env.EXSIEM_LICENSE_SECRET || DEFAULT_SIGNING_SECRET;
  return createHmac("sha256", secret).update(payloadB64).digest("base64url");
}

function safeEqual(a: string, b: string): boolean {
  // Always run cryptoTimingSafeEqual to prevent timing attacks, even when lengths differ
  const aBuf = Buffer.from(a);
  const bBuf = Buffer.from(b);
  if (aBuf.length !== bBuf.length) {
    cryptoTimingSafeEqual(aBuf, aBuf); // dummy comparison to normalize timing
    return false;
  }
  return cryptoTimingSafeEqual(aBuf, bBuf);
}

export function validateKey(key: string): LicenseStatus {
  if (!key || typeof key !== "string") {
    return { valid: false, type: "none", expiresAt: null };
  }
  const k = key.trim();

  // Support key — hardcoded, no expiry
  if (safeEqual(k, SUPPORT_KEY)) {
    return { valid: true, type: "support", company: "Arkus Support", expiresAt: null };
  }

  // HMAC-signed key format: EXS1-{base64url(payload)}.{base64url(hmac)}
  if (!k.startsWith("EXS1-")) {
    return { valid: false, type: "none", expiresAt: null };
  }

  const rest = k.slice(5);
  const dot = rest.lastIndexOf(".");
  if (dot === -1) return { valid: false, type: "none", expiresAt: null };

  const payloadB64 = rest.slice(0, dot);
  const sigB64 = rest.slice(dot + 1);

  if (!safeEqual(sigB64, signPayload(payloadB64))) {
    return { valid: false, type: "none", expiresAt: null };
  }

  let payload: LicensePayload;
  try {
    payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8")) as LicensePayload;
  } catch {
    return { valid: false, type: "none", expiresAt: null };
  }

  const expiresAt = payload.exp ? new Date(payload.exp) : null;
  if (expiresAt && Date.now() > expiresAt.getTime()) {
    return { valid: false, type: payload.type, expiresAt };
  }

  return {
    valid: true,
    type: payload.type,
    company: payload.company,
    expiresAt,
  };
}

export async function getActiveLicense(): Promise<LicenseStatus> {
  if (_cache && Date.now() - _cache.at < CACHE_TTL_MS) return _cache.status;

  // Priority 1: env var (Docker / air-gapped installs set this at deploy time)
  const envKey = process.env.EXSIEM_LICENSE_KEY?.trim();
  if (envKey) {
    const status = validateKey(envKey);
    _cache = { status, at: Date.now() };
    return status;
  }

  // Priority 2: key previously activated via the UI and stored in DB
  try {
    const [row] = await db
      .select()
      .from(systemSettings)
      .where(eq(systemSettings.key, "license_key"))
      .limit(1);
    if (row?.value) {
      const status = validateKey(row.value);
      _cache = { status, at: Date.now() };
      return status;
    }
  } catch (err) {
    log.error("Failed to read license from DB", {
      error: err instanceof Error ? err.message : String(err),
    });
  }

  const none: LicenseStatus = { valid: false, type: "none", expiresAt: null };
  _cache = { status: none, at: Date.now() };
  return none;
}

export async function activateLicense(key: string): Promise<LicenseStatus> {
  const status = validateKey(key);
  if (!status.valid) return status;

  await db
    .insert(systemSettings)
    .values({ key: "license_key", value: key.trim(), updatedAt: new Date() })
    .onConflictDoUpdate({
      target: systemSettings.key,
      set: { value: key.trim(), updatedAt: new Date() },
    });

  _cache = null; // force re-read on next request
  // v13 QA #7: tell the cluster primary to fan this invalidation out to
  // every other worker — without it, the other workers keep the stale
  // "no license" cache and 402 every log until the 5-minute TTL expires.
  // Wrapped in try/catch because process.send is undefined when running
  // outside cluster mode (dev / single-process) — fine to no-op there.
  try { process.send?.({ type: "LICENSE_CACHE_INVALIDATE" }); } catch { /* not in cluster */ }
  return status;
}

export function invalidateLicenseCache(): void {
  _cache = null;
}

// Workers wire this up at boot — primary broadcasts LICENSE_CACHE_INVALIDATE
// after one worker activates a key, every other worker drops its cache and
// re-reads from DB on the next license check.
if (typeof process !== "undefined" && process.on) {
  process.on("message", (msg: any) => {
    if (msg?.type === "LICENSE_CACHE_INVALIDATE") _cache = null;
  });
}

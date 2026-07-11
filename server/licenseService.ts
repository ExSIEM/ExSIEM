import { createPublicKey, verify as ed25519Verify, createHmac, timingSafeEqual as cryptoTimingSafeEqual } from "crypto";
import { createChildLogger } from "./logger";
import { db } from "./db";
import { systemSettings } from "../shared/schema";
import { eq } from "drizzle-orm";

const log = createChildLogger("license");

// ── Ed25519 verification public key (PEM SPKI form) ──────────────────────────
// The matching PRIVATE key lives offline with the operator and is used by
// tools/mint-license.cjs to issue licenses. Anyone with the source can verify
// licenses but cannot forge them — replaces the symmetric HMAC scheme where
// the verifying secret was also the signing secret.
const LICENSE_PUBLIC_KEY_PEM = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA1HEYIUc6XptMocrMcqOarmjbZGPWK3kuti4hRCtUVvE=
-----END PUBLIC KEY-----`;

const _licensePublicKey = createPublicKey({ key: LICENSE_PUBLIC_KEY_PEM, format: "pem" });

// ── Legacy HMAC support (EXS1- format) ───────────────────────────────────────
// Pre-Ed25519 licenses verified with a shared HMAC secret. Kept so installs
// that activated an older key keep working after upgrade. Only honored when
// EXSIEM_LICENSE_LEGACY_SECRET is set in the environment — the previous
// in-source default secret is gone so a repo leak no longer mints valid keys.
function legacyHmacSign(payloadB64: string): string | null {
  const secret = process.env.EXSIEM_LICENSE_LEGACY_SECRET;
  if (!secret) return null;
  return createHmac("sha256", secret).update(payloadB64).digest("base64url");
}

function safeEqual(a: string, b: string): boolean {
  const aBuf = Buffer.from(a);
  const bBuf = Buffer.from(b);
  if (aBuf.length !== bBuf.length) {
    cryptoTimingSafeEqual(aBuf, aBuf);
    return false;
  }
  return cryptoTimingSafeEqual(aBuf, bBuf);
}

// ── Payload shape ────────────────────────────────────────────────────────────
// A license is base64url({payload}).base64url(signature). The Ed25519 form is
// prefixed EXS2-; the legacy HMAC form is EXS1-.
//
// type: "support" is a short-lived (≤7d) license you mint when you need to
// access a customer's install for support work. There is no compiled-in
// support key any more — the override is signed, expires, and shows up in
// the audit log like any other activation.
interface LicensePayload {
  type: "support" | "enterprise" | "professional" | "starter" | "airgap";
  iat: number;        // issued-at, epoch ms
  exp: number | null; // expiry, epoch ms (null = perpetual)
  company?: string;
  features?: string[];
  maxTenants?: number;
  maxEps?: number;
}

export interface LicenseStatus {
  valid: boolean;
  type: "support" | "enterprise" | "professional" | "starter" | "airgap" | "dev" | "none";
  company?: string;
  expiresAt: Date | null;
  features?: string[];
  maxTenants?: number;
  maxEps?: number;
  source?: "env" | "db";
}

let _cache: { status: LicenseStatus; at: number } | null = null;
const CACHE_TTL_MS = 5 * 60 * 1000;

// NOTE: the old EXSIEM_LICENSE_DEV_MODE bypass was removed when feature gating
// was removed (see LICENSING.md — GPLv2, no gating). Nothing blocks on license
// state any more, so a bypass has nothing to bypass; it only made
// /api/license/status report a fictitious "dev" tier instead of the truth.
// Status now always reflects the actual configured key (or its absence), and
// stale EXSIEM_LICENSE_DEV_MODE entries in old .env files are simply ignored.

// ── Static override key ──────────────────────────────────────────────────────
// An operator-chosen activation string that validates as a perpetual enterprise
// license, for satisfying the leftover activation screen without minting a signed
// key. ExSIEM is GPLv2 free software with no feature gating, so this unlocks
// nothing that isn't already free — it is a pure convenience.
//
// NO compiled-in default: this is ONLY active when the operator explicitly sets
// EXSIEM_STATIC_KEY. A publicly-known in-source string that mints a valid
// enterprise license would (a) contradict the invariant established above — that
// no in-source key can validate, so a repo leak can't produce a working key — and
// (b) be a latent backdoor if feature-gating is ever reintroduced. An unset value
// disables the override entirely.
const STATIC_OVERRIDE_KEY = process.env.EXSIEM_STATIC_KEY?.trim() || "";

// ── Verification ─────────────────────────────────────────────────────────────
export function validateKey(key: string): LicenseStatus {
  if (!key || typeof key !== "string") {
    return { valid: false, type: "none", expiresAt: null };
  }
  const k = key.trim();

  // Static override key — accepted as a perpetual enterprise license ONLY when the
  // operator has explicitly configured EXSIEM_STATIC_KEY (empty ⇒ override off).
  if (STATIC_OVERRIDE_KEY && safeEqual(k, STATIC_OVERRIDE_KEY)) {
    return {
      valid: true,
      type: "enterprise",
      company: "ExSIEM (self-hosted)",
      expiresAt: null,
    };
  }

  // Ed25519-signed license (current format)
  if (k.startsWith("EXS2-")) {
    return verifyEd25519(k.slice(5));
  }

  // Legacy HMAC license — only honored if EXSIEM_LICENSE_LEGACY_SECRET is set
  if (k.startsWith("EXS1-")) {
    return verifyLegacyHmac(k.slice(5));
  }

  return { valid: false, type: "none", expiresAt: null };
}

function verifyEd25519(rest: string): LicenseStatus {
  const dot = rest.lastIndexOf(".");
  if (dot === -1) return { valid: false, type: "none", expiresAt: null };

  const payloadB64 = rest.slice(0, dot);
  const sigB64 = rest.slice(dot + 1);

  let sigBuf: Buffer;
  try {
    sigBuf = Buffer.from(sigB64, "base64url");
  } catch {
    return { valid: false, type: "none", expiresAt: null };
  }

  const payloadBuf = Buffer.from(payloadB64, "utf8");
  let ok = false;
  try {
    ok = ed25519Verify(null, payloadBuf, _licensePublicKey, sigBuf);
  } catch {
    return { valid: false, type: "none", expiresAt: null };
  }
  if (!ok) return { valid: false, type: "none", expiresAt: null };

  let payload: LicensePayload;
  try {
    payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8")) as LicensePayload;
  } catch {
    return { valid: false, type: "none", expiresAt: null };
  }

  const expiresAt = payload.exp ? new Date(payload.exp) : null;
  if (expiresAt && Date.now() > expiresAt.getTime()) {
    return { valid: false, type: payload.type as any, expiresAt };
  }

  return {
    valid: true,
    type: payload.type as any,
    company: payload.company,
    expiresAt,
    features: payload.features,
    maxTenants: payload.maxTenants,
    maxEps: payload.maxEps,
  };
}

function verifyLegacyHmac(rest: string): LicenseStatus {
  const dot = rest.lastIndexOf(".");
  if (dot === -1) return { valid: false, type: "none", expiresAt: null };

  const payloadB64 = rest.slice(0, dot);
  const sigB64 = rest.slice(dot + 1);

  const expected = legacyHmacSign(payloadB64);
  if (!expected || !safeEqual(sigB64, expected)) {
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
    return { valid: false, type: payload.type as any, expiresAt };
  }

  return {
    valid: true,
    type: payload.type as any,
    company: payload.company,
    expiresAt,
    features: payload.features,
    maxTenants: payload.maxTenants,
    maxEps: payload.maxEps,
  };
}

export async function getActiveLicense(): Promise<LicenseStatus> {
  if (_cache && Date.now() - _cache.at < CACHE_TTL_MS) return _cache.status;

  // Priority 1: env var (Docker / air-gapped installs set this at deploy time).
  // Only short-circuit on a VALID env key. A stale/typo'd/expired env key used to
  // be cached and returned unconditionally, masking a validly-activated DB key —
  // so `/api/license/status` and the maintenance-monitor probe kept reporting
  // unlicensed/expired (a false "License expired" critical health alert) even
  // after the operator activated a good key in the UI. Fall through on invalid.
  const envKey = process.env.EXSIEM_LICENSE_KEY?.trim();
  if (envKey) {
    const status = validateKey(envKey);
    if (status.valid) {
      status.source = "env";
      _cache = { status, at: Date.now() };
      return status;
    }
    log.warn("EXSIEM_LICENSE_KEY is set but invalid/expired — falling back to the DB-activated license");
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
      if (status.valid) status.source = "db";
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

  _cache = null;
  // Tell the cluster primary to fan this invalidation out to every other
  // worker — without it they keep the stale "no license" cache and 402
  // every log until the 5-minute TTL expires.
  try { process.send?.({ type: "LICENSE_CACHE_INVALIDATE" }); } catch { /* not in cluster */ }
  return status;
}

export function invalidateLicenseCache(): void {
  _cache = null;
}

// Workers wire this up at boot — primary broadcasts LICENSE_CACHE_INVALIDATE
// after one worker activates a key; every other worker drops its cache and
// re-reads from DB on the next license check.
if (typeof process !== "undefined" && process.on) {
  process.on("message", (msg: any) => {
    if (msg?.type === "LICENSE_CACHE_INVALIDATE") _cache = null;
  });
}

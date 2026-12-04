import { createPublicKey, verify as ed25519Verify } from "crypto";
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

// ── Payload shape ────────────────────────────────────────────────────────────
// A key is base64url({payload}).base64url(signature), prefixed EXS2-.
//
// ExSIEM issues exactly ONE kind of key, and it is entirely OPTIONAL:
// a short-lived SUPPORT ACCESS grant that a customer activates when they want
// help with their install. It unlocks nothing — the product is AGPLv3 and fully
// functional with no key, forever (see LICENSING.md). It is a consent record:
// signed, always expiring, and audit-logged like any other activation.
//
// The commercial-tier machinery that used to live here (enterprise /
// professional / starter / airgap, plus `features[]`, `maxTenants`, `maxEps`)
// has been removed. Nothing ever read those fields, so they were a promise the
// code did not keep — and the only paid ExSIEM offering is managed hosting on
// ExSIEM Cloud, which is metered by that infrastructure rather than by anything
// in this repository.
interface LicensePayload {
  type: "support";
  iat: number;        // issued-at, epoch ms
  exp: number | null; // expiry, epoch ms (null = no expiry — not issued in practice)
  company?: string;   // free-text label, e.g. "Acme support call #4711"
}

export interface LicenseStatus {
  /** True only while an OPTIONAL support-access grant is live. Never gates anything. */
  valid: boolean;
  type: "support" | "none";
  company?: string;
  expiresAt: Date | null;
  source?: "env" | "db";
}

let _cache: { status: LicenseStatus; at: number } | null = null;
const CACHE_TTL_MS = 5 * 60 * 1000;

// NOTE: the old EXSIEM_LICENSE_DEV_MODE bypass was removed when feature gating
// was removed (see LICENSING.md — AGPLv3, no gating). Nothing blocks on license
// state any more, so a bypass has nothing to bypass; it only made
// /api/license/status report a fictitious "dev" tier instead of the truth.
// Status now always reflects the actual configured key (or its absence), and
// stale EXSIEM_LICENSE_DEV_MODE entries in old .env files are simply ignored.

// ── Verification ─────────────────────────────────────────────────────────────
export function validateKey(key: string): LicenseStatus {
  if (!key || typeof key !== "string") {
    return { valid: false, type: "none", expiresAt: null };
  }
  const k = key.trim();

  // The only key ExSIEM issues: an Ed25519-signed, expiring support-access grant.
  //
  // The EXSIEM_STATIC_KEY override and the legacy EXS1- HMAC scheme are gone.
  // Both existed only to satisfy the old activation screen with a perpetual
  // "enterprise" license; with the commercial tiers removed they unlock nothing,
  // and a second signing scheme is one more way to get verification wrong. A
  // pre-existing EXS1 key now simply reports as no active support grant, which is
  // the truth — it never gated anything.
  if (k.startsWith("EXS2-")) {
    return verifyEd25519(k.slice(5));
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

  // "Always expiring" is the contract: a null/0/NaN exp used to skip the
  // expiry check entirely and admit a perpetual key.
  const expiresAt = Number.isFinite(payload.exp as number) && (payload.exp as number) > 0 ? new Date(payload.exp as number) : null;
  if (!expiresAt || Date.now() > expiresAt.getTime()) {
    return { valid: false, type: "none", expiresAt };
  }

  // A validly-signed key of any OTHER type is a legacy commercial license. It is
  // not forged — it simply no longer means anything, so report it honestly as no
  // active support grant rather than inventing a tier the product does not have.
  if (payload.type !== "support") {
    return { valid: false, type: "none", expiresAt };
  }

  return {
    valid: true,
    type: "support",
    company: payload.company,
    expiresAt,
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
  // worker — without it they keep the stale "no support grant" cache and
  // report it on /api/license/status until the 5-minute TTL expires,
  // depending on which worker serves the read.
  try { process.send?.({ type: "LICENSE_CACHE_INVALIDATE" }); } catch { /* not in cluster */ }
  return status;
}

/**
 * End an active support grant immediately, before its expiry.
 *
 * Withdrawing consent is the other half of granting it. Without this the only
 * ways to end support access early were editing `system_settings` by hand or
 * waiting out the remaining time — up to 7 days.
 *
 * Returns whether a stored key was actually removed, so the caller can tell an
 * operator who revoked something from one who revoked nothing. Note this clears
 * the DB-activated key only: a grant supplied via EXSIEM_LICENSE_KEY lives in
 * the deployment's environment and has to be removed there, which the status
 * response reports via `source` so the UI can say so rather than offering a
 * button that would appear to do nothing.
 */
export async function deactivateLicense(): Promise<{ removed: boolean }> {
  const deleted = await db
    .delete(systemSettings)
    .where(eq(systemSettings.key, "license_key"))
    .returning({ key: systemSettings.key });

  _cache = null;
  // Every other worker holds its own 5-minute cache, so without this fan-out a
  // revoked grant would keep reporting as live on 7 of 8 workers depending on
  // which one served the read.
  try { process.send?.({ type: "LICENSE_CACHE_INVALIDATE" }); } catch { /* not in cluster */ }
  return { removed: deleted.length > 0 };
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

/**
 * Authentication for the legacy BindPlane / Fluent Bit ingest endpoints.
 *
 * WHAT WAS WRONG. `POST /api/bindplane/logs/:agentId` and
 * `/api/fluentbit/logs/:agentId` authenticated by validating that the path
 * segment looked like a UUID and then looking up the tenant that owned it. That
 * UUID was the entire credential — there was no header secret, no HMAC, no
 * nonce, no mTLS, and nothing hashed at rest. Meanwhile every tenant read
 * returned the value, so any authenticated user could obtain a credential that
 * submits forged events into that tenant's evidence store, and a SIEM whose
 * evidence can be forged is not evidence.
 *
 * Guessing was never the threat. A credential carried in a URL PATH leaks by
 * design: reverse-proxy and load-balancer access logs record the full path,
 * browsers keep it in history, screenshots and support bundles capture it, and
 * operators paste it into tickets when a collector misbehaves. Disclosure and
 * replay is the attack, and it needed no cleverness at all.
 *
 * WHAT THIS DOES. The agent ID stays in the path as a non-secret IDENTIFIER, and
 * the credential moves to a header:
 *
 *     X-API-Key: <secret>          or      Authorization: Bearer <secret>
 *
 * Only `sha256(secret)` is stored (`tenants.forwarder_secret_hash`), compared in
 * constant time. The raw value is returned once, at generation, and never again —
 * the same contract as the platform's API keys.
 *
 * THE LEGACY WINDOW, and why it is dated. Requiring the header the moment an
 * operator upgraded would break every already-deployed forwarder — silently,
 * since ingest failure is a background condition, and on the one component
 * whose job is to not lose events. So the first version of this module let a
 * tenant with NO secret keep ingesting on the identifier alone, indefinitely,
 * with an hourly warning, until EXSIEM_REQUIRE_FORWARDER_SECRET=true closed the
 * window fleet-wide. The 2.1313.0 audit rated that default a release blocker
 * (H-02): a leaked path identifier was still, by default, enough to inject
 * events into a tenant.
 *
 * The default is now to REFUSE an unconfigured tenant. Compatibility survives as
 * a tenant-scoped exception that expires: `tenants.forwarder_legacy_until`. A
 * tenant inside its window ingests on the identifier alone and is warned
 * hourly (louder in the last week); a tenant outside it is refused with the
 * two endpoints that fix it in the message. migrations/0034 grants 30 days to
 * tenants that exist at upgrade time, so the upgrade itself stops no collector;
 * an admin can grant at most MAX_LEGACY_WINDOW_DAYS more, audited, and the
 * superadmin inventory (GET /api/admin/forwarder-auth-inventory) lists every
 * tenant still inside one. Setting a secret ends the window for good — there is
 * no path back once a secret exists, which is what makes this a window and not
 * a bypass. EXSIEM_REQUIRE_FORWARDER_SECRET=true still refuses every
 * unconfigured tenant at once, windows included: the emergency cut-off.
 *
 * #StumpIndustriesLLC;)
 */
import { createHash, randomBytes, timingSafeEqual } from "crypto";
import type { Request } from "express";
import { createChildLogger } from "./logger";

const log = createChildLogger("forwarder-auth");

/** sha256 hex of a raw forwarder secret. Only this is ever persisted. */
export function hashForwarderSecret(raw: string): string {
  return createHash("sha256").update(raw).digest("hex");
}

/** A new forwarder secret: the raw value (shown once) and the hash to store. */
export function generateForwarderSecret(): { rawSecret: string; secretHash: string } {
  // 32 bytes of CSPRNG entropy, prefixed so it is recognisable in a config file
  // and greppable in a leak.
  const rawSecret = `exsfwd_${randomBytes(32).toString("base64url")}`;
  return { rawSecret, secretHash: hashForwarderSecret(rawSecret) };
}

/** The secret a collector presented, from either accepted header. */
export function presentedSecret(req: Request): string | null {
  const headerKey = req.headers["x-api-key"];
  if (typeof headerKey === "string" && headerKey.trim()) return headerKey.trim();
  const auth = req.headers.authorization;
  if (typeof auth === "string") {
    const m = /^Bearer\s+(.+)$/i.exec(auth.trim());
    if (m?.[1]) return m[1].trim();
  }
  return null;
}

/** Constant-time hash comparison — a length-safe wrapper around timingSafeEqual. */
function hashesMatch(a: string, b: string): boolean {
  const ba = Buffer.from(a, "utf8"), bb = Buffer.from(b, "utf8");
  if (ba.length !== bb.length) return false;
  return timingSafeEqual(ba, bb);
}

/**
 * True when EVERY unconfigured tenant must be refused, legacy windows included.
 * This is the fleet-wide emergency cut-off; it no longer has an "off" side,
 * because the default is already to refuse — the per-tenant window is the only
 * way identifier-only ingest is admitted.
 */
export function forwarderSecretRequired(): boolean {
  return /^(1|true|yes|on)$/i.test(process.env.EXSIEM_REQUIRE_FORWARDER_SECRET ?? "");
}

/** The longest legacy window an admin may grant in one call. */
export const MAX_LEGACY_WINDOW_DAYS = 90;

/** Warnings escalate to errors inside this many days of a window closing. */
export const LEGACY_WINDOW_EXPIRY_NOTICE_DAYS = 7;

/** The tenant fields this module reads; a full tenant row satisfies it. */
export interface ForwarderTenant {
  id: string;
  forwarderSecretHash?: string | null;
  forwarderLegacyUntil?: Date | string | null;
}

/** The instant a tenant's legacy window closes, or null when it has none. */
export function legacyWindowEndsAt(tenant: Pick<ForwarderTenant, "forwarderLegacyUntil">): Date | null {
  const raw = tenant.forwarderLegacyUntil;
  if (!raw) return null;
  const d = raw instanceof Date ? raw : new Date(raw);
  return Number.isFinite(d.getTime()) ? d : null;
}

/** True while a tenant's dated legacy window is still open. */
export function legacyWindowActive(tenant: Pick<ForwarderTenant, "forwarderLegacyUntil">, now: number = Date.now()): boolean {
  const ends = legacyWindowEndsAt(tenant);
  return ends !== null && ends.getTime() > now;
}

export type ForwarderAuthMode = "secret" | "legacy-window" | "refusing";

/**
 * How a tenant's forwarders authenticate right now, for the inventory. The
 * same decision authenticateForwarder makes, minus the presented header.
 */
export function forwarderAuthMode(tenant: ForwarderTenant, now: number = Date.now()): ForwarderAuthMode {
  if (typeof tenant.forwarderSecretHash === "string" && tenant.forwarderSecretHash.length > 0) return "secret";
  if (!forwarderSecretRequired() && legacyWindowActive(tenant, now)) return "legacy-window";
  return "refusing";
}

export type ForwarderAuthResult =
  | { ok: true; mode: "secret" }
  | { ok: true; mode: "legacy-identifier-only"; windowEndsAt: Date }
  | { ok: false; status: 401 | 403; message: string;
      reason: "secret_missing" | "secret_invalid" | "fleet_cutoff" | "no_window" | "window_expired" };

/**
 * Authenticate a legacy forwarder request against its tenant.
 *
 * `tenant` is the row already resolved from the path identifier — resolution is
 * lookup, not authentication, which is precisely the conflation this fixes.
 */
export function authenticateForwarder(
  req: Request,
  tenant: ForwarderTenant,
  forwarder: "bindplane" | "fluentbit",
): ForwarderAuthResult {
  const configured = typeof tenant.forwarderSecretHash === "string" && tenant.forwarderSecretHash.length > 0;
  const presented = presentedSecret(req);

  if (configured) {
    if (!presented) {
      return { ok: false, status: 401, reason: "secret_missing", message: "This tenant requires a forwarder secret. Send it as X-API-Key or Authorization: Bearer." };
    }
    if (!hashesMatch(hashForwarderSecret(presented), tenant.forwarderSecretHash as string)) {
      log.warn(`${forwarder}: rejected an invalid forwarder secret for tenant ${tenant.id}`);
      return { ok: false, status: 403, reason: "secret_invalid", message: "Invalid forwarder secret." };
    }
    return { ok: true, mode: "secret" };
  }

  // No secret configured for this tenant. The default is to refuse; only a
  // dated window admits the identifier alone, and the fleet cut-off overrides
  // even that.
  if (forwarderSecretRequired()) {
    return {
      ok: false,
      status: 401,
      reason: "fleet_cutoff",
      message: "EXSIEM_REQUIRE_FORWARDER_SECRET is set and this tenant has no forwarder secret. " +
               "Generate one at POST /api/tenants/:id/forwarder-secret and configure the collector to send it.",
    };
  }

  const windowEndsAt = legacyWindowEndsAt(tenant);
  if (!windowEndsAt || windowEndsAt.getTime() <= Date.now()) {
    log.warn(`${forwarder}: refused identifier-only ingest for tenant ${tenant.id} — no forwarder secret and ${windowEndsAt ? `its legacy window closed at ${windowEndsAt.toISOString()}` : "no legacy window"}`);
    return {
      ok: false,
      status: 401,
      reason: windowEndsAt ? "window_expired" : "no_window",
      message: (windowEndsAt
        ? `This tenant's legacy window closed at ${windowEndsAt.toISOString()} and it has no forwarder secret. `
        : "This tenant has no forwarder secret. ") +
        "Generate one at POST /api/tenants/:id/forwarder-secret and configure the collector to send it as X-API-Key. " +
        `A collector that cannot be reconfigured yet can be given a dated exception at POST /api/tenants/:id/forwarder-legacy-window (at most ${MAX_LEGACY_WINDOW_DAYS} days).`,
    };
  }

  // Inside the window. A presented-but-unverifiable secret is NOT an error
  // here: a collector may have been configured ahead of the tenant. It is also
  // not a pass — nothing checked it — so the mode reported is the honest one.
  warnLegacyOnce(tenant.id, forwarder, windowEndsAt);
  return { ok: true, mode: "legacy-identifier-only", windowEndsAt };
}

// One warning per tenant/forwarder per hour. A collector posts continuously, so
// an unthrottled deprecation warning would itself become the outage. Inside the
// last week of a window the line is an error, not a warning: what follows the
// window is refused ingest, and that should not be the first anyone hears of it.
const _warned = new Map<string, number>();
const WARN_INTERVAL_MS = 60 * 60 * 1000;
function warnLegacyOnce(tenantId: string, forwarder: string, windowEndsAt: Date): void {
  const key = `${tenantId}:${forwarder}`;
  const now = Date.now();
  const last = _warned.get(key) ?? 0;
  if (now - last < WARN_INTERVAL_MS) return;
  _warned.set(key, now);
  const daysLeft = (windowEndsAt.getTime() - now) / 86_400_000;
  const line =
    `${forwarder} ingest for tenant ${tenantId} is authenticating on the URL-path agent ID alone — ` +
    `a credential that leaks through proxy logs, browser history and support bundles. ` +
    `Its legacy window closes ${windowEndsAt.toISOString()} (${daysLeft.toFixed(1)} days), after which ingest is REFUSED. ` +
    `Generate a forwarder secret (POST /api/tenants/${tenantId}/forwarder-secret) and set X-API-Key on the collector before then.`;
  if (daysLeft <= LEGACY_WINDOW_EXPIRY_NOTICE_DAYS) log.error(line);
  else log.warn(line);
}

/** Test/ops hook: forget the warn throttle. */
export function _resetForwarderWarnThrottle(): void { _warned.clear(); }

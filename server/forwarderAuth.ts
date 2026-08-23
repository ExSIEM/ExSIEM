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
 * THE DEPRECATION WINDOW, and why it exists. Requiring the header immediately
 * would break every already-deployed forwarder the moment an operator upgraded —
 * silently, since ingest failure is a background condition, and on the one
 * component whose job is to not lose events. So a tenant with NO secret set
 * still ingests on the identifier alone, and says so in the log. Setting a
 * secret makes it mandatory for that tenant from the next request; there is no
 * mixed state and no way to "fall back" once a secret exists, which is what
 * makes this a window rather than a permanent bypass. An operator who wants the
 * window closed fleet-wide before every collector is migrated sets
 * EXSIEM_REQUIRE_FORWARDER_SECRET=true and unconfigured tenants start refusing.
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

/** True when unconfigured tenants must be refused rather than warned about. */
export function forwarderSecretRequired(): boolean {
  return /^(1|true|yes|on)$/i.test(process.env.EXSIEM_REQUIRE_FORWARDER_SECRET ?? "");
}

export type ForwarderAuthResult =
  | { ok: true; mode: "secret" }
  | { ok: true; mode: "legacy-identifier-only" }
  | { ok: false; status: 401 | 403; message: string };

/**
 * Authenticate a legacy forwarder request against its tenant.
 *
 * `tenant` is the row already resolved from the path identifier — resolution is
 * lookup, not authentication, which is precisely the conflation this fixes.
 */
export function authenticateForwarder(
  req: Request,
  tenant: { id: string; forwarderSecretHash?: string | null },
  forwarder: "bindplane" | "fluentbit",
): ForwarderAuthResult {
  const configured = typeof tenant.forwarderSecretHash === "string" && tenant.forwarderSecretHash.length > 0;
  const presented = presentedSecret(req);

  if (configured) {
    if (!presented) {
      return { ok: false, status: 401, message: "This tenant requires a forwarder secret. Send it as X-API-Key or Authorization: Bearer." };
    }
    if (!hashesMatch(hashForwarderSecret(presented), tenant.forwarderSecretHash as string)) {
      log.warn(`${forwarder}: rejected an invalid forwarder secret for tenant ${tenant.id}`);
      return { ok: false, status: 403, message: "Invalid forwarder secret." };
    }
    return { ok: true, mode: "secret" };
  }

  // No secret configured for this tenant.
  if (forwarderSecretRequired()) {
    return {
      ok: false,
      status: 401,
      message: "EXSIEM_REQUIRE_FORWARDER_SECRET is set and this tenant has no forwarder secret. " +
               "Generate one at POST /api/tenants/:id/forwarder-secret and configure the collector to send it.",
    };
  }

  // A presented-but-unverifiable secret is NOT an error here: a collector may
  // have been configured ahead of the tenant. It is also not a pass — nothing
  // checked it — so the mode reported is the honest one.
  warnLegacyOnce(tenant.id, forwarder);
  return { ok: true, mode: "legacy-identifier-only" };
}

// One warning per tenant/forwarder per hour. A collector posts continuously, so
// an unthrottled deprecation warning would itself become the outage.
const _warned = new Map<string, number>();
const WARN_INTERVAL_MS = 60 * 60 * 1000;
function warnLegacyOnce(tenantId: string, forwarder: string): void {
  const key = `${tenantId}:${forwarder}`;
  const now = Date.now();
  const last = _warned.get(key) ?? 0;
  if (now - last < WARN_INTERVAL_MS) return;
  _warned.set(key, now);
  log.warn(
    `${forwarder} ingest for tenant ${tenantId} is authenticating on the URL-path agent ID alone — ` +
    `a credential that leaks through proxy logs, browser history and support bundles. ` +
    `Generate a forwarder secret (POST /api/tenants/${tenantId}/forwarder-secret) and set X-API-Key on the collector. ` +
    `Set EXSIEM_REQUIRE_FORWARDER_SECRET=true to refuse identifier-only ingest.`,
  );
}

/** Test/ops hook: forget the warn throttle. */
export function _resetForwarderWarnThrottle(): void { _warned.clear(); }

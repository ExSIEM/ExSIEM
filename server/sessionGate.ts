/**
 * Session assurance gate — ONE set of predicates for every channel a browser
 * session can open: ordinary HTTP (auth.ts isAuthenticated), the /ws socket
 * (websocket.ts) and the long-lived SSE streams (liveLogBus.ts).
 *
 * AC-04 (assessment 110): the WebSocket upgrade accepted any signed session that
 * named a user and never asked the questions isAuthenticated asks on HTTP — the
 * tenant MFA gate, the native 12-hour absolute lifetime, the federated token's
 * own validity, and the tenant's idle-timeout / IP-binding policy. A
 * password-only session in an MFA-required tenant, a 13-hour-old native session
 * and an SSO session whose token had expired all received the tenant's live
 * broadcast. The long-lived re-check only confirmed the session still existed.
 *
 * AC-05: the tenant idle-timeout / IP-binding policy was read only on the
 * NATIVE branch of isAuthenticated, so every OIDC/SAML session ignored it.
 *
 * Both are fixed by asking the same questions from the same code. HTTP keeps
 * its one extra power — refreshing an expired OIDC token — and a stream does
 * not: a stream whose backing token expired is closed, and reopens once an
 * ordinary request has refreshed the session.
 *
 * This module is deliberately light (no storage / db import at load time):
 * liveLogBus is on the ingest hot path. The policy store is imported lazily.
 */
import { evaluateMfaGate, type MfaGateVerdict } from "./sessionAssurance";

/** Absolute native-session lifetime regardless of rolling cookie refresh. */
export const MAX_NATIVE_SESSION_MS = 12 * 60 * 60 * 1000;

export interface SessionGateVerdict {
  status: 401 | 403;
  /** Short machine reason, for logs and the WS session_revoked frame. */
  reason: string;
  /** The HTTP response body isAuthenticated has always returned for this case. */
  body: Record<string, unknown>;
  /** The HTTP path destroys the session for lifetime/policy failures (not for MFA). */
  destroySession: boolean;
}

/** The user id a session carries, whichever login path wrote it. */
export function gateSessionUserId(data: any): string | undefined {
  return data?.user?.id
    || data?.passport?.user?.id
    || data?.passport?.user?.claims?.sub
    || data?.nativeUserId
    || undefined;
}

/**
 * Native sessions must carry a numeric `loginAt` (every native login path stamps
 * it). Absent or older than MAX_NATIVE_SESSION_MS → expired. Fail closed.
 */
export function nativeSessionExpired(session: any, now: number = Date.now()): boolean {
  const loginAt = session?.loginAt;
  if (typeof loginAt !== "number" || !Number.isFinite(loginAt) || loginAt <= 0) return true;
  return now - loginAt > MAX_NATIVE_SESSION_MS;
}

/** A federated (passport) principal is valid only while its token is. */
export function federatedPrincipalExpired(principal: any, now: number = Date.now()): boolean {
  const exp = principal?.expires_at;
  if (typeof exp !== "number" || !Number.isFinite(exp)) return true;
  return Math.floor(now / 1000) > exp;
}

/**
 * The instant (ms epoch) after which this session stops satisfying the lifetime
 * gates, so a long-lived channel can close exactly then rather than at its next
 * periodic sweep. undefined when no deadline can be computed (the gate itself
 * already refused such a session).
 */
export function sessionAssuranceDeadline(session: any): number | undefined {
  if (session?.nativeUserId) {
    const loginAt = session?.loginAt;
    return typeof loginAt === "number" ? loginAt + MAX_NATIVE_SESSION_MS : undefined;
  }
  const exp = session?.passport?.user?.expires_at;
  return typeof exp === "number" ? (exp + 1) * 1000 : undefined;
}

export function normalizeGateIp(ip: string | undefined | null): string {
  return String(ip ?? "").replace(/^::ffff:/i, "").trim();
}

/**
 * Tenant idle-timeout + IP-binding policy (server/sessionPolicy.ts), for any
 * session type.
 *
 * `touch: true` is the HTTP behaviour: the first authenticated request binds the
 * IP and every request refreshes lastActivity. A stream does NOT count as
 * activity and does not bind: with IP binding on, a stream whose session has
 * never been bound by an ordinary request is refused (fail closed — the SPA's
 * first API call binds it, and the socket reconnects).
 *
 * A policy-store failure leaves enforcement to getSessionPolicy's own
 * last-known-good fallback; an import failure is logged by the caller and
 * treated as "no policy", matching the long-standing HTTP behaviour so a policy
 * hiccup never locks a tenant out.
 */
export async function sessionPolicyVerdict(
  session: any,
  tenantId: string,
  ip: string | undefined | null,
  opts: { touch: boolean; now?: number; getPolicy?: (tenantId: string) => Promise<{ ipBinding: boolean; idleTimeoutMinutes: number }> },
): Promise<SessionGateVerdict | null> {
  const now = opts.now ?? Date.now();
  const getPolicy = opts.getPolicy ?? (async (t: string) => (await import("./sessionPolicy")).getSessionPolicy(t));
  const policy = await getPolicy(tenantId);
  if (policy.ipBinding) {
    const curIp = normalizeGateIp(ip);
    const boundIp = session?.boundIp as string | undefined;
    if (!boundIp) {
      if (opts.touch) {
        if (session) session.boundIp = curIp;
      } else {
        return {
          status: 401, reason: "session_not_ip_bound", destroySession: false,
          body: { message: "Session is not yet bound to this address; reload to continue.", sessionIpMismatch: true },
        };
      }
    } else if (curIp && boundIp !== curIp) {
      return {
        status: 401, reason: "session_ip_changed", destroySession: true,
        body: { message: "Session IP changed; please log in again.", sessionIpMismatch: true },
      };
    } else if (!curIp && !opts.touch) {
      // A stream must be able to say where it comes from to satisfy IP binding.
      return {
        status: 401, reason: "session_ip_unknown", destroySession: false,
        body: { message: "Session IP could not be verified.", sessionIpMismatch: true },
      };
    }
  }
  if (policy.idleTimeoutMinutes > 0) {
    const idleMs = policy.idleTimeoutMinutes * 60_000;
    const last = session?.lastActivity as number | undefined;
    if (last && now - last > idleMs) {
      return {
        status: 401, reason: "session_idle_timeout", destroySession: true,
        body: { message: "Session timed out due to inactivity, please log in again.", sessionIdleTimeout: true },
      };
    }
    if (opts.touch && session) session.lastActivity = now;
  }
  return null;
}

export interface StreamAssuranceInput {
  session: any;
  /** The user's CURRENT database row (null when the row is gone). */
  dbUser: any;
  /** The tenant the session's user belongs to (dbUser.tenantId || default). */
  tenantId: string;
  /** Client address of the stream, trust-proxy aware. */
  ip?: string | null;
  /** The channel path, for the MFA exemption list (never exempt: /ws, /api/stream/*). */
  path: string;
  now?: number;
  getPolicy?: (tenantId: string) => Promise<{ ipBinding: boolean; idleTimeoutMinutes: number }>;
}

/**
 * Everything isAuthenticated decides about a session, asked for a stream:
 * user present and active, absolute lifetime / federated token validity, the
 * tenant MFA gate, and the tenant session policy. `null` = may stream.
 */
export async function evaluateStreamSessionAssurance(input: StreamAssuranceInput): Promise<SessionGateVerdict | null> {
  const { session, dbUser } = input;
  const now = input.now ?? Date.now();
  if (!session || !gateSessionUserId(session)) {
    return { status: 401, reason: "not_authenticated", destroySession: false, body: { message: "Unauthorized" } };
  }
  if (!dbUser) return { status: 401, reason: "user_missing", destroySession: false, body: { message: "Unauthorized" } };
  if (dbUser.isActive === false) {
    return { status: 403, reason: "user_deactivated", destroySession: false, body: { message: "Account is deactivated. Contact your administrator." } };
  }
  if (session.nativeUserId) {
    if (nativeSessionExpired(session, now)) {
      return { status: 401, reason: "session_expired", destroySession: false, body: { message: "Session expired, please log in again" } };
    }
  } else {
    // Passport-serialised SSO principal (or the legacy top-level session.user,
    // which nothing writes any more — without a token expiry it is refused).
    const principal = session.passport?.user ?? session.user;
    if (federatedPrincipalExpired(principal, now)) {
      return { status: 401, reason: "token_expired", destroySession: false, body: { message: "Unauthorized" } };
    }
  }
  const mfa: MfaGateVerdict | null = evaluateMfaGate({ session, path: input.path, method: "GET" }, dbUser);
  if (mfa) return { status: 403, reason: "mfa_required", destroySession: false, body: mfa as any };
  return sessionPolicyVerdict(session, input.tenantId, input.ip, { touch: false, now, getPolicy: input.getPolicy });
}

/**
 * Client address of a raw upgrade request, computed exactly as Express computes
 * req.ip for a numeric `trust proxy` (auth.ts sets TRUSTED_PROXY_HOPS, default 1):
 * the socket peer followed by X-Forwarded-For right-to-left, skipping `hops`
 * trusted proxies.
 */
export function trustedProxyHops(env: NodeJS.ProcessEnv = process.env): number {
  const n = Number.parseInt(env.TRUSTED_PROXY_HOPS ?? "1", 10);
  return Number.isFinite(n) && n >= 0 ? n : 1;
}
export function upgradeClientIp(req: { headers: Record<string, any>; socket?: { remoteAddress?: string } }, hops: number = trustedProxyHops()): string {
  const xffRaw = req.headers?.["x-forwarded-for"];
  const xff = (Array.isArray(xffRaw) ? xffRaw.join(",") : String(xffRaw ?? ""))
    .split(",").map((s) => s.trim()).filter(Boolean).reverse();
  const addrs = [req.socket?.remoteAddress ?? "", ...xff];
  return normalizeGateIp(addrs[Math.min(hops, addrs.length - 1)]);
}

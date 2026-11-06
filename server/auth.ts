import * as client from "openid-client";
import { createChildLogger } from "./logger";
const authLog = createChildLogger("auth");
import { Strategy, type VerifyFunction } from "openid-client/passport";

import passport from "passport";
import session from "express-session";
import type { Express, RequestHandler, Request } from "express";
import memoize from "memoizee";
import connectPg from "connect-pg-simple";
import { interactivePool } from "./db";
import { storage } from "./storage";
import { auditLog, securityLog, performanceLog, errorLog } from "./logger";
import { SecurityEvents, authLimiter } from "./security";
import { apiKeyEffectiveRole } from "./rbac";
import { PLACEHOLDER_CREDENTIAL_RE } from "./securityHardening";
import { evaluateMfaGate, assuranceForOidcClaims, requireTenantMfaPolicy, isMfaPolicyUnavailable } from "./sessionAssurance";
import { nativeSessionExpired, sessionPolicyVerdict } from "./sessionGate";
import { DEFAULT_TENANT_ID } from "@shared/schema";

// Fail fast at module load when SESSION_SECRET is missing, too short, or an
// obvious low-entropy placeholder. Previously a missing/empty secret survived
// module load and only blew up deep inside express-session on the first request.
// This secret signs both the HTTP session cookie and the WebSocket cookie HMAC,
// so a weak value makes both forgeable.
{
  const secret = process.env.SESSION_SECRET;
  if (!secret || secret.length < 16) {
    throw new Error(
      "SESSION_SECRET must be set to a value of at least 16 characters. " +
      "Generate one with: node -e \"console.log(require('crypto').randomBytes(48).toString('hex'))\"",
    );
  }
  // Reject trivially-weak secrets that meet the length floor but carry almost no
  // entropy: the documented placeholder, and single-/few-distinct-character
  // strings (e.g. "aaaaaaaaaaaaaaaa"). A real random secret always passes.
  const distinct = new Set(secret).size;
  // PLACEHOLDER_CREDENTIAL_RE is the same rule the production security check
  // applies to every other credential; the .env.example value
  // (CHANGEME_run_openssl_rand_base64_64) is 35 chars with 21 distinct
  // characters and passed the two checks below on their own.
  if (/^YOUR_SUPER_SECURE_SESSION_SECRET_HERE/i.test(secret) || PLACEHOLDER_CREDENTIAL_RE.test(secret.trim()) || distinct < 8) {
    throw new Error(
      "SESSION_SECRET is a low-entropy placeholder or repeated-character string. " +
      "Generate a real one with: node -e \"console.log(require('crypto').randomBytes(48).toString('hex'))\"",
    );
  }
  // Below the recommended 32-char floor is accepted (to avoid breaking existing
  // deployments) but warned — this secret protects session and WS-auth integrity.
  if (secret.length < 32) {
    authLog.warn(
      `SESSION_SECRET is only ${secret.length} chars — 32+ is strongly recommended for the value that signs session cookies and the WebSocket auth HMAC.`,
    );
  }
}

function parseUserAgent(ua: string | undefined): string {
  if (!ua) return 'Unknown';
  if (ua.includes('Mobile')) return 'Mobile Browser';
  if (ua.includes('Chrome')) return 'Chrome Desktop';
  if (ua.includes('Firefox')) return 'Firefox Desktop';
  if (ua.includes('Safari')) return 'Safari Desktop';
  if (ua.includes('Edge')) return 'Edge Desktop';
  return 'Desktop Browser';
}

// Resolve the trusted, DB-backed tenant for an auth-event record. The raw IdP
// `claims.tenant_id` is user-influenceable (auth.ts overwrites user.tenantId from
// the DB at verify time for exactly this reason — see the callback below), so
// audit/login/session writes must NOT attribute events by the claim: a forged or
// absent claim would mis-file or silently drop the most security-relevant trail
// entries (login_success/failure/logout). Prefer the DB tenant; only fall back to
// the claim when no DB user resolves (e.g. login_failure for an unknown subject).
async function resolveAuditTenantId(userId: string | undefined, claims: any): Promise<string> {
  if (userId) {
    try {
      const dbUser = await storage.getUser(userId);
      if (dbUser?.tenantId) return dbUser.tenantId;
    } catch {
      // fall through to the claim
    }
  }
  return claims?.tenant_id || "";
}

export async function recordLoginEvent(claims: any, success: boolean, req?: Request, failureReason?: string) {
  try {
    const userId = claims?.sub;
    const email = claims?.email;
    const ip = req?.ip || 'unknown';
    const userAgent = req?.get?.('User-Agent') || 'unknown';
    const auditTenantId = await resolveAuditTenantId(userId, claims);

    let suspicious = false;
    const suspiciousReasons: string[] = [];

    if (userId && success) {
      const recentLogins = await storage.getRecentLoginsByUser(userId, 5);
      if (recentLogins.length > 0) {
        const knownIPs = new Set(recentLogins.map(l => l.ipAddress));
        if (!knownIPs.has(ip) && knownIPs.size > 0) {
          suspicious = true;
          suspiciousReasons.push('Login from new IP address');
        }
      }
    }

    await storage.createLoginEvent({
      userId,
      tenantId: auditTenantId,
      email,
      ipAddress: ip,
      userAgent,
      success,
      failureReason,
      authMethod: 'oidc',
      suspicious,
      suspiciousReasons: suspiciousReasons.length > 0 ? suspiciousReasons : null,
    });

    if (success) {
      await storage.resetFailedAttempts(userId);
    }

    await storage.createSecurityAuditEvent({
      eventType: success ? 'login_success' : 'login_failure',
      severity: success ? 'low' : 'high',
      source: 'authentication',
      description: success ? `User ${email} logged in successfully` : `Failed login attempt for ${email}: ${failureReason}`,
      details: { userId, email, ip, suspicious, suspiciousReasons },
      userId,
      tenantId: auditTenantId,
      ipAddress: ip,
      userAgent,
      outcome: success ? 'success' : 'failure',
    });
  } catch (err) {
    authLog.error(`Failed to record login event: ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack });
  }
}

export async function recordSessionCreation(sessionId: string, userId: string, tenantId: string, req?: Request) {
  try {
    await storage.createSessionAudit({
      sessionId,
      userId,
      tenantId,
      ipAddress: req?.ip || 'unknown',
      userAgent: req?.get?.('User-Agent') || 'unknown',
      deviceInfo: parseUserAgent(req?.get?.('User-Agent')),
    });
    // Enforce the tenant's max-concurrent-sessions cap: revoke the user's oldest
    // sessions beyond the cap (this new one is newest and is kept). No-op when the
    // policy is unset/0. Best-effort — never blocks the login.
    try {
      const { getSessionPolicy, enforceMaxConcurrentSessions } = await import('./sessionPolicy');
      const policy = await getSessionPolicy(tenantId);
      if (policy.maxConcurrentSessions > 0) {
        await enforceMaxConcurrentSessions(userId, policy.maxConcurrentSessions);
      }
    } catch (e: any) {
      authLog.warn(`max-concurrent enforcement skipped: ${e?.message ?? String(e)}`);
    }
  } catch (err) {
    authLog.error(`Failed to record session creation: ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack });
  }
}

const OIDC_ENABLED = !!(process.env.OIDC_DOMAINS);

if (!OIDC_ENABLED) {
  authLog.info("[Auth] OIDC_DOMAINS not set — OIDC SSO disabled, using native auth only");
}

const PRIMARY_AUTH_DOMAIN = OIDC_ENABLED
  ? process.env.OIDC_DOMAINS!.split(",")[0].trim()
  : "";

const getOidcConfig = memoize(
  async () => {
    if (!OIDC_ENABLED) throw new Error("OIDC SSO not configured in this environment");
    return await client.discovery(
      new URL(process.env.ISSUER_URL ?? "https://accounts.google.com"),
      process.env.OIDC_CLIENT_ID!
    );
  },
  { maxAge: 3600 * 1000 }
);

const sessionTtl = 7 * 24 * 60 * 60 * 1000; // 1 week in ms
const pgStore = connectPg(session);
// Use the dedicated INTERACTIVE pool (server/db.ts), NOT a `conString` and NOT
// the analytics main pool. Two reasons:
//   1. A `conString` makes connect-pg-simple spin up its OWN uncounted pg.Pool
//      (pg default max:10/worker), invisible to the F-001 budget → the cluster
//      can silently exceed Postgres max_connections. The interactive pool IS in
//      the budget, so accounting stays correct.
//   2. The session lookup runs on EVERY authenticated request. On the shared
//      main pool it queues behind correlation/dashboard/analytics queries, so
//      under sustained ingest a session read hits connectionTimeoutMillis and
//      every page 500s ("all pages failing to load") — the exact load-test
//      symptom. The interactive pool is reserved for these short, hot queries
//      (+ the health ping), so auth stays responsive no matter how saturated the
//      analytics pool is.
const globalSessionStore = new pgStore({
  pool: interactivePool,
  createTableIfMissing: true,
  ttl: sessionTtl / 1000,        // connect-pg-simple expects seconds
  pruneSessionInterval: 3600,    // prune expired rows every hour (seconds)
  tableName: "sessions",
  // No per-request touch UPDATE. With `rolling: true` every authenticated
  // request used to be TWO Postgres round-trips: SELECT session + UPDATE
  // sessions SET expire=… — and this app's dashboards poll many endpoints on
  // 15-60s timers, so the sessions table saw constant write churn and every
  // API call paid double auth latency under pool contention. Skipping the
  // touch means the STORE row keeps its login-time 7-day expiry instead of
  // sliding; that is strictly longer-lived than the separate 12h absolute
  // session cap enforced in isAuthenticated, so no user is logged out earlier
  // than before. The rolling COOKIE header still refreshes per response.
  disableTouch: true,
});

export function getSessionStore() {
  return globalSessionStore;
}

export function getSession() {
  // Secure cookies require HTTPS. Three explicit outcomes:
  //   COOKIE_SECURE=true  → force Secure ON in ANY env (safe knob for a prod
  //                         deploy that forgot to set NODE_ENV=production, which
  //                         would otherwise silently serve the cookie without
  //                         Secure and expose it to a network MITM/downgrade).
  //   COOKIE_SECURE=false → force OFF, for direct installs over plain HTTP
  //                         (non-Docker, no TLS terminator).
  //   unset               → 'auto': express-session sets Secure per the ACTUAL
  //                         connection (via the `trust proxy` setting below), so
  //                         it is ON behind a TLS proxy (X-Forwarded-Proto=https)
  //                         and OFF over plain HTTP.
  //
  // The default was previously `NODE_ENV === 'production'` (a static boolean).
  // The Quick Start Docker runs NODE_ENV=production over PLAIN HTTP, so that made
  // `secure:true` on a non-TLS connection — and express-session then SUPPRESSES
  // the Set-Cookie header entirely (it won't send a Secure cookie over http),
  // so login "succeeded" server-side but the client never received a session
  // cookie and every subsequent request 401'd. 'auto' keys off the real
  // connection instead, fixing plain-HTTP installs while staying Secure behind
  // TLS. (`app.set("trust proxy", …)` is configured so X-Forwarded-Proto from a
  // TLS terminator like Caddy is honored.)
  const cookieSecure: boolean | 'auto' = process.env.COOKIE_SECURE === 'true'
    ? true
    : process.env.COOKIE_SECURE === 'false'
      ? false
      : 'auto';
  if (cookieSecure === 'auto') {
    authLog.warn(
      "Session cookie Secure flag is 'auto' (set per-connection): ON behind a TLS proxy, OFF over plain HTTP. " +
      "For a direct plain-HTTP install this is expected; over any network path an http session cookie can be captured. " +
      "Set COOKIE_SECURE=true behind TLS to force it, or COOKIE_SECURE=false to silence this note on a trusted LAN.",
    );
  }
  return session({
    secret: process.env.SESSION_SECRET!,
    store: globalSessionStore,
    resave: false,
    saveUninitialized: false,
    rolling: true,               // refresh TTL on every active request
    proxy: true,                 // honor X-Forwarded-Proto (paired with `trust proxy`) so 'auto' Secure works behind a TLS terminator
    cookie: {
      httpOnly: true,
      secure: cookieSecure,
      sameSite: 'lax',
      maxAge: sessionTtl,
    },
  });
}

function updateUserSession(
  user: any,
  tokens: client.TokenEndpointResponse & client.TokenEndpointResponseHelpers
) {
  user.claims = tokens.claims();
  user.access_token = tokens.access_token;
  user.refresh_token = tokens.refresh_token;
  user.expires_at = user.claims?.exp;
}

// JIT-provisioning policy for OIDC self-service logins.
//  - OIDC_ALLOWED_EMAIL_DOMAINS: comma-separated allowlist. Default EMPTY = no
//    restriction (unchanged behavior). When set, a login whose email domain isn't
//    listed is refused — closing open self-provisioning by any account the IdP
//    will authenticate (e.g. any Google account with the default issuer).
//  - OIDC_DEFAULT_ROLE: role for a NEW JIT user. Default "viewer" (fail closed;
//    an admin elevates after first login) instead of the schema default "analyst".
//    Clamped to the low-privilege set so an env typo can't mass-provision admins.
const OIDC_ALLOWED_EMAIL_DOMAINS = (process.env.OIDC_ALLOWED_EMAIL_DOMAINS || "")
  .split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
const OIDC_DEFAULT_ROLE = (() => {
  const r = (process.env.OIDC_DEFAULT_ROLE || "viewer").trim();
  return new Set(["viewer", "analyst", "content_developer"]).has(r) ? r : "viewer";
})();

async function upsertUser(
  claims: any,
) {
  const userId = claims["sub"];
  // Defense-in-depth against SSO account-takeover by email: if the IdP EXPLICITLY marks
  // the asserted email as unverified, do not trust it for account matching/provisioning
  // (an attacker who can set an unverified email at the IdP could otherwise collide with
  // a real user's address). Absent claim (undefined) is allowed — many IdPs don't emit
  // email_verified — because storage.upsertUser additionally refuses to auto-link onto a
  // password account. Only an explicit `false` is rejected.
  if (claims["email"] && claims["email_verified"] === false) {
    throw Object.assign(
      new Error("OIDC login refused: the IdP reports this email as unverified"),
      { code: 'EMAIL_UNVERIFIED' },
    );
  }
  // Optional email-domain allowlist (closes open self-provisioning when set).
  if (OIDC_ALLOWED_EMAIL_DOMAINS.length > 0) {
    const domain = String(claims["email"] || "").split("@")[1]?.toLowerCase() || "";
    if (!domain || !OIDC_ALLOWED_EMAIL_DOMAINS.includes(domain)) {
      throw Object.assign(
        new Error("OIDC login refused: email domain is not permitted"),
        { code: 'DOMAIN_NOT_ALLOWED' },
      );
    }
  }
  const email = claims["email"] || `${userId}@user.local`;
  const userName = [claims["first_name"], claims["last_name"]].filter(Boolean).join(" ") || email || "User";
  
  // Ensure tenant exists for this user (auto-provision for new logins)
  await storage.ensureTenantForUser(userId, `${userName}'s Organization`, email);
  
  // Now upsert the user with the tenant ID. Pass emailVerified so storage can
  // decide whether an email-collision (a DIFFERENT id already owns this email) may
  // rebind that account to this sub — only permitted for an IdP-verified email, so
  // a permissive/rogue IdP omitting email_verified can't take over a real user's
  // account by asserting their address.
  await storage.upsertUser({
    id: userId,
    email: claims["email"],
    firstName: claims["first_name"],
    lastName: claims["last_name"],
    profileImageUrl: claims["profile_image_url"],
  }, { emailVerified: claims["email_verified"] === true, defaultRole: OIDC_DEFAULT_ROLE });
}

export async function setupAuth(app: Express) {
  // Number of trusted reverse-proxy hops in front of the app. Default 1 (the
  // documented nginx install). An operator who exposes the Node port directly
  // (no proxy) MUST set TRUSTED_PROXY_HOPS=0 so req.ip is the real socket peer
  // and X-Forwarded-For can't be spoofed to bypass the registration trusted-IP
  // gate or per-IP rate limits.
  const _hops = Number.parseInt(process.env.TRUSTED_PROXY_HOPS ?? "1", 10);
  app.set("trust proxy", Number.isFinite(_hops) && _hops >= 0 ? _hops : 1);
  // NOTE: session + passport middleware are mounted ONCE, early, in
  // server/index.ts (before any authenticated route). setupAuth() is called
  // later from registerRoutes(), so re-mounting getSession()/passport here ran
  // the whole session+passport stack twice per request — with rolling:true that
  // means a double touch/save and non-deterministic ordering. This function now
  // only sets trust-proxy and registers the passport strategies below.

  if (!OIDC_ENABLED) {
    passport.serializeUser((user: Express.User, cb) => cb(null, user));
    passport.deserializeUser((user: Express.User, cb) => cb(null, user));
    authLog.info("[Auth] OIDC SSO routes skipped — native auth only");
    return;
  }

  const config = await getOidcConfig();

  const verify: VerifyFunction = async (
    tokens: client.TokenEndpointResponse & client.TokenEndpointResponseHelpers,
    verified: passport.AuthenticateCallback
  ) => {
    const startTime = process.hrtime();
    const claims = tokens.claims();
    
    try {
      if (!claims) {
        throw new Error('No claims received from OIDC provider');
      }

      const user: any = {};
      updateUserSession(user, tokens);
      await upsertUser(claims);
      // Stamp the DB-resolved role and tenant onto the session NOW, so
      // authorization (enforceTenantIsolation / requireRole) reads a
      // server-controlled value — never the raw IdP id_token claims, which a
      // user-influenceable IdP attribute could set to "superadmin" or another
      // tenant's id. The rest of the codebase already treats claims.role as
      // untrusted (rbac.ts reads only user.role); this keeps that invariant.
      try {
        const dbUser = await getAuthUserCached(claims.sub);
        if (dbUser) {
          // A deactivated account must not complete OIDC login. Fail closed on an
          // explicit false only (a pre-migration null stays enabled).
          if ((dbUser as any).isActive === false) {
            authLog.warn(`[Auth] OIDC login denied for deactivated user ${claims.sub}`);
            return verified(null, false);
          }
          user.role = dbUser.role;
          user.tenantId = dbUser.tenantId;
        }
      } catch (e: any) {
        authLog.warn(`[Auth] could not resolve DB role/tenant for OIDC user: ${e?.message ?? String(e)}`);
      }
      // Fail CLOSED to the least-privileged role if the DB lookup didn't yield a
      // role. This guarantees user.role is ALWAYS a server-controlled value, so
      // no downstream check that reads `user.role ?? user.claims.role` can ever
      // fall through to the untrusted IdP claim (defense-in-depth for the many
      // reverse-order role reads across the route layer).
      if (!user.role) user.role = "viewer";
      // MFA assurance for the session this principal becomes. `amr`/`acr` are
      // read from the SIGNATURE-VERIFIED id_token claims (tokens.claims()), so
      // an IdP that states it performed MFA is believed exactly as far as the
      // identity is; a password-only context is not satisfied and the session
      // is stepped up in ExSIEM (audit H-01). The tenant policy rides along
      // because this callback never stamped `tenantMfaRequired` on the session
      // the way the native and per-tenant SSO paths do, so the requirement
      // never applied to an env-configured OIDC login at all.
      user.mfaAssurance = assuranceForOidcClaims(claims);
      // THROWS MfaPolicyUnavailableError when the policy could not be read
      // (audit M-01). The catch below turns it into a verified(err) and
      // /api/callback answers 503 + Retry-After: no session is minted on a
      // guess that MFA is not required.
      user.tenantMfaRequired = await requireTenantMfaPolicy(user.tenantId || DEFAULT_TENANT_ID);

      // Log successful authentication
      auditLog(
        SecurityEvents.LOGIN_SUCCESS,
        {
          userId: claims.sub,
          email: claims.email,
          authMethod: 'oidc',
          tokenExpiry: claims.exp,
          timestamp: new Date().toISOString()
        }
      );

      securityLog(
        SecurityEvents.LOGIN_SUCCESS,
        {
          userId: claims.sub,
          email: claims.email,
          authMethod: 'oidc',
          sessionCreated: true
        },
        'low'
      );

      // Log performance metrics for authentication
      const [seconds, nanoseconds] = process.hrtime(startTime);
      const duration = seconds * 1000 + nanoseconds / 1000000;
      performanceLog('oidc_authentication', duration, { userId: claims.sub });
      
      verified(null, user);
    } catch (error) {
      // Log authentication failure
      errorLog(error as Error, { 
        userId: claims?.sub,
        email: claims?.email,
        authMethod: 'oidc'
      });

      auditLog(
        SecurityEvents.LOGIN_FAILURE,
        {
          userId: claims?.sub,
          email: claims?.email,
          authMethod: 'oidc',
          error: error instanceof Error ? error.message : String(error),
          timestamp: new Date().toISOString()
        }
      );

      securityLog(
        SecurityEvents.LOGIN_FAILURE,
        {
          userId: claims?.sub,
          email: claims?.email,
          authMethod: 'oidc',
          error: error instanceof Error ? error.message : String(error)
        },
        'high'
      );

      verified(error as Error, null);
    }
  };

  // Keep track of registered strategies to avoid duplicates
  const registeredStrategies = new Set<string>();

  // Helper function to ensure strategy exists for a domain (dynamic registration)
  const ensureStrategy = (domain: string) => {
    const strategyName = `oidc:${domain}`;
    if (!registeredStrategies.has(strategyName)) {
      const strategy = new Strategy(
        {
          name: strategyName,
          config,
          scope: "openid email profile offline_access",
          callbackURL: `https://${domain}/api/callback`,
        },
        verify,
      );
      passport.use(strategy);
      registeredStrategies.add(strategyName);
      authLog.info(`Registered auth strategy for domain: ${domain}`);
    }
  };

  // Pre-register strategies for known domains
  for (const domain of process.env.OIDC_DOMAINS!.split(",")) {
    ensureStrategy(domain.trim());
  }

  passport.serializeUser((user: Express.User, cb) => cb(null, user));
  passport.deserializeUser((user: Express.User, cb) => cb(null, user));

  app.get("/api/login", authLimiter, (req, res, next) => {
    // Use primary domain for authentication to avoid issues with internal hostnames
    const authDomain = PRIMARY_AUTH_DOMAIN;
    ensureStrategy(authDomain);
    authLog.info(`Login initiated - using auth domain: ${authDomain} (request hostname: ${req.hostname})`);
    passport.authenticate(`oidc:${authDomain}`, {
      prompt: "login consent",
      scope: ["openid", "email", "profile", "offline_access"],
    })(req, res, next);
  });

  app.get("/api/callback", authLimiter, (req, res, next) => {
    const authDomain = PRIMARY_AUTH_DOMAIN;
    ensureStrategy(authDomain);
    authLog.info(`Callback received - using auth domain: ${authDomain} (request hostname: ${req.hostname})`);
    passport.authenticate(`oidc:${authDomain}`, async (err: any, user: any, info: any) => {
      if (err || !user) {
        await recordLoginEvent(info || {}, false, req, err?.message || 'Authentication failed');
        // A tenant MFA policy that could not be READ is not an authentication
        // failure and must not loop the browser back through /api/login: the
        // identity resolved, the SECURITY POLICY did not (audit M-01). Say so
        // with the protocol's retryable answer and mint nothing.
        if (isMfaPolicyUnavailable(err)) {
          authLog.error(`[Auth] OIDC login refused: tenant MFA policy unavailable — ${err?.message ?? String(err)}`);
          res.set("Retry-After", "5");
          return res.status(503).json({
            message: "Sign-in is temporarily unavailable: this tenant's multi-factor policy could not be read, and ExSIEM will not issue a session without it. Try again shortly.",
            code: "mfa_policy_unavailable",
            retryable: true,
          });
        }
        return res.redirect("/api/login");
      }

      req.logIn(user, async (loginErr) => {
        if (loginErr) {
          await recordLoginEvent(user?.claims || {}, false, req, loginErr instanceof Error ? loginErr.message : String(loginErr));
          return res.redirect("/api/login");
        }

        const claims = user.claims;
        const userId = claims?.sub;
        // Use the DB-resolved tenant stamped onto the session at verify time
        // (line ~240), never the untrusted IdP claim, so the session-audit
        // record is filed under the same tenant the authorization layer uses.
        const tenantId = user.tenantId || claims?.tenant_id || "";

        // Record the login + session AFTER regeneration so the session-audit row
        // references the FINAL (post-regenerate) session id — session.regenerate
        // mints a fresh id and discards the old one, so recording beforehand filed
        // the audit under a session id that no longer exists.
        const recordAndRedirect = async () => {
          await recordLoginEvent(claims, true, req);
          await recordSessionCreation(req.sessionID, userId, tenantId, req);
          res.redirect("/");
        };

        if (typeof req.session.regenerate === "function") {
          req.session.regenerate((regenerateErr: any) => {
            if (regenerateErr) {
              authLog.error(`Session regeneration failed: ${(regenerateErr as any)?.message ?? String(regenerateErr)}`, { stack: (regenerateErr as any)?.stack });
              return res.redirect("/login?error=session");
            }
            req.logIn(user, (innerErr: any) => {
              if (innerErr) {
                authLog.error(`Post-regenerate login failed: ${innerErr?.message ?? String(innerErr)}`, { stack: innerErr?.stack });
                return res.redirect("/login?error=session");
              }
              void recordAndRedirect();
            });
          });
        } else {
          void recordAndRedirect();
        }
      });
    })(req, res, next);
  });

  app.get("/api/logout", (req, res) => {
    // This logout is a redirect-based (browser-navigation / OIDC) GET, so unlike
    // the JSON POST /api/auth/logout it can be reached by a cross-site top-level
    // navigation — a CSRF-logout nuisance (SameSite=Lax still sends the cookie on
    // a cross-site navigation). Refuse when the browser tells us the request came
    // from a CROSS-SITE context; genuine same-site links and direct navigations
    // (Sec-Fetch-Site: same-origin / same-site / none) still log out. The header is
    // absent only on very old / non-browser clients, where we fail open (this is a
    // nuisance-only vector, and those clients can't mount the cross-site attack).
    if (req.get("sec-fetch-site") === "cross-site") {
      return res.redirect("/");
    }
    // Handle native session logout
    const nativeUserId = (req.session as any)?.nativeUserId;
    if (nativeUserId) {
      (req.session as any).nativeUserId = undefined;
      req.session.destroy((err) => {
        if (err) authLog.error(`Session destroy error on logout: ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack });
        res.clearCookie('connect.sid');
        res.redirect('/');
      });
      return;
    }

    const user = req.user as any;
    const userId = user?.claims?.sub;
    const userEmail = user?.claims?.email;
    const sessionId = req.sessionID;
    
    if (userId && sessionId) {
      storage.revokeSession(sessionId, userId, 'User logout').catch((err: any) => authLog.error(`Failed to revoke session on logout: ${err?.message ?? String(err)}`, { stack: err?.stack }));
      storage.createSecurityAuditEvent({
        eventType: 'logout',
        severity: 'low',
        source: 'authentication',
        description: `User ${userEmail} logged out`,
        details: { userId, email: userEmail },
        userId,
        tenantId: user?.tenantId || user?.claims?.tenant_id || "",
        ipAddress: req.ip || 'unknown',
        userAgent: req.get?.('User-Agent') || 'unknown',
        outcome: 'success',
      }).catch((err: any) => authLog.error(`Failed to record logout event: ${err?.message ?? String(err)}`, { stack: err?.stack }));
    }
    
    req.logout(() => {
      // Log logout event
      auditLog(
        SecurityEvents.LOGOUT,
        {
          userId,
          email: userEmail,
          sessionEnded: true,
          timestamp: new Date().toISOString()
        },
        undefined,
        req
      );

      securityLog(
        SecurityEvents.LOGOUT,
        {
          userId,
          email: userEmail,
          sessionEnded: true,
          ip: req.ip
        },
        'low',
        user,
        req
      );

      res.redirect(
        client.buildEndSessionUrl(config, {
          client_id: process.env.OIDC_CLIENT_ID!,
          post_logout_redirect_uri: `https://${PRIMARY_AUTH_DOMAIN}`,
        }).href
      );
    });
  });
}

// Short-TTL cache for the per-request auth user re-check. isAuthenticated
// re-fetches the user on EVERY authenticated request to enforce is_active/role —
// a users-table read on the main (analytics) pool. Under sustained ingest that
// pool's query queue backs up, so this per-request read queues behind
// correlation/dashboard queries and every authed request stalls for seconds
// (load test measured /api/auth/user at 1-4s). A few-second cache eliminates the
// per-request query, keeping auth fast and cutting main-pool pressure — the same
// pattern sessionPolicy already uses ("60s cache so isAuthenticated doesn't read
// the DB on every request"). Deactivation/role changes still take effect within
// AUTH_USER_CACHE_TTL_MS; the PRIMARY deactivation control (the user-PATCH
// handler destroys the user's sessions) is unaffected and remains immediate.
// Set AUTH_USER_CACHE_TTL_MS=0 to disable.
const AUTH_USER_CACHE_TTL_MS = Math.max(0, parseInt(process.env.AUTH_USER_CACHE_TTL_MS ?? "5000", 10) || 0);
const AUTH_USER_CACHE_MAX = 20_000;
const _authUserCache = new Map<string, { user: any; at: number }>();
export function invalidateAuthUserCache(id?: string): void {
  if (id) _authUserCache.delete(id);
  else _authUserCache.clear();
}
async function getAuthUserCached(id: string): Promise<any> {
  if (AUTH_USER_CACHE_TTL_MS > 0) {
    const hit = _authUserCache.get(id);
    if (hit && Date.now() - hit.at < AUTH_USER_CACHE_TTL_MS) return hit.user;
  }
  const user = await storage.getUser(id);
  if (AUTH_USER_CACHE_TTL_MS > 0 && user) {
    if (_authUserCache.size >= AUTH_USER_CACHE_MAX) {
      const k = _authUserCache.keys().next().value; // evict oldest (insertion order)
      if (k !== undefined) _authUserCache.delete(k);
    }
    _authUserCache.set(id, { user, at: Date.now() });
  }
  return user;
}

/**
 * Tenant session-policy enforcement (idle timeout + IP binding) for EVERY
 * interactive session type — native, passkey, OIDC, SAML (AC-05). No-op unless
 * an admin configured a policy (default idle 0 / ipBinding false). Exempt logout
 * so a user whose session is idle/rebound can still explicitly end it. Fail OPEN
 * on a policy-module error — a policy hiccup must never lock a tenant out (the
 * store itself keeps enforcing its last-known-good policy, sessionPolicy.ts).
 * Returns true when it answered the request.
 */
async function rejectBySessionPolicy(req: any, res: any, tenantId: string): Promise<boolean> {
  // The whole body is inside the try: a caller awaits this outside its own
  // try (the passport branch), and a rejection there would leave the request
  // hanging (tests/async-handlers-answer-on-throw).
  try {
    if (String(req.path ?? '').startsWith('/api/auth/logout') || String(req.originalUrl ?? '').startsWith('/api/auth/logout')) return false;
    const verdict = await sessionPolicyVerdict(req.session, tenantId, req.ip, { touch: true });
    if (verdict) {
      if (verdict.destroySession) req.session?.destroy?.(() => {});
      res.status(verdict.status).json(verdict.body);
      return true;
    }
  } catch (e: any) {
    authLog.warn(`session-policy enforcement skipped: ${e?.message ?? String(e)}`);
  }
  return false;
}

export const isAuthenticated: RequestHandler = async (req, res, next) => {
  const startTime = process.hrtime();

  // Check native session auth first (username/password login)
  const nativeUserId = (req.session as any)?.nativeUserId;
  if (nativeUserId) {
    // Absolute session expiry — 12 hours regardless of rolling cookie refresh.
    // Fail closed: every legitimate native login/MFA/register path stamps
    // `loginAt`, so a native session missing it is malformed/legacy and must not
    // be allowed to live for the full 1-week rolling cookie TTL. Treat absent
    // loginAt as expired. The predicate is shared with the /ws socket and the
    // SSE streams (server/sessionGate.ts, AC-04) so the channels cannot drift.
    if (nativeSessionExpired(req.session)) {
      req.session.destroy(() => {});
      return res.status(401).json({ message: "Session expired, please log in again" });
    }
    try {
      const dbUser = await getAuthUserCached(nativeUserId);
      if (dbUser) {
        // A deactivated user's live native session must stop working (the PATCH
        // handler also revokes sessions, but this re-check closes the gap if a
        // session survived). Fail closed on explicit false only.
        if ((dbUser as any).isActive === false) {
          req.session.destroy(() => {});
          return res.status(403).json({ message: "Account is deactivated. Contact your administrator." });
        }
        (req as any).user = {
          id: dbUser.id,
          email: dbUser.email,
          firstName: dbUser.firstName,
          lastName: dbUser.lastName,
          profileImageUrl: dbUser.profileImageUrl,
          // A user whose tenant_id is NULL (SSO/SAML partial provisioning, or
          // legacy rows) must fall back to the shared DEFAULT tenant — NOT the
          // user's own id. A self-id "tenant" doesn't exist in the tenants table,
          // so every tenant-FK write (alerts, IOCs on the SOC response routes)
          // 500'd and every tenant-scoped read matched zero rows.
          tenantId: (dbUser as any).tenantId || DEFAULT_TENANT_ID,
          // Fail CLOSED to viewer when the DB role is missing (nullable column;
          // reachable via de-provisioning / partial provisioning / legacy rows),
          // matching the OIDC path above. `|| 'analyst'` fell OPEN, granting a
          // no-role user write/triage access (requireAnalyst) that the same user
          // is denied via OIDC. Normally-created users have 'analyst' stored, so
          // this only changes the missing-role edge.
          role: (dbUser as any).role || 'viewer',
          claims: {
            sub: dbUser.id,
            email: dbUser.email,
            first_name: dbUser.firstName,
            last_name: dbUser.lastName,
          },
          expires_at: Math.floor(Date.now() / 1000) + 3600,
        };
        performanceLog('auth_check', 0, { userId: dbUser.id, method: 'native_session' });

        // Tenant-wide MFA requirement. One predicate (sessionAssurance.ts)
        // decides for this branch AND the passport branch below, from what the
        // SESSION has proven — not from TOTP enrolment alone, which is how a
        // user-verified passkey login (mfaVerified stamped, no TOTP) was being
        // bounced into enrolling a weaker second factor (audit M-03). The
        // exempt paths (mfa-*, logout, /api/auth/user, the policy toggle) live
        // there too; the policy-toggle carve-out is what stops an admin who
        // flipped org-wide MFA on before configuring their own 2FA from locking
        // the whole tenant out with no self-service recovery.
        const mfaGate = evaluateMfaGate(req, dbUser);
        if (mfaGate) return res.status(403).json(mfaGate);

        // Tenant session-policy enforcement (idle timeout + IP binding) — shared
        // with the passport branch below (AC-05) and the streams (AC-04).
        if (await rejectBySessionPolicy(req, res, (req as any).user.tenantId)) return;

        return next();
      }
      // dbUser is falsy → the user genuinely no longer exists → fall through and
      // clear the now-invalid session below.
    } catch (err) {
      // A TRANSIENT error here (DB pool-acquire timeout under load, a brief DB
      // blip) must NOT log the user out. The old code fell through to clearing
      // nativeUserId, which SAVES the session without it — so a momentary hiccup
      // during this per-request re-check permanently ended every active session
      // (observed under load: users 401'd for good after a spike). Leave the
      // session intact and return a retryable 503 instead.
      authLog.error(`Native session user lookup failed: ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack });
      return res.status(503).json({ message: "Temporary error verifying your session, please retry." });
    }
    // Invalid native session (user genuinely not found) - clear it
    (req.session as any).nativeUserId = undefined;
  }

  // Check API key authentication via x-api-key header or Authorization: Bearer <key>
  const apiKeyHeader = req.headers['x-api-key'] as string | undefined;
  const authHeader = req.headers['authorization'] as string | undefined;
  const bearerKey = authHeader?.startsWith('Bearer exsiem_') ? authHeader.substring(7) : undefined;
  const rawApiKey = apiKeyHeader || bearerKey;
  if (rawApiKey) {
    try {
      const { createHash } = await import('crypto');
      const { ipAllowed, recordApiKeyUsage, keyAllowsWriteToPath, keyAllowsReadToPath, apiKeyRateExceeded } = await import('./apiKeyService');
      const hash = createHash('sha256').update(rawApiKey).digest('hex');
      const apiKey = await (storage as any).getApiKeyByHash?.(hash);
      if (apiKey && apiKey.isActive && !apiKey.revokedAt && (!apiKey.expiresAt || apiKey.expiresAt > new Date())) {
        // Per-key source-IP allowlist — reject keys used from outside their
        // permitted network even if the secret is valid (defense against a
        // leaked key being replayed from an unexpected host).
        const clientIp = (req.ip || (req.socket as any)?.remoteAddress || '').replace(/^::ffff:/, '');
        if (!ipAllowed(apiKey.allowedIps, clientIp)) {
          authLog.warn(`API key ${apiKey.keyPrefix} rejected: source ${clientIp} not in allowlist`);
          auditLog(SecurityEvents.UNAUTHORIZED_ACCESS, {
            reason: 'api_key_ip_not_allowed', apiKeyId: apiKey.id, sourceIp: clientIp, tenantId: apiKey.tenantId,
          }, req);
          return res.status(403).json({ message: 'API key not permitted from this IP address' });
        }
        const dbUser = await getAuthUserCached(apiKey.userId);
        if (dbUser) {
          // An API key owned by a deactivated user must stop authenticating —
          // otherwise "deactivate user" leaves a live, directly-usable credential.
          // Fail closed on explicit false only.
          if ((dbUser as any).isActive === false) {
            authLog.warn(`API key ${apiKey.keyPrefix} rejected: owner ${dbUser.id} is deactivated`);
            return res.status(403).json({ message: 'Account is deactivated. Contact your administrator.' });
          }
          // The role a key authenticates with is the LOWER of the owner's
          // current role and the ceiling the key was issued under.
          //
          // Composing the key's tenant with the owner's stored role is what made
          // V89-002: inside a switched MSSP view the caller is clamped to
          // analyst, but a key minted there carried the CUSTOMER's tenant and
          // the OWNER's id, so this line handed back a home administrator scoped
          // to a tenant the grant only ever allowed them to read — persistently,
          // long after the per-request clamp was gone.
          //
          // A key issued before `issued_role` existed carries NULL, and NULL is
          // NOT treated as unlimited: a key whose tenant is not the owner's home
          // tenant could only have come from a switched session, so it is
          // inferred to analyst. A same-tenant legacy key keeps the owner's role,
          // which is what it always meant.
          const ownerRole = ((dbUser as any).role || 'viewer') as string;
          const ownerHomeTenant = (dbUser as any).tenantId ?? null;
          const keyTenant = apiKey.tenantId || ownerHomeTenant || DEFAULT_TENANT_ID;
          const effectiveKeyRole = apiKeyEffectiveRole({
            ownerRole,
            ownerHomeTenantId: ownerHomeTenant,
            keyTenantId: apiKey.tenantId,
            issuedRole: (apiKey as any).issuedRole,
          });
          if (effectiveKeyRole !== ownerRole) {
            authLog.info(`API key ${apiKey.keyPrefix} authenticates as ${effectiveKeyRole} (owner is ${ownerRole}) — the key's issued ceiling applies`);
          }
          (req as any).user = {
            id: dbUser.id,
            email: dbUser.email,
            tenantId: keyTenant,
            // Fail CLOSED to viewer on a missing DB role (see native path / OIDC
            // path); the previous `|| 'analyst'` let a no-role key owner reach
            // write routes the same user is denied via OIDC.
            role: effectiveKeyRole,
            claims: { sub: dbUser.id, email: dbUser.email, tenant_id: apiKey.tenantId },
            expires_at: Math.floor(Date.now() / 1000) + 3600,
          };
          // Expose the authenticating key so requireScope() can enforce scopes.
          (req as any).apiKey = apiKey;
          (req as any).authMethod = 'api_key';
          // Default-deny writes for a restricted (explicit-scope) key unless it
          // holds a write scope that COVERS THE TARGET RESOURCE. Per-route
          // requireScope() covers only a few routes, so without this a key scoped
          // to e.g. write:logs could still mutate SOAR/threat-intel/users. The
          // resource-aware floor maps the path to the write scope(s) that authorize
          // a mutation there (falling back to the coarse "holds any write scope"
          // floor for unmapped paths, so the long tail is unchanged).
          const m = (req.method || 'GET').toUpperCase();
          // Use the FULL path, not req.path. When isAuthenticated runs inside a
          // sub-mounted router (app.use('/api/siem', …) / '/api/soc'), Express strips
          // the mount prefix from req.path, so a mount-relative path like
          // '/correlation-rules' matched NO full-path write rule and silently fell back
          // to the coarse "holds any write scope" floor — defeating per-key resource
          // confinement on every sub-router route. baseUrl+path reconstructs the mount.
          const fullWritePath = (req.baseUrl || '') + (req.path || '');
          if ((m === 'POST' || m === 'PUT' || m === 'PATCH' || m === 'DELETE') && !keyAllowsWriteToPath(apiKey.scopes, fullWritePath)) {
            authLog.warn(`API key ${apiKey.keyPrefix} denied ${m} ${fullWritePath}: scope does not cover this resource`);
            return res.status(403).json({ error: 'insufficient_scope', message: 'This API key does not hold a write scope that covers this resource.' });
          }
          // Default-deny reads of SENSITIVE admin-surface namespaces (users, audit,
          // tenants, api-keys, integrations/config) for a restricted key that lacks a
          // matching read/manage scope. A key authenticates as its owner, so without
          // this a ["read:logs"] key inherited the owner's full read surface and could
          // exfiltrate the user directory / audit trail / connector config. Only these
          // namespaces are gated; all other reads are unchanged (no coarse read-floor),
          // so ordinary scoped integrations keep working.
          if ((m === 'GET' || m === 'HEAD') && !keyAllowsReadToPath(apiKey.scopes, fullWritePath)) {
            authLog.warn(`API key ${apiKey.keyPrefix} denied ${m} ${fullWritePath}: scope does not cover this sensitive resource`);
            return res.status(403).json({ error: 'insufficient_scope', message: 'This API key does not hold a read scope that covers this resource.' });
          }
          // Enforce the per-key rate limit (was stored/advertised but never applied).
          if (apiKeyRateExceeded(apiKey.id, apiKey.rateLimitPerMin, Date.now())) {
            return res.status(429).json({ error: 'rate_limited', message: 'API key per-minute rate limit exceeded.' });
          }
          recordApiKeyUsage(apiKey.id, clientIp, req.headers['user-agent'] as string | undefined);
          performanceLog('auth_check', 0, { userId: dbUser.id, method: 'api_key' });
          return next();
        }
      }
    } catch (err) {
      authLog.warn(`API key auth failed: ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack });
    }
  }

  const user = req.user as any;
  const userId = user?.claims?.sub;
  const userEmail = user?.claims?.email;

  // Check if user is authenticated via OIDC SSO. Guard the method's EXISTENCE
  // first (V71-OPS-001): on any request that reached here without Passport
  // middleware (a fast-lane path, a misordered registration), req.isAuthenticated
  // is undefined and the bare call threw TypeError — surfaced as an unhandled
  // rejection, never an HTTP response, so the caller hung until client timeout.
  // Missing method = not authenticated: a finite 401, not a hang.
  if (typeof (req as any).isAuthenticated !== "function" || !req.isAuthenticated() || !user?.expires_at) {
    // Log unauthorized access attempt
    auditLog(
      SecurityEvents.UNAUTHORIZED_ACCESS,
      {
        userId: userId || 'anonymous',
        email: userEmail || 'unknown',
        reason: 'not_authenticated',
        path: req.path,
        method: req.method,
        timestamp: new Date().toISOString()
      },
      undefined,
      req
    );

    securityLog(
      SecurityEvents.UNAUTHORIZED_ACCESS,
      {
        userId: userId || 'anonymous',
        path: req.path,
        method: req.method,
        reason: 'not_authenticated',
        ip: req.ip
      },
      'medium',
      user,
      req
    );

    return res.status(401).json({ message: "Unauthorized" });
  }

  const now = Math.floor(Date.now() / 1000);
  
  // If token is still valid, proceed
  if (now <= user.expires_at) {
    // Re-stamp role/tenant from the DB on every request (fail-closed), exactly as the
    // native-session and API-key paths do. Without this, an OIDC session's role/tenant
    // are frozen at login for the whole session TTL — a user downgraded or deprovisioned
    // in the DB (offboarding/incident) would retain their old (possibly superadmin /
    // cross-tenant) access, and token refresh silently preserves the stale role.
    let passportDbUser: any = null;
    try {
      const dbUser = await storage.getUser(userId);
      if (!dbUser) return res.status(401).json({ message: "Unauthorized" });
      // Reject a deactivated user every request, matching the native-session and
      // API-key paths — otherwise a still-valid OIDC session survives account
      // deactivation until token expiry (the other paths already close this gap).
      if ((dbUser as any).isActive === false) return res.status(401).json({ message: "Account deactivated" });
      (user as any).role = dbUser.role || "viewer";
      if ((dbUser as any).tenantId) (user as any).tenantId = (dbUser as any).tenantId;
      passportDbUser = dbUser;
    } catch {
      (user as any).role = "viewer";
    }
    // Tenant-wide MFA requirement — the SAME predicate the native branch uses.
    // This branch had no MFA check at all (audit H-01): a password-only SAML or
    // OIDC identity received ordinary access in an MFA-required tenant. The
    // policy comes from the session (or the principal's login-time copy) and
    // the verdict from what THIS session proved: an IdP-asserted second factor
    // (amr/acr/AuthnContext, carried on the principal by the verify) or an
    // in-session step-up. Enrolled users are told to step up, others to enrol.
    const mfaGate = evaluateMfaGate(req, passportDbUser);
    if (mfaGate) return res.status(403).json(mfaGate);
    // The tenant idle-timeout / IP-binding policy applies to SSO sessions too
    // (AC-05): it used to be read only on the native branch. The call settles
    // itself (fail open, as rejectBySessionPolicy documents): this branch has
    // no try around it, and Express 4 does not answer a rejected handler.
    if (await rejectBySessionPolicy(req, res, (user as any).tenantId || DEFAULT_TENANT_ID).catch(() => false)) return;
    // Log performance metrics for auth check
    const [seconds, nanoseconds] = process.hrtime(startTime);
    const duration = seconds * 1000 + nanoseconds / 1000000;
    performanceLog('auth_check', duration, { userId, tokenValid: true });

    return next();
  }

  // Token expired, try to refresh
  const refreshToken = user.refresh_token;
  if (!refreshToken) {
    // Log token expiry without refresh token
    auditLog(
      SecurityEvents.UNAUTHORIZED_ACCESS,
      {
        userId,
        email: userEmail,
        reason: 'token_expired_no_refresh',
        path: req.path,
        method: req.method,
        timestamp: new Date().toISOString()
      },
      undefined,
      req
    );

    securityLog(
      SecurityEvents.UNAUTHORIZED_ACCESS,
      {
        userId,
        path: req.path,
        method: req.method,
        reason: 'token_expired_no_refresh',
        ip: req.ip
      },
      'medium',
      user,
      req
    );

    res.status(401).json({ message: "Unauthorized" });
    return;
  }

  try {
    const config = await getOidcConfig();
    const tokenResponse = await client.refreshTokenGrant(config, refreshToken);
    updateUserSession(user, tokenResponse);

    // Re-stamp role/tenant from the DB after refresh too — same fail-closed
    // invariant the valid-token branch enforces. updateUserSession only rewrites
    // the token fields, so without this a deprovisioned/downgraded OIDC user
    // would get one more request at their stale (login-time) role/tenant on the
    // request that triggers the refresh.
    let refreshedDbUser: any = null;
    try {
      const dbUser = await storage.getUser(userId);
      if (!dbUser) return res.status(401).json({ message: "Unauthorized" });
      // Reject a deactivated user every request, matching the native-session and
      // API-key paths — otherwise a still-valid OIDC session survives account
      // deactivation until token expiry (the other paths already close this gap).
      if ((dbUser as any).isActive === false) return res.status(401).json({ message: "Account deactivated" });
      (user as any).role = dbUser.role || "viewer";
      if ((dbUser as any).tenantId) (user as any).tenantId = (dbUser as any).tenantId;
      refreshedDbUser = dbUser;
    } catch {
      (user as any).role = "viewer";
    }
    // The refresh request is still a request: same MFA gate as the valid-token
    // branch, or a refresh would hand out one ungated request per token TTL.
    const refreshMfaGate = evaluateMfaGate(req, refreshedDbUser);
    if (refreshMfaGate) return res.status(403).json(refreshMfaGate);
    if (await rejectBySessionPolicy(req, res, (user as any).tenantId || DEFAULT_TENANT_ID)) return;

    // Log successful token refresh
    auditLog(
      'token_refresh_success',
      {
        userId,
        email: userEmail,
        newExpiry: tokenResponse.claims()?.exp,
        timestamp: new Date().toISOString()
      },
      undefined,
      req
    );

    // Log performance metrics for token refresh
    const [seconds, nanoseconds] = process.hrtime(startTime);
    const duration = seconds * 1000 + nanoseconds / 1000000;
    performanceLog('token_refresh', duration, { userId, success: true });
    
    return next();
  } catch (error) {
    // Log token refresh failure
    errorLog(error as Error, {
      userId,
      email: userEmail,
      operation: 'token_refresh'
    }, user, req);

    auditLog(
      SecurityEvents.UNAUTHORIZED_ACCESS,
      {
        userId,
        email: userEmail,
        reason: 'token_refresh_failed',
        path: req.path,
        method: req.method,
        error: error instanceof Error ? error.message : String(error),
        timestamp: new Date().toISOString()
      },
      undefined,
      req
    );

    securityLog(
      SecurityEvents.UNAUTHORIZED_ACCESS,
      {
        userId,
        path: req.path,
        method: req.method,
        reason: 'token_refresh_failed',
        error: error instanceof Error ? error.message : String(error),
        ip: req.ip
      },
      'high',
      user,
      req
    );

    // Log performance metrics for failed token refresh
    const [seconds, nanoseconds] = process.hrtime(startTime);
    const duration = seconds * 1000 + nanoseconds / 1000000;
    performanceLog('token_refresh', duration, { userId, success: false });

    res.status(401).json({ message: "Unauthorized" });
    return;
  }
};
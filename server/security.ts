import rateLimit from "express-rate-limit";
import { hstsMiddleware } from "./hsts";
import helmet from "helmet";
import cors from "cors";
import type { Express, Request, Response, NextFunction, RequestHandler } from "express";
import { tenantQuotaMiddleware } from "./tenantQuotas";
import { DEFAULT_TENANT_ID } from "@shared/schema";
import { aggregatedScopeRequested, applyAggregatedScope, assertRowInScope, rowScopeTenantIds } from "./tenantScope";
import { runBoundToRequest, setRowScopeResolver } from "./lib/rowSecurityContext";
import { createChildLogger as _ipGateChildLogger } from "./logger";

// Declared up here because the IP access gate below runs on every tenant-scoped
// route; the file's other logger imports sit ~700 lines further down, beside the
// audit and field-encryption sections they belong to.
const ipGateLog = _ipGateChildLogger("ip-access-gate");

// Rate limiting configuration with proper IPv6 support
// Every limiter below is fleet-wide (ClusterRateLimitStore): with the default
// per-process MemoryStore, N workers meant N× every advertised limit.
const limiterStore = (name: string, windowMs: number) => new ClusterRateLimitStore(`http:${name}`, windowMs);
const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 48);

export const createRateLimiter = (windowMs: number, max: number, message: string, name?: string) => {
  return rateLimit({
    windowMs,
    max,
    store: limiterStore(name ?? slug(message), windowMs),
    message: JSON.stringify({ error: message }),
    standardHeaders: true,
    legacyHeaders: false,
    // Skip successful requests for general API endpoints to reduce overhead
    // NOTE: Auth limiter overrides this to false for brute-force protection
    skipSuccessfulRequests: false,
    // Use default key generator for IPv6 compatibility
    keyGenerator: (req: Request) => {
      // These limiters (aiSearchLimiter/uploadLimiter) run BEFORE isAuthenticated,
      // so req.user isn't populated yet — and native (local) login doesn't use
      // passport, so req.user stays undefined for those users even post-auth.
      // Fall back to the session identity that IS available at this point
      // (getSession has run): req.session.nativeUserId for native login, or the
      // passport session for OIDC/SAML. Without this the key collapsed to
      // `${ip}:anonymous`, so all users behind one NAT/proxy IP shared a single
      // (low) bucket and throttled each other.
      const user = (req as any).user;
      const sess = (req as any).session;
      const userId =
        user?.claims?.sub ||
        user?.id ||
        sess?.nativeUserId ||
        sess?.passport?.user?.claims?.sub ||
        'anonymous';
      return `${req.ip}:${userId}`;
    },
    // Disable IPv6 validation warning for custom key generator
    validate: {
      keyGeneratorIpFallback: false
    }
  });
};

// Security rate limiters — auth endpoint (5 attempts/15 min)
// Loopback IPs (CI, tests, local dev) are exempt so test suites don't exhaust the window.
// A request is exempt from rate limiting only when it is a GENUINELY LOCAL client
// (CI, health check, monitoring hitting 127.0.0.1:PORT directly) — never merely
// because its TCP peer is loopback.
//
// The peer is keyed on the real socket (not the spoofable req.ip / X-Forwarded-For),
// which defeats `X-Forwarded-For: 127.0.0.1` spoofing. But a loopback peer is still
// ambiguous: on a bare-metal install where nginx runs on the SAME host and does
// `proxy_pass http://127.0.0.1:PORT`, EVERY proxied request also has a loopback peer
// while forwarding an external client — so the old exemption disabled brute-force /
// API throttling for all external traffic on that (common, documented) topology.
// Distinguish the two: a same-host reverse proxy forwards the client's address in
// X-Forwarded-For (or Forwarded), while a direct local client sends neither. Exempt
// only a loopback peer with no forwarding header. (The shipped Docker deploy proxies
// to a container IP, not loopback, so it never hit this path either way.)
export function isLocalRateLimitExempt(req: Request): boolean {
  const peer = (req.socket as any)?.remoteAddress || '';
  const loopbackPeer = peer === '127.0.0.1' || peer === '::1' || peer === '::ffff:127.0.0.1';
  if (!loopbackPeer) return false;
  const forwarded = req.headers['x-forwarded-for'] ?? req.headers['forwarded'];
  return !forwarded; // proxied (XFF present) → NOT a local client → still rate-limited
}

// Agent fleet enrollment (POST /api/agents/enroll) — counts FAILURES ONLY.
//
// Neither existing limiter can be used here, and the reason is structural rather
// than a matter of picking a bigger number. A fleet rollout is many machines
// behind ONE egress address: a GPO that lands on a 2,000-seat office produces
// 2,000 enrolments from a single corporate NAT IP within minutes. authLimiter
// (5 per 15 min) would admit five of them; apiLimiter (500 per 15 min) would
// admit a quarter of the office and silently strand the rest, which is the
// failure mode most likely to be blamed on the agent rather than on throttling.
//
// What actually needs limiting is not enrolment, it is GUESSING. A valid token
// enrolling two thousand endpoints is the feature working; an invalid token
// tried two thousand times is an attack on a 256-bit secret. skipSuccessfulRequests
// draws exactly that line — a successful enrolment costs nothing against the
// window, so the herd passes, while wrong tokens burn the budget and lock out
// after 20 failures per 15 minutes.
export const enrollLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  skipSuccessfulRequests: true,
  message: JSON.stringify({ message: "Too many failed enrollment attempts, please try again later" }),
  standardHeaders: true,
  legacyHeaders: false,
  skip: (req: Request) => isLocalRateLimitExempt(req),
  keyGenerator: (req: Request) => req.ip || 'unknown',
  validate: { keyGeneratorIpFallback: false }
});

/**
 * Endpoint-agent machine routes. Matched EXACTLY, never by prefix: the sibling
 * operator routes under the same namespace (POST /api/agents/queries/broadcast,
 * GET /api/agents/queries/batches, /api/agents/summary, /api/agents/manifest-key)
 * are session-authenticated and must keep the browser limits — a prefix match
 * would have exempted them from every limiter at once. They authenticate with a Bearer agent key, not
 * a session, so the browser limiter keyed `${ip}:anonymous` merged an entire
 * NAT'd fleet into ONE bucket: at the shipped cadences (60s heartbeat + config
 * pull, 30s action/query polls, 5s log flush) roughly a dozen idle agents behind
 * one egress address exhausted 500/15min. The server then answered 429, the
 * heartbeat stopped advancing `lastHeartbeatAt`, and agentHealth raised a
 * high-severity "Agent silent" alert per agent while active-response polls
 * failed — a self-inflicted fleet outage in the most common topology.
 *
 * `enroll` is in this set even though it is the ONE machine route with no Bearer
 * token — an enrolling host has no key yet, which is the whole point of it. It is
 * listed so the GLOBAL apiLimiter skips it, because that limiter keys a
 * token-less request as `${ip}:anonymous` and a fleet rollout is by construction
 * thousands of machines behind one NAT: the whole office would land in a single
 * 500/15min bucket and three quarters of it would be turned away mid-rollout.
 * Enrollment is not left unlimited by this — it carries `enrollLimiter` at the
 * route, which counts FAILURES only, so guessing a token is bounded while the
 * legitimate herd passes.
 */
export const AGENT_MACHINE_PATH_RE =
  /^\/api\/agents\/(?:(?:config|version|addons|threat-rules|log-pipeline|detection-rules|logs|register|heartbeat|inventory|enroll|enroll-cert)$|(?:actions|queries)\/(?:pending$|[^/]+\/result$))/;

/**
 * One bucket per agent credential rather than per source address. The key is a
 * hash prefix of the presented Bearer token, so agents behind one NAT no longer
 * starve each other; a request with no Bearer falls back to the address. The
 * budget is sized for the shipped poll cadences with headroom for a burst of
 * pending actions, and the underlying cluster store is bounded (RATE_LIMIT_MAX_KEYS)
 * so per-token keys cannot grow without limit.
 */
export const AGENT_LIMIT_MAX = Math.max(60, parseInt(process.env.AGENT_RATE_LIMIT_MAX || "3000", 10) || 3000);
export const agentLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: AGENT_LIMIT_MAX,
  store: limiterStore("agent", 15 * 60 * 1000),
  message: JSON.stringify({ error: "Too many agent requests, please try again later" }),
  standardHeaders: true,
  legacyHeaders: false,
  skip: (req: Request) => isLocalRateLimitExempt(req),
  keyGenerator: (req: Request) => {
    const auth = String(req.headers.authorization ?? "");
    if (auth.startsWith("Bearer ")) {
      const token = auth.slice(7).trim();
      if (token) return `agent:${createHash("sha256").update(token).digest("hex").slice(0, 16)}`;
    }
    return `agent-ip:${req.ip ?? "unknown"}`;
  },
  validate: { keyGeneratorIpFallback: false },
});

export const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  store: limiterStore("auth", 15 * 60 * 1000),
  message: JSON.stringify({ error: "Too many authentication attempts, please try again later" }),
  standardHeaders: true,
  legacyHeaders: false,
  skip: (req: Request) => isLocalRateLimitExempt(req),
  keyGenerator: (req: Request) => req.ip || 'unknown',
  validate: { keyGeneratorIpFallback: false }
});

// General API rate limiter — loopback IPs are exempt so that CI, monitoring agents,
// and internal health checks don't fill up the window during test runs.
// 500 requests per 15 min per IP:user covers normal navigation (73+ routes) plus
// polling intervals without false-positive throttling.
// Auth-check (GET /api/auth/user) is also exempt: it is a passive read, not a login
// attempt, and excluding it ensures QA test suites that trigger many auth probes cannot
// starve legitimate browser sessions into an infinite Loading state.
const apiLimiterCore = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 500,
  store: limiterStore("api", 15 * 60 * 1000),
  message: JSON.stringify({ error: "Too many API requests, please try again later" }),
  standardHeaders: true,
  legacyHeaders: false,
  skip: (req: Request) => {
    // Exempt only a genuinely-local client (not merely a loopback peer, which a
    // same-host reverse proxy also presents — see isLocalRateLimitExempt).
    if (isLocalRateLimitExempt(req)) return true;
    // Auth-check is a passive read — skip rate limiting so heavy test runs don't cause
    // 429 that freeze the browser on Loading. Brute-force protection remains on /login.
    if (req.method === 'GET' && (req.path === '/api/auth/user' || req.path === '/api/auth/me')) return true;
    // Agent machine routes carry agentLimiter, which buckets per agent
    // credential. Counting them here too would put the whole fleet back into
    // one `${ip}:anonymous` bucket and re-create the starvation above.
    if (AGENT_MACHINE_PATH_RE.test(req.path)) return true;
    return false;
  },
  keyGenerator: (req: Request) => {
    // Prefer a per-user key. When mounted globally on /api this runs before the
    // session middleware, so only the IP is available (per-IP by necessity — a
    // deliberate pre-session DoS guard); when apiLimiter is listed after
    // isAuthenticated on a route, req.user is set. Fall back through the session
    // identity (native login / passport) so co-located users aren't merged into
    // one `${ip}:anonymous` bucket wherever session is available.
    const user = (req as any).user;
    const sess = (req as any).session;
    const userId =
      user?.claims?.sub ||
      user?.id ||
      sess?.nativeUserId ||
      sess?.passport?.user?.claims?.sub ||
      'anonymous';
    return `${req.ip}:${userId}`;
  },
  validate: { keyGeneratorIpFallback: false }
});

/**
 * The generic API limiter — counted ONCE per request, however many times it is
 * mounted.
 *
 * It is mounted globally (`app.use('/api', apiLimiter)` in setupSecurity) AND
 * named explicitly on 486 of 518 direct route registrations. Both mounts are the
 * same limiter instance, so they share a store; session and passport are
 * installed in server/index.ts before registerRoutes, so both derive the same
 * `${ip}:${userId}` key. One request therefore consumed TWO units of a
 * 500-per-15-minutes budget, and the advertised limit behaved like 250 — on the
 * routes that carry the second mount, which is most but not all of them, so the
 * effective policy also varied by how a route happened to be registered.
 *
 * Fixing it by deleting the parameter from 486 call sites is a large mechanical
 * diff whose failure mode is silently unlimiting a route. Fixing it here is one
 * place and cannot: a per-request flag makes the second invocation a no-op, so
 * both mounting styles keep working and neither double-counts. Specialized
 * limiters (login, AI, upload, ExQL) are separate instances with their own
 * policies and are unaffected.
 */
const API_LIMITER_APPLIED = Symbol.for("exsiem.apiLimiter.applied");
export const apiLimiter: RequestHandler = (req, res, next) => {
  if ((req as any)[API_LIMITER_APPLIED]) return next();
  (req as any)[API_LIMITER_APPLIED] = true;
  return (apiLimiterCore as any)(req, res, next);
};

export const aiSearchLimiter = createRateLimiter(
  5 * 60 * 1000, // 5 minutes
  10, // 10 AI searches per window per IP/user
  "Too many AI search requests, please wait before trying again"
);

// Structured ExQL is NOT an AI search. performAiLogSearch only calls the LLM
// generator when looksLikeExQL(query) is false; a typed/structured query runs
// straight against the ExQL engine and costs no model tokens at all. Metering it
// out of the AI budget above (10 per 5 minutes) throttled the single most-used
// operation in a SOC: /api/logs/search 307s into /api/logs/ai-search, so the
// ExQL Explorer, saved searches, threat hunting, scheduled reports and any
// auto-refreshing dashboard panel shared one 10-query allowance — an analyst hit
// 429 within a couple of minutes of ordinary work. This ceiling is sized for
// interactive human searching plus dashboard refresh, and still bounds abuse.
export const exqlSearchLimiter = createRateLimiter(
  60 * 1000, // 1 minute
  300, // structured ExQL queries per minute per IP/user
  "Too many search requests, please wait before trying again"
);

export const uploadLimiter = createRateLimiter(
  60 * 60 * 1000, // 1 hour
  20, // 20 uploads per hour per IP/user
  "Too many file uploads, please wait before uploading again"
);

// Input validation and sanitization
export const validateInput = (req: Request, res: Response, next: NextFunction) => {
  // Query strings are TRIMMED and LENGTH-CAPPED. They are no longer rewritten.
  //
  // This used to `.replace(/[<>"'&]/g, '')` on every query parameter of every
  // route, then truncate to 1,000 characters. On a SIEM that silently changed
  // what the analyst asked for: searching `<script>alert(1)</script>` executed a
  // search for `scriptalert(1)/script`, an apostrophe in a Windows account name
  // or a quoted ExQL literal vanished, and `&` — which appears in half of all
  // URLs an attacker ever requested — was deleted from the evidence being
  // matched. The result was a false NEGATIVE with no indication that the query
  // had been altered, which is the worst failure a search surface can have.
  //
  // The stripping was XSS defence applied at the wrong layer. XSS is prevented
  // where output is rendered, and this client is React, which escapes text nodes
  // by default; nothing downstream trusts these bytes as markup. The length cap
  // is a genuine DoS guard and is kept — raised to 8 KB, because 1,000 characters
  // truncated real ExQL queries and long IOC lists mid-token, which is the same
  // silent-corruption failure by another route.
  const MAX_QUERY_LEN = 8 * 1024;
  for (const key in req.query) {
    const v = req.query[key];
    if (typeof v === 'string' && v.length > MAX_QUERY_LEN) {
      req.query[key] = v.substring(0, MAX_QUERY_LEN);
    }
  }

  // Body field sanitisation. The previous policy ".substring(0, 10000)" was
  // a silent truncation applied to every string field on every route — it
  // broke AI prompts (which legitimately run 50–100 KB), full-log parse
  // requests, ExQL queries with embedded data, custom rule regex patterns,
  // and the harness debug-route input cap that lives one layer up. The
  // anti-DoS goal is already covered by `express.json({ limit: "10 mb" })`
  // at the body parser; per-field length checks belong at the endpoint
  // (zod max()), not here. Keep a generous 1 MB cap per string field as a
  // last-ditch safety net for the cases nobody added schema validation to.
  const MAX_FIELD_LEN = 1 * 1024 * 1024;
  if (req.body && typeof req.body === 'object') {
    for (const key in req.body) {
      if (typeof req.body[key] === 'string' && req.body[key].length > MAX_FIELD_LEN) {
        req.body[key] = req.body[key].substring(0, MAX_FIELD_LEN);
      }
    }
  }

  next();
};

// Tenant isolation middleware.
//
// Role model:
//   superadmin — cross-tenant access; sees all tenants, req.tenantId = null
//   admin      — tenant admin; full access within their own tenant only
//   analyst    — read/write within their tenant
//   viewer     — read-only within their tenant
//
// Superadmins bypass tenant filtering entirely. All other roles are scoped
// to the tenant stored in their session.
/**
 * Tenant id for tenant-scoped CONFIG a superadmin manages (AI task assignments,
 * integrations, …). enforceTenantIsolation nulls req.tenantId for superadmins so
 * they can read across tenants — but tenant-scoped *writes* still need a target.
 * Resolution: the enforced tenant (normal users) → an explicit body/query tenant
 * (superadmin operating cross-tenant) → the superadmin's own tenant (the common
 * single-install case, where bootstrap tenantId === user.id). Returns null only
 * if truly no tenant context exists.
 */
export function configTenantId(req: any): string | null {
  // Writes always need a concrete tenant. Anything that can't be resolved lands
  // in the shared default tenant so "data flowing in without a tenant" still has
  // a home that the superadmin/unassigned users can see.
  // Never resolve from req.user.claims.tenant_id — that raw IdP value is
  // untrusted for authorization (see enforceTenantIsolation). user.tenantId is
  // DB-backed (stamped at login), so it is the server-controlled fallback.
  return req.tenantId
    ?? req.body?.tenantId
    ?? req.query?.tenantId
    ?? req.user?.tenantId
    ?? DEFAULT_TENANT_ID;
}

// ── Per-tenant IP allow/block enforcement ─────────────────────────────────────
// The ip_access_rules feature (admin CRUD + UI) existed but storage.checkIpAccess()
// had zero callers — allow/block rules never enforced. This gate wires it in, run from
// enforceTenantIsolation (post-auth, tenant resolved). Guardrails against lockout:
//   • self-recovery: the /api/ip-access-rules management routes are never gated, so a
//     locked-out admin can always delete the offending rule;
//   • loopback/private client IPs are exempt (console / SSH-tunnel recovery);
//   • superadmin is exempt (recovery authority, matching the lockdown bypass);
//   • kill-switch env IP_ACCESS_RULES_ENFORCE=0 disables enforcement entirely;
//   • fail-OPEN on any error — an IP-rules/DB hiccup must never lock out a tenant.
// Rules are cached per tenant (30s) so the common case (no rules) costs a Map lookup,
// not a DB query on every one of the ~1000 tenant-scoped routes.
const ipRulesCache = new Map<string, { rules: any[]; exp: number }>();
const IP_RULES_TTL_MS = 30_000;

// The last rule set successfully READ for a tenant, kept past the TTL. (EX63-007)
//
// The gate below fails open on any exception, which is right for the case it was
// written for — an IP-rules bug must never lock a tenant out of their own SIEM.
// But "allow everything" is the wrong answer to "I could not read the policy"
// when the tenant HAS a policy: a partial policy-store failure silently widened
// access at exactly the moment the control was supposed to hold. Keeping the
// last known rules turns that into "keep enforcing what we last knew", which
// preserves the availability guarantee (a tenant with no rules still gets no
// gate, and /api/ip-access-rules is still never gated, so self-recovery works)
// without the widening.
const ipRulesLastKnown = new Map<string, any[]>();
const ipRulesDegraded = new Map<string, { since: number; reason: string }>();

/** Tenants whose IP policy is being enforced from a stale read. */
export function degradedIpPolicyTenants(): Array<{ tenantId: string; since: number; reason: string }> {
  return [...ipRulesDegraded.entries()].map(([tenantId, d]) => ({ tenantId, ...d }));
}

/** Test hook: forget cached, last-known and degraded IP-rule state. */
export function _resetIpRulesState(): void {
  ipRulesCache.clear();
  ipRulesLastKnown.clear();
  ipRulesDegraded.clear();
}

/**
 * Test hook: expire the 30s TTL cache WITHOUT dropping the last-known rules.
 *
 * That distinction is the whole invariant. Clearing everything would test a
 * cold process; what must be proven is that a tenant whose rules we HAVE read
 * keeps having them enforced once the short cache lapses and the refresh fails.
 */
export function _expireIpRulesCache(): void {
  ipRulesCache.clear();
}

/** Distinguishes "the store answered" from "the store could not be read". */
type IpRulesRead =
  | { status: "fresh"; rules: any[] }
  | { status: "stale"; rules: any[]; reason: string }
  | { status: "unavailable"; reason: string };

async function readActiveIpRules(tenantId: string): Promise<IpRulesRead> {
  const c = ipRulesCache.get(tenantId);
  if (c && c.exp > Date.now()) return { status: "fresh", rules: c.rules };
  try {
    const { storage } = await import("./storage"); // lazy — storage imports this module
    const rules = await storage.getActiveIpAccessRules(tenantId);
    ipRulesCache.set(tenantId, { rules, exp: Date.now() + IP_RULES_TTL_MS });
    ipRulesLastKnown.set(tenantId, rules);
    if (ipRulesDegraded.delete(tenantId)) {
      ipGateLog.info(`IP access rules for ${tenantId} refreshed; enforcement is current again`);
    }
    return { status: "fresh", rules };
  } catch (err: any) {
    const reason = err?.message ?? String(err);
    const stale = ipRulesLastKnown.get(tenantId);
    if (stale) return { status: "stale", rules: stale, reason };
    return { status: "unavailable", reason };
  }
}

function isLoopbackOrPrivateIp(ip: string): boolean {
  // One definition, in ipScope.ts (EX63-006). Same predicate, seventh
  // spelling: this one missed CGNAT and the reserved ranges, so an operator
  // opting into IP_ACCESS_EXEMPT_PRIVATE=1 got a different notion of
  // "private" here than the enrichment paths use.
  return isPrivateOrReservedIp(ip.replace(/^::ffff:/i, ""));
}

/**
 * Exported for tests/policy-store-outage-keeps-enforcing.test.ts. The decision
 * this makes — whether a configured IP policy still holds when its store cannot
 * be read — is exactly the kind that must be asserted behaviourally rather than
 * by reading the source for the shape of a catch block.
 */
export async function passesIpAccessGate(req: Request, tenantId: string | null | undefined): Promise<boolean> {
  try {
    if (process.env.IP_ACCESS_RULES_ENFORCE === "0") return true; // kill switch
    if (!tenantId) return true;
    if (typeof req.path === "string" && req.path.startsWith("/api/ip-access-rules")) return true; // self-recovery
    const ip = String(req.ip || (req.socket as any)?.remoteAddress || "").replace(/^::ffff:/i, "");
    if (!ip) return true; // client IP undeterminable → don't hard-lock (rare)
    // We intentionally do NOT exempt the whole RFC-1918/link-local space here.
    // The old code exempted any request whose *forwarded* req.ip resolved to a
    // private address, which silently nullified every allow/block rule for any
    // internal-sourced client — i.e. the gate became a no-op on essentially
    // every on-prem LAN deploy, exactly where a block/allow list matters most.
    // (Exempting on the socket peer instead is no better: in the standard
    // nginx→node-over-loopback topology the peer is ALWAYS 127.0.0.1, so that
    // would nullify the gate for every request.) Self-recovery from a bad rule
    // is already guaranteed by the /api/ip-access-rules exemption above, so no
    // blanket private exemption is required. Operators who truly want the legacy
    // lenient behavior can opt back in explicitly.
    if (process.env.IP_ACCESS_EXEMPT_PRIVATE === "1" && isLoopbackOrPrivateIp(ip)) return true;

    const read = await readActiveIpRules(tenantId);
    if (read.status === "unavailable") {
      // The store could not be read and this process has never read a policy for
      // this tenant, so there is nothing to keep enforcing. Allow — a tenant
      // whose rules we have never seen is indistinguishable from one that has
      // none — but say so, once per outage, at error level.
      if (!ipRulesDegraded.has(tenantId)) {
        ipGateLog.error(
          `IP access rules for ${tenantId} could not be read and none are cached in this process; ` +
          `allowing (no policy is known). If this tenant has configured IP rules, they are NOT being ` +
          `enforced right now: ${read.reason}`,
        );
        ipRulesDegraded.set(tenantId, { since: Date.now(), reason: read.reason });
      }
      return true;
    }
    if (read.status === "stale" && !ipRulesDegraded.has(tenantId)) {
      ipGateLog.error(
        `IP access rules for ${tenantId} could not be refreshed — ENFORCING THE LAST KNOWN ` +
        `${read.rules.length} rule(s). Enforcement is degraded until the store recovers: ${read.reason}`,
      );
      ipRulesDegraded.set(tenantId, { since: Date.now(), reason: read.reason });
    }

    const rules = read.rules;
    if (rules.length === 0) return true; // no policy → allow (common case)
    const { evaluateIpAccessRules } = await import("./storage");
    return evaluateIpAccessRules(rules, ip).allowed;
  } catch (err: any) {
    // The evaluation itself threw (not the read — that is handled above with
    // last-known rules). Still fail OPEN: a bug in rule evaluation must not lock
    // a tenant out. It is an error, not a shrug.
    ipGateLog.error(`IP access gate errored for ${tenantId}; allowing: ${err?.message ?? String(err)}`);
    return true;
  }
}

/**
 * The tenant a handler should use when it needs ONE concrete tenant.
 *
 * enforceTenantIsolation resolves a superadmin's aggregate "All tenants"
 * selection (X-Selected-Tenant: all) to req.tenantId = null, so reads in that
 * view span every tenant. Handlers that require a single tenant — creates,
 * updates, and any query built as `WHERE tenant_id = $1` — read that null and
 * historically answered 400 "Tenant context required". The effect on a fresh
 * install was severe and confusing: the moment an operator touched the tenant
 * switcher's "All tenants" entry, dozens of ordinary actions started failing
 * with a tenant error on a deployment that has exactly one tenant.
 *
 * Falling back to the caller's own tenant matches what enforceTenantIsolation
 * already does for a superadmin with NO explicit selection ("→ the shared
 * default tenant"), so the aggregate view degrades to that same scope instead
 * of erroring.
 *
 * Security note: this can only ever widen a SUPERADMIN's resolution, because
 * req.tenantId is null solely in the superadmin aggregate-view branch. Every
 * other caller — analyst, viewer, API key — always reaches here with a concrete
 * req.tenantId and is returned it unchanged, so no one gains reach into a
 * tenant they could not already use. It still returns null when there is
 * genuinely no tenant to be had, and callers must keep refusing that rather
 * than writing unscoped.
 *
 * For an action addressed to ONE existing row, prefer deriving the tenant from
 * that row (see resolveAlertTenant in routes/productionSiem.ts): it lets a
 * superadmin in the aggregate view act on any tenant's record, which this
 * own-tenant fallback cannot do.
 */
export function requestTenantId(req: any): string | null {
  return req?.tenantId || req?.user?.tenantId || null;
}

/**
 * Tenant isolation for a request, then — when it let the request through — the
 * same decision handed to the database (server/lib/rowSecurityContext.ts).
 *
 * The rest of the chain runs inside the binding, which is entered exactly when
 * a tenant was resolved and never when the request was refused, and ends with
 * the request. It costs one AsyncLocalStorage frame and is inert unless
 * EXSIEM_ROW_SECURITY=enforce confined the pools.
 */
export const enforceTenantIsolation = async (req: Request, res: Response, next: NextFunction) => {
  return resolveTenantIsolation(req, res, ((err?: any) => {
    if (err) return next(err);
    runBoundToRequest(req, () => next());
  }) as NextFunction);
};
setRowScopeResolver(rowScopeTenantIds);

const resolveTenantIsolation = async (req: Request, res: Response, next: NextFunction) => {
  const user = (req as any).user;

  if (!user) {
    return res.status(401).json({ error: "Authentication required" });
  }

  // Superadmins can access any tenant. There is no tenant-switcher UI, so
  // leaving tenantId null made every `WHERE tenant_id = $1` read match zero
  // rows — dashboards, lists and every feature page came up empty for the
  // operator (and would do the same for real ingested data). Resolve to a
  // CONCRETE tenant instead: an explicit X-Selected-Tenant / ?tenantId /
  // body.tenantId target when provided, otherwise the shared DEFAULT tenant
  // (DEFAULT_TENANT_ID — where the demo seed and all ungated data live; NOT the
  // superadmin's own tenant row, which is deliberately ignored here so that a
  // plain single-admin install sees everything with zero configuration). A
  // consequence worth knowing: for a superadmin, "current" in a tenant-scoped
  // route means the default tenant unless a selector says otherwise.
  // isSuperAdmin stays true so per-resource access checks (assertTenantAccess)
  // still permit any tenant.
  // Authorization role must come from the server-controlled session field
  // (populated from the DB at login for both native and OIDC/SAML users), NOT
  // from user.claims.role — the raw IdP id_token, which a user-influenceable
  // IdP attribute could set to "superadmin". rbac.ts already reads only
  // user.role; trusting claims.role here would silently break that invariant
  // and hand any OIDC user with a crafted role claim a cross-tenant bypass.
  const userRole = user.role;
  if (userRole === "superadmin") {
    // A superadmin-OWNED API key must NOT inherit the owner's cross-tenant
    // authority via a client-supplied tenant selector. An API key is a scoped,
    // non-interactive credential — not the superadmin sitting at the tenant
    // switcher — so a key the operator believes is "read:logs for tenant X"
    // could otherwise read/act across ALL tenants by adding one
    // X-Selected-Tenant: all header. Hard-bind the request to the key's own
    // tenant and drop the cross-tenant (isSuperAdmin) capability regardless of
    // ?tenantId/body/header. Role stays superadmin so same-tenant RBAC is
    // unchanged; only cross-tenant reach is removed. (A dedicated per-key
    // all-tenants flag could re-enable this deliberately in future.)
    if ((req as any).authMethod === "api_key") {
      const keyTenant = (req as any).apiKey?.tenantId || user.tenantId || DEFAULT_TENANT_ID;
      (req as any).tenantId = keyTenant;
      user.tenantId = keyTenant;
      (req as any).isSuperAdmin = false;
      user.isSuperAdmin = false;
      // A key never gets the aggregated view either (phase 3): refused, not ignored.
      if (aggregatedScopeRequested(req) && !(await applyAggregatedScope(req, res, { home: keyTenant, switched: false }))) return;
      return next();
    }
    (req as any).isSuperAdmin = true;
    user.isSuperAdmin = true;
    // Tenant-view selection (from the top-bar switcher), in priority order:
    //   header X-Selected-Tenant / ?tenantId / body.tenantId
    // The sentinel "all" (or "*") means the aggregate cross-tenant view →
    // tenantId null, which the read paths treat as "all tenants". An empty/
    // absent selection scopes to the superadmin's OWN tenant, so a plain
    // single-admin deployment works with zero configuration.
    const headerSel = (req.headers["x-selected-tenant"] as string) || "";
    const sel = headerSel || (req.query?.tenantId as string) || (req.body?.tenantId as string) || "";
    let resolved: string | null;
    if (sel === "all" || sel === "*") {
      resolved = null;                       // aggregate across every tenant
      (req as any).viewAllTenants = true;
    } else {
      // Syntactic validation before the selector becomes req.tenantId
      // (B48-UI-P1-03 remediation: an authorization SELECTOR, not a free-form
      // string). Tenant ids here are UUIDs or short slugs ("default"); a value
      // outside that alphabet can only be garbage or an injection attempt, and
      // downstream it either 500s a `WHERE tenant_id = $1` on the uuid cast or
      // silently keys an SSE emitter no publisher will ever use. 400 instead.
      if (sel && !/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(sel)) {
        return res.status(400).json({ error: "Invalid tenant selector" });
      }
      // Default (no explicit selection) → the shared default tenant, where the
      // demo seed and all ungated data live. So a superadmin sees everything on
      // every page out of the box; picking a specific tenant scopes to it.
      resolved = sel || DEFAULT_TENANT_ID;
    }
    (req as any).tenantId = resolved;
    if (resolved) user.tenantId = resolved;
    // The aggregated view (phase 3, server/tenantScope.ts) from a CONCRETE
    // selection: that tenant plus what aggregates to it. "All tenants" is
    // already everything, so the header changes nothing there.
    if (resolved && aggregatedScopeRequested(req) && !(await applyAggregatedScope(req, res, { home: resolved, switched: false }))) return;
    return next();
  }

  // Extract tenant context from the server-controlled session field. tenantId is
  // populated from the DB at login (native + OIDC/SAML), so it reflects the
  // user's real tenant assignment. We deliberately do NOT read claims.tenant_id:
  // that raw IdP value, if user-influenceable, would scope the caller into an
  // arbitrary (victim) tenant and the cross-tenant guard below could not catch
  // it (the injected value would BE the effective tenant). A user with no
  // assigned tenant falls back to the shared default tenant (rather than null,
  // which matched no rows). Never fall back to user.id/sub (those are user UUIDs).
  const userTenantId = user.tenantId || DEFAULT_TENANT_ID;
  const requestedTenantId = req.query.tenantId || req.body?.tenantId;

  // Reject explicit cross-tenant requests
  if (requestedTenantId && userTenantId && requestedTenantId !== userTenantId) {
    return res.status(403).json({ error: "Access denied: you do not have permission to access another tenant's data" });
  }

  // ── MSSP tenant switching (tenant hierarchy, then grants) ─────────────────
  // A non-superadmin may switch their tenant VIEW through the same
  // X-Selected-Tenant channel the superadmin switcher uses — and ONLY that
  // channel (?tenantId/body stay rejected above; one honest path, not three) —
  // into a tenant BELOW their home tenant in the tenant hierarchy, or into one
  // their account holds an explicit user_tenant_grants row for. Everything here
  // is fail-loud and fail-closed: an ungranted or unknown selection is a 403, a lookup
  // error is a 403, "all" stays superadmin-only, and the common request (no
  // selection, or the home tenant selected) never touches the database.
  // isSuperAdmin stays false in a switched view — per-row checks confine the
  // request to exactly the one granted tenant. Non-session auth (api_key
  // requests carry no switcher) gets no switching either way.
  let effectiveTenantId = userTenantId;
  // The account's own role, before any clamp below narrows user.role for this
  // request. Read only by the tenant-hierarchy routes, which decide what the
  // caller may do to the estate BELOW their home tenant — a question about the
  // home tenant, not about whichever tenant this request is switched into.
  (req as any).homeRole = user.role;
  const analystHeaderSel = (req.headers["x-selected-tenant"] as string) || "";
  if (analystHeaderSel && analystHeaderSel !== userTenantId && (req as any).authMethod !== "api_key") {
    if (analystHeaderSel === "all" || analystHeaderSel === "*") {
      return res.status(403).json({ error: "The all-tenants view requires superadmin" });
    }
    if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(analystHeaderSel)) {
      return res.status(400).json({ error: "Invalid tenant selector" });
    }
    // ── Tenant hierarchy: a tenant BELOW the caller's home tenant ────────────
    // A parent tenant's users may work in every descendant without a grant row.
    // Their role there is their own when every link on the path down allows
    // 'manage', and at most analyst when any link says 'triage' — the most
    // restrictive link wins (shared/tenantHierarchy.ts). Access flows down
    // only: a parent, a sibling or an unrelated tenant is "not below" and falls
    // to the grant check, exactly as before. hierarchyAccessFor never throws;
    // an unreadable hierarchy is "unavailable", which grants nothing.
    const { hierarchyAccessFor } = await import("./tenantHierarchy");
    const viaTree = await hierarchyAccessFor(userTenantId, analystHeaderSel);
    if (viaTree.status === "below") {
      effectiveTenantId = analystHeaderSel;
      if (viaTree.access !== "manage" && ["admin", "content_developer"].includes(user.role)) user.role = "analyst";
      (req as any).hierarchySwitched = true;
      (req as any).tenantAccess = { tenantId: analystHeaderSel, via: "hierarchy", access: viaTree.access, path: viaTree.path };
    } else {
      const { userMayViewTenant } = await import("./tenantGrants");
      if (!(await userMayViewTenant(user.id ?? user.claims?.sub, analystHeaderSel))) {
        return res.status(403).json({ error: viaTree.status === "unavailable"
          ? "Access denied: your account has no grant for the selected tenant, and the tenant hierarchy could not be read to check for a parent link"
          : "Access denied: your account has no grant for the selected tenant" });
      }
      effectiveTenantId = analystHeaderSel;
      // A grant is VIEW/TRIAGE only. The switch rewrites the effective tenant but
      // leaves the account's HOME role — and downstream RBAC (requireRole,
      // requirePermission) reads user.role — so without this an admin granted a
      // customer "view" would pass requireAdmin IN that customer's tenant and
      // could manage its users/config, and even a plain analyst would get full
      // WRITE. Clamp the effective role to at most analyst in a switched view:
      // viewer stays viewer, analyst stays analyst, and content_developer/admin
      // collapse to analyst so they can read and triage the customer but cannot
      // perform admin/content actions there. The home-tenant role is untouched —
      // this mutation lives on the per-request user object, and both auth paths
      // re-stamp role from the DB on the next request. superadmin never reaches
      // this branch.
      if (user.role === "admin" || user.role === "content_developer") {
        user.role = "analyst";
      }
      (req as any).grantSwitched = true;
      (req as any).tenantAccess = { tenantId: analystHeaderSel, via: "grant", access: "triage" };
    }
  }

  // Add tenant ID to user object and request for downstream processing.
  // homeTenantId preserves the account's REAL tenant across a switched view —
  // consumers that must reason about the analyst themselves (grant lists, the
  // sweep allowlist) read it instead of the mutated effective tenant.
  if (effectiveTenantId) {
    user.tenantId = effectiveTenantId;
  }
  (req as any).tenantId = effectiveTenantId;
  (req as any).homeTenantId = userTenantId;
  (req as any).isSuperAdmin = false;

  // ── Detection aggregation (phase 3): the tenant SET scope for reads ──────
  // X-Tenant-Scope: aggregated from the HOME tenant adds every descendant that
  // aggregates to it (server/tenantScope.ts). tenantId stays home — writes do
  // not widen — and the header is refused, never silently narrowed, when it
  // cannot mean that: an API key, a switched request, nothing aggregating.
  if (aggregatedScopeRequested(req) &&
      !(await applyAggregatedScope(req, res, { home: userTenantId, switched: effectiveTenantId !== userTenantId }))) return;

  // Per-tenant IP allow/block enforcement (superadmins exempt above as recovery
  // authority). Blocks the request when the tenant's active rules deny this client IP.
  // Deliberately keyed on the analyst's HOME tenant even in a switched view:
  // their own organization's access policy governs their console access — an
  // MSSP analyst working from the MSSP's network is not in every customer's
  // IP allowlist, and the customer's rules gate the CUSTOMER's users.
  if (!(await passesIpAccessGate(req, userTenantId))) {
    return res.status(403).json({ error: "Access denied: your IP address is not permitted by your organization's access policy." });
  }

  // Per-tenant API quota — fair-share rate limit so one noisy tenant
  // can't degrade other tenants' workloads. Runs after tenantId is set
  // so it has the right key; skips when no tenant (global admin paths).
  if (userTenantId) {
    return tenantQuotaMiddleware(req, res, next);
  }
  next();
};

// ── Tenant access helpers ─────────────────────────────────────────────────────

/**
 * Returns the effective tenantId for list queries. enforceTenantIsolation now
 * resolves a concrete tenant for superadmins too (their own tenant, or an
 * explicit ?tenantId target), so list queries scope to a real tenant instead
 * of `null` (which matched zero rows). Returns null only if no tenant could be
 * resolved at all.
 */
export function getEffectiveTenantId(req: any): string | null {
  return req.tenantId || null;
}

/**
 * Checks whether the authenticated user may access a resource owned by
 * resourceTenantId. On failure, sends a 404 response and returns false.
 * Call this after fetching a resource by ID when you need per-row tenant check.
 *
 * Why 404 and not 403: the by-id routes fetch WITHOUT a tenant filter (so a
 * superadmin can legitimately read across tenants) and only then check access.
 * A 403 that says "belongs to a different tenant" therefore answers a question
 * the caller is not entitled to ask — it distinguishes "this id exists in
 * another tenant" (403) from "no such id" (404), turning ~123 by-id routes into
 * a cross-tenant existence oracle for offenses, IOCs, agents, playbooks,
 * webhooks, dashboards, UEBA profiles, credential breaches and more. In an MSSP
 * deployment one client could enumerate another client's resource id space.
 * A resource the caller may not see is, to that caller, indistinguishable from
 * one that does not exist. caseRoutes.getCaseWithAccessCheck and
 * apiKeyRoutes.fetchKey already made exactly this correction for their own
 * surfaces; centralising it here fixes every remaining call site at once.
 *
 * The access DECISION is unchanged and still fail-closed (a null/empty resource
 * tenant is never public) — only the disclosure in the denial response changes.
 *
 * Usage:
 *   const offense = await storage.getOffense(id);
 *   if (!offense) return res.status(404).json({ message: "Offense not found" });
 *   if (!assertTenantAccess(req, res, offense.tenantId, "Offense")) return;
 */
export function assertTenantAccess(
  req: any,
  res: any,
  resourceTenantId: string | null | undefined,
  resourceLabel = "Resource",
): boolean {
  // A superadmin's by-id reach follows their WORKSPACE, not their role alone.
  // enforceTenantIsolation resolves the tenant switcher server-side: a concrete
  // selection sets req.tenantId to that tenant, and the explicit "All tenants"
  // entry sets viewAllTenants (tenantId null). The old unconditional
  // `isSuperAdmin → true` meant a superadmin with Tenant C selected could still
  // open any Tenant B object by direct URL — the page then showed Tenant C in
  // the workspace selector while rendering Tenant B's private data (Build 50
  // audit, B50-UI-003; same surface as the Build 48 finding). The resolved
  // workspace tenant is the authorization fact: an object outside it is 404,
  // exactly as it is for a normal user. Cross-tenant access remains available
  // deliberately through the "All tenants" aggregate view.
  // The aggregated view (phase 3, server/tenantScope.ts), decided first on both
  // branches: the caller's own row is admitted as it always was ("home"); a row
  // of a tenant in the set is handled as a switch into that tenant — bound
  // here, with the role the links give there; a row outside the set is the
  // same 404 as any other tenant's. Nothing below changes for a request that
  // did not ask for the set.
  if (req.isSuperAdmin) {
    if (req.viewAllTenants || !req.tenantId) return true;   // aggregate view
    if (req.tenantScope) return assertRowInScope(req, res, resourceTenantId, resourceLabel);
    if (resourceTenantId && resourceTenantId === req.tenantId) return true;
    res.status(404).json({ message: `${resourceLabel} not found` });
    return false;
  }
  if (req.tenantScope) return assertRowInScope(req, res, resourceTenantId, resourceLabel);
  // A null/empty resource tenant is NOT public: a row that lost its tenant stamp
  // must never become cross-tenant readable/writable. Require an exact match to
  // the caller's (always-concrete for a normal user) session tenant; superadmin
  // above already covers any legitimately global access.
  if (resourceTenantId && resourceTenantId === req.tenantId) return true;
  // Mirror the not-found shape the callers themselves emit, so a cross-tenant id
  // is byte-identical to a nonexistent one.
  res.status(404).json({ message: `${resourceLabel} not found` });
  return false;
}

// Security headers and CORS configuration
export const setupSecurity = (app: Express) => {
  // Security headers - relaxed for development, strict for production
  const isDevelopment = process.env.NODE_ENV === 'development';
  
  app.use(helmet({
    contentSecurityPolicy: {
      reportOnly: isDevelopment,
      directives: {
        defaultSrc: ["'self'"],
        // `style-src 'unsafe-inline'` is load-bearing here, and the three things
        // that need it are known rather than assumed (audited against the built
        // bundle): the tenant white-label feature injects a <style id="tenant-custom-css">
        // from branding config; framer-motion injects a <style> for pop-layout rules;
        // and react-remove-scroll-bar injects one for scroll locking. Removing it
        // needs the CSP3 style-src-elem/style-src-attr split plus a per-request
        // nonce threaded to all three — the two vendors already accept one
        // (framer-motion's MotionConfig nonce, react-remove-scroll-bar's
        // __webpack_nonce__), the tenant injector does not yet. That also forces
        // index.html to be rendered per request instead of served as a static
        // asset, which is an architectural trade, so it is deliberately NOT done
        // here. Scope, stated plainly: this is a CSS-injection surface (overlay,
        // selector-based exfiltration) — NOT script execution, because scriptSrc
        // below carries no unsafe directive.
        styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
        fontSrc: ["'self'", "https://fonts.gstatic.com"],
        imgSrc: ["'self'", "data:", "https:"],
        scriptSrc: ["'self'"],
        connectSrc: ["'self'", "wss:", "ws:"],
        // objectSrc/frameSrc were absent, so both fell back to defaultSrc 'self'.
        // 'self' is weaker than it looks for these two: any same-origin path that
        // can be made to echo attacker-controlled bytes becomes an <object> or
        // <iframe> payload — the classic plugin/embedding vector, and the one
        // CSP hardening guidance always calls out explicitly. This client uses
        // NO <object>, <embed>, <applet> or <iframe> (verified against
        // client/src and the built bundle), so 'none' costs nothing and closes
        // both. frameAncestors already stops ExSIEM being framed; frameSrc stops
        // ExSIEM framing anything, which is the phishing-overlay direction.
        objectSrc: ["'none'"],
        frameSrc: ["'none'"],
        frameAncestors: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"]
      }
    },
    crossOriginEmbedderPolicy: false,
    // HSTS is NOT left to helmet: helmet emits it on every response, TLS or not.
    // hstsMiddleware below sends the same value only when req.secure is true.
    hsts: false,
  }));
  app.use(hstsMiddleware);

  // CORS configuration.
  // In production the API and SPA are served from the same Express origin, so
  // cross-origin requests are blocked by default (safest posture).
  // Set ALLOWED_ORIGINS=https://other.example.com to open up external clients.
  const allowedOrigins = process.env.ALLOWED_ORIGINS
    ? process.env.ALLOWED_ORIGINS.split(',').map(o => o.trim()).filter(Boolean)
    : [];

  const devOrigins = ['http://localhost:5000', 'http://127.0.0.1:5000', 'http://0.0.0.0:5000'];
  app.use(cors({
    origin: process.env.NODE_ENV === 'production'
      ? (allowedOrigins.length > 0 ? allowedOrigins : false)
      : devOrigins,   // dev: restrict to localhost only (not wildcard true)
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    // X-Selected-Tenant carries the superadmin tenant scope and x-api-key is the
    // documented machine-auth header; omitting them meant a cross-origin SPA or API
    // client had those headers stripped by the browser — the tenant switcher would
    // silently act on the wrong tenant and key auth would fail. Harmless in the
    // default same-origin deployment, load-bearing in a split-origin one.
    // X-Tenant-Scope is the aggregated parent+descendant view selector
    // (server/tenantScope.ts); without it a split-origin SPA's preflight fails
    // the moment the operator turns aggregation on (AC-07).
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With', 'X-Selected-Tenant', 'X-Tenant-Scope', 'x-api-key'],
    // X-Total-Count is unreadable from JS unless explicitly exposed, so every
    // server-side paginated table (cases, offenses, audit + login events,
    // vulnerabilities) would render "0 results" / no pager cross-origin.
    // X-Tenant-Scope on a response confirms the server actually honoured the
    // aggregated view (it is refused, not silently narrowed, otherwise).
    exposedHeaders: ['X-Total-Count', 'X-Tenant-Scope'],
  }));

  // Block dangerous HTTP methods (TRACE enables XST attacks, TRACK is non-standard)
  app.use((req: Request, res: Response, next: NextFunction) => {
    if (req.method === 'TRACE' || req.method === 'TRACK') {
      return res.status(405).set('Allow', 'GET, POST, PUT, PATCH, DELETE, OPTIONS').json({ error: 'Method not allowed' });
    }
    next();
  });

  // Input validation on all routes
  app.use(validateInput);

  // Global API rate limiting
  app.use('/api', apiLimiter);
};

import { auditLog as structuredAuditLog, securityLog as structuredSecurityLog, createChildLogger as _auditChildLogger } from './logger';
const _auditStoreLog = _auditChildLogger('audit-store');

// Count of compliance-critical audit events whose durable/queryable write failed
// (winston still has the line, but the DB row the audit UI reads is missing).
// Exposed so /metrics and health can surface a nonzero value as an integrity alarm.
let durableAuditWriteFailures = 0;
export function getDurableAuditWriteFailures(): number { return durableAuditWriteFailures; }

// In-flight durable audit writes. auditLog() is called synchronously and never
// awaited (a DB blip must not break a request), so the row for an event lands
// some milliseconds AFTER the response that caused it. That is the design; what
// it leaves is no way to know when it has landed. A test that purges its tenant
// straight after its last request raced the write and found one audit row it
// had just been told it deleted (rule-edit-keeps-rule-logic, on a slow runner),
// and a graceful shutdown has the same blind spot. Registration is synchronous
// inside auditLog, so by the time a response is sent its write is already here.
const _pendingDurableAuditWrites = new Set<Promise<void>>();
export async function awaitPendingAuditWrites(): Promise<void> {
  while (_pendingDurableAuditWrites.size > 0) await Promise.allSettled([..._pendingDurableAuditWrites]);
}

// Compliance-critical events that must also land in the DURABLE, queryable
// security_audit_events DB table (what the admin audit UIs + compliance queries read),
// not only the rotating winston files. auditLog historically wrote ONLY to winston, so
// the ~90 mutating events below (user/offense/ioc/dashboard/retention/config changes,
// data exports, lockdowns, MFA/security incidents) were invisible to the audit API — an
// admin destroying evidence left no queryable trace. Login/session events are EXCLUDED
// here because localAuth writes them straight to createSecurityAuditEvent (no double
// write); the high-volume telemetry events (ai_search_query, rate_limit_exceeded) are
// left winston-only to avoid flooding the table.
const DURABLE_AUDIT_EVENTS: ReadonlySet<string> = new Set([
  'user_created', 'user_updated', 'user_deleted',
  'offense_created', 'offense_updated', 'offense_deleted',
  // The full case lifecycle is durable, not just destruction: a case is the
  // chain-of-custody record, so who opened, changed, and assigned it is a
  // compliance question the audit API must answer.
  'case_created', 'case_updated', 'case_assigned', 'case_deleted',
  // Who may see WHICH customer tenants is itself a security posture — every
  // grant-set change must be queryable, not a rotating log line.
  'tenant_grants_updated',
  // …and so is the tenant hierarchy, which hands a parent tenant's users their
  // own role inside every child: every parent set, cleared or link switch
  // flipped is recorded with its before and after.
  'tenant_hierarchy_changed',
  'alert_created', 'alert_updated', 'alert_deleted',
  'ioc_created', 'ioc_updated', 'ioc_deleted',
  'dashboard_created', 'dashboard_updated', 'dashboard_deleted', 'dashboard_shared',
  'widget_created', 'widget_updated', 'widget_deleted',
  'config_changed', 'config_change', 'ai_config_change', 'configuration_change', 'system_config_updated',
  'data_export', 'data_modified',
  'system_lockdown', 'deployment_action', 'mfa_configuration',
  'security_alert', 'suspicious_activity', 'tenant_isolation_violation', 'unauthorized_access',
  'audit_log_accessed', 'file_upload',
  'retention_policy_created', 'retention_policy_updated', 'retention_policy_deleted',
  // Agent credential lifecycle changes must be queryable: a revoked agent should
  // leave an attributable record even when the caller does not pass req to auditLog.
  'agent_revoked',
  // Support access must be DURABLE: "who could see this deployment, and when"
  // is a compliance question, and a rotating winston file is not an answer.
  'support_access_granted', 'support_access_revoked', 'support_access_rejected',
  // SCIM provisioning: who minted/revoked an IdP credential, and every account
  // an IdP created, changed or deactivated through it. The IdP is not a
  // session, so these rows carry the token id and the target user as the
  // resource rather than an actor id.
  'scim_token_created', 'scim_token_revoked',
  'scim_user_created', 'scim_user_updated', 'scim_user_deactivated',
]);

// Enhanced audit logging for security events using structured logging
export const auditLog = (eventOrObject: string | any, detailsOrReq?: any, req?: any) => {
  let event: string;
  let details: any;
  let request: Request | undefined;

  // Handle different calling patterns for backward compatibility
  if (typeof eventOrObject === 'string') {
    // New format: auditLog(event, details, req)
    event = eventOrObject;
    details = detailsOrReq;
    request = req;
  } else {
    // Legacy format: auditLog({event, details, ...}, req)
    event = eventOrObject.event;
    details = eventOrObject;
    request = detailsOrReq;
  }

  const user = request ? (request as any).user : null;
  
  // Extract user information for the audit record. role/tenantId are recorded from
  // the SERVER-stamped fields ONLY (the values authorization actually enforces) — the
  // untrusted IdP claims.role/claims.tenant_id are never read here, so the audit trail
  // can never record an actor role/tenant that differs from what was enforced. id/email
  // fall back to the OIDC claims (identity, not authorization) only when absent.
  const userInfo = user ? {
    id: user.id ?? user.claims?.sub,
    email: user.email ?? user.claims?.email,
    tenantId: user.tenantId,
    role: user.role,
  } : null;

  // Use the new structured audit logging
  structuredAuditLog(event, details, userInfo, request);

  // Also log as security event if it's security-related
  if (isSecurityEvent(event)) {
    const severity = getEventSeverity(event, details);
    structuredSecurityLog(event, details, severity, userInfo, request);
  }

  // Durable/queryable dual-write for compliance-critical events (see DURABLE_AUDIT_EVENTS).
  // Best-effort and NON-BLOCKING: auditLog is called synchronously in request handlers
  // and its callers don't await it, so a DB blip must never break the request or lose the
  // winston line already written above. Lazy storage import avoids the security↔storage
  // import cycle (same pattern as elsewhere in this file).
  if (DURABLE_AUDIT_EVENTS.has(event)) {
    const severity = getEventSeverity(event, details);
    const ip = request ? String((request as any).ip || ((request as any).socket?.remoteAddress) || "").replace(/^::ffff:/i, "") : "";
    const ua = request ? String((request.headers?.["user-agent"] as string) ?? "") : "";
    const outcome = (details && (details.success === false || details.outcome === "failure")) ? "failure" : "success";
    // Older mutation handlers pass an explicitly server-derived userId/tenantId
    // inside details but omit the Request argument. Persist those values in the
    // indexed audit columns as a compatibility fallback so audit filtering and
    // compliance reporting do not silently see blank actor/tenant dimensions.
    const durableUserId = userInfo?.id ?? (typeof details?.userId === "string" ? details.userId : null);
    const durableTenantId = userInfo?.tenantId ?? (typeof details?.tenantId === "string" ? details.tenantId : null);
    const durableResourceId = details?.resourceId ?? details?.offenseId ?? details?.sourceId ?? details?.agentId ?? details?.ruleId ?? details?.iocId ?? details?.userId ?? details?.id ?? null;
    let releaseAuditWrite!: () => void;
    const trackedAuditWrite = new Promise<void>((r) => { releaseAuditWrite = r; });
    _pendingDurableAuditWrites.add(trackedAuditWrite);
    void (async () => {
      try {
        const { storage } = await import("./storage");
        await storage.createSecurityAuditEvent({
          eventType: event,
          severity,
          source: "api",
          description: typeof details?.description === "string" ? details.description.slice(0, 500) : null,
          details: (details ?? null) as any,
          userId: durableUserId,
          tenantId: durableTenantId,
          ipAddress: ip || null,
          userAgent: ua ? ua.slice(0, 500) : null,
          resourceType: (details?.resourceType ?? null) as any,
          resourceId: durableResourceId as any,
          outcome,
        } as any);
      } catch (err: any) {
        // Winston already captured this event; log the store failure and move on.
        _auditStoreLog.error(`durable audit-event write failed for '${event}': ${err?.message ?? String(err)}`);
        // Make the GAP visible. A compliance-critical event (user/role/tenant
        // deletion, MFA disable, retention purge, data export) whose queryable
        // audit row was silently dropped is exactly what an attacker wants — the
        // action succeeded but the trail the audit UI/compliance queries read is
        // missing. Surface a distinct high-severity `audit_write_failed` security
        // event (which flows into the platform's own security-event stream /
        // alerting) and bump a counter, so a durable-audit gap is loud rather than
        // buried in an error log. Still NON-BLOCKING: the originating action is not
        // rolled back — this is observability, not a fail-closed gate.
        durableAuditWriteFailures++;
        try {
          structuredSecurityLog(
            "audit_write_failed",
            { failedEvent: event, error: err?.message ?? String(err), tenantId: userInfo?.tenantId ?? null, userId: userInfo?.id ?? null },
            "critical",
            userInfo,
            request,
          );
        } catch { /* never let the alarm itself throw out of the audit path */ }
      } finally {
        _pendingDurableAuditWrites.delete(trackedAuditWrite);
        releaseAuditWrite();
      }
    })();
  }
};

// Helper function to determine if event is security-related
function isSecurityEvent(event: string): boolean {
  const securityEvents = [
    'login_success', 'login_failure', 'logout', 'unauthorized_access',
    'tenant_isolation_violation', 'rate_limit_exceeded', 'suspicious_activity',
    'file_upload', 'ai_search_query', 'config_changed', 'system_lockdown',
    'mfa_configuration', 'security_alert', 'system_config_updated'
  ];
  
  return securityEvents.includes(event);
}

// Helper function to determine event severity
function getEventSeverity(event: string, details: any): 'low' | 'medium' | 'high' | 'critical' {
  switch (event) {
    case 'login_failure':
    case 'unauthorized_access':
    case 'tenant_isolation_violation':
    case 'suspicious_activity':
      return 'high';
    case 'system_lockdown':
    case 'security_alert':
      return 'critical';
    case 'rate_limit_exceeded':
    case 'config_changed':
    case 'mfa_configuration':
      return 'medium';
    default:
      return 'low';
  }
}

// Security event types
export const SecurityEvents = {
  // Agent credential lifecycle. Named rather than passed as a bare string at the
  // call site: the durable-audit allowlist is keyed on this exact value, so a
  // typo would be a silently non-durable security event.
  AGENT_REVOKED: 'agent_revoked',
  LOGIN_SUCCESS: 'login_success',
  LOGIN_FAILURE: 'login_failure',
  LOGOUT: 'logout',
  UNAUTHORIZED_ACCESS: 'unauthorized_access',
  TENANT_ISOLATION_VIOLATION: 'tenant_isolation_violation',
  RATE_LIMIT_EXCEEDED: 'rate_limit_exceeded',
  FILE_UPLOAD: 'file_upload',
  AI_SEARCH_QUERY: 'ai_search_query',
  SUSPICIOUS_ACTIVITY: 'suspicious_activity',
  USER_CREATED: 'user_created',
  USER_UPDATED: 'user_updated',
  USER_DELETED: 'user_deleted',
  OFFENSE_CREATED: 'offense_created',
  OFFENSE_UPDATED: 'offense_updated',
  OFFENSE_DELETED: 'offense_deleted',
  TENANT_GRANTS_UPDATED: 'tenant_grants_updated',
  TENANT_HIERARCHY_CHANGED: 'tenant_hierarchy_changed',
  CASE_CREATED: 'case_created',
  CASE_UPDATED: 'case_updated',
  CASE_ASSIGNED: 'case_assigned',
  CASE_DELETED: 'case_deleted',
  CONFIG_CHANGED: 'config_changed',
  CONFIG_CHANGE: 'config_change',
  AI_CONFIG_CHANGE: 'ai_config_change',
  DATA_MODIFIED: 'data_modified',
  DATA_EXPORT: 'data_export',
  ALERT_CREATED: 'alert_created',
  ALERT_UPDATED: 'alert_updated',
  ALERT_DELETED: 'alert_deleted',
  IOC_CREATED: 'ioc_created',
  IOC_UPDATED: 'ioc_updated',
  IOC_DELETED: 'ioc_deleted',
  DATA_SYNC: 'data_sync',
  DASHBOARD_CREATED: 'dashboard_created',
  DASHBOARD_UPDATED: 'dashboard_updated',
  DASHBOARD_DELETED: 'dashboard_deleted',
  DASHBOARD_SHARED: 'dashboard_shared',
  WIDGET_CREATED: 'widget_created',
  WIDGET_UPDATED: 'widget_updated',
  WIDGET_DELETED: 'widget_deleted',
  AI_DASHBOARD_GENERATED: 'ai_dashboard_generated',
  // Additional security events
  SYSTEM_LOCKDOWN: 'system_lockdown',
  CONFIGURATION_CHANGE: 'configuration_change',
  DEPLOYMENT_ACTION: 'deployment_action',
  MFA_CONFIGURATION: 'mfa_configuration',
  SECURITY_ALERT: 'security_alert',
  SYSTEM_CONFIG_UPDATED: 'system_config_updated',
  AUDIT_LOG_ACCESSED: 'audit_log_accessed',
  // Retention policy events
  RETENTION_POLICY_CREATED: 'retention_policy_created',
  RETENTION_POLICY_UPDATED: 'retention_policy_updated',
  RETENTION_POLICY_DELETED: 'retention_policy_deleted',
  // Support access — the ONLY key ExSIEM issues. It unlocks nothing, so the
  // record that a third party was granted (or had withdrawn) the operator's
  // consent to look at this deployment IS the entire point of the key.
  SUPPORT_ACCESS_GRANTED: 'support_access_granted',
  SUPPORT_ACCESS_REVOKED: 'support_access_revoked',
  SUPPORT_ACCESS_REJECTED: 'support_access_rejected',
  // SCIM 2.0 provisioning (server/scimRoutes.ts). Token lifecycle and every
  // IdP-driven account mutation are durable; auth failures are winston-only
  // (rate-limited, and a flood of bad bearers must not flood the audit table).
  SCIM_TOKEN_CREATED: 'scim_token_created',
  SCIM_TOKEN_REVOKED: 'scim_token_revoked',
  SCIM_USER_CREATED: 'scim_user_created',
  SCIM_USER_UPDATED: 'scim_user_updated',
  SCIM_USER_DEACTIVATED: 'scim_user_deactivated',
  SCIM_AUTH_FAILURE: 'scim_auth_failure',
} as const;

// ==========================================
// FIELD ENCRYPTION UTILITIES
// ==========================================

import { createCipheriv, createDecipheriv, randomBytes, scryptSync, scrypt as scryptAsync, createHash } from "crypto";
import { createChildLogger as _secLog } from './logger';
import { isPrivateOrReservedIp } from "./ipScope";
import { ClusterRateLimitStore } from "./lib/clusterRateLimitStore";
const _fieldLog = _secLog('field-encryption');

// Resolve the field-encryption key lazily. We must NOT throw at module load:
// security.ts is imported transitively by many modules (rate limiters, tenant
// isolation, audit, SSRF guard) that don't touch field encryption, including
// DB-free unit tests and CLI tooling. Throwing here would make the whole module
// un-importable without the key. Instead we fail loudly the first time field
// encryption is actually used without a configured key — preserving the
// "never ship a weak default" guarantee at the point it matters.
let _fallbackKeyWarned = false;
function getEncryptionKey(): string {
  const dedicated = process.env.FIELD_ENCRYPTION_KEY;
  if (dedicated) return dedicated;
  // No dedicated key. In production this is unreachable in a normal boot —
  // enforceStartupSecurity refuses to start without FIELD_ENCRYPTION_KEY, and
  // with one equal to SESSION_SECRET — but a tool or test harness that
  // imports this module without the boot check must not quietly encrypt with
  // the cookie-signing secret (audit L-02: one key across two trust domains,
  // and rotating the session secret silently orphans every ciphertext).
  // Development keeps the SESSION_SECRET fallback so a laptop `.env` with the
  // two required values still runs, and says so once.
  if (process.env.NODE_ENV === "production") {
    throw new Error(
      "FIELD_ENCRYPTION_KEY must be set in production, and must differ from SESSION_SECRET. " +
      "Generate with: openssl rand -base64 32"
    );
  }
  const fallback = process.env.SESSION_SECRET;
  if (!fallback) {
    throw new Error(
      "FIELD_ENCRYPTION_KEY (or, outside production, SESSION_SECRET) env var must be set to use field encryption. " +
      "Generate with: openssl rand -base64 32"
    );
  }
  if (!_fallbackKeyWarned) {
    _fallbackKeyWarned = true;
    _fieldLog.warn(
      "FIELD_ENCRYPTION_KEY is not set — field encryption is using SESSION_SECRET (development fallback). " +
      "Production refuses to boot this way; set a dedicated key: openssl rand -base64 32",
    );
  }
  return fallback;
}

// scrypt key-derivation cache. scryptSync (N=16384) costs tens of ms of PURE
// event-loop block per call, and it ran on REQUEST paths: getAiModels()
// decrypts every model key per hit (system-status polls, AI dashboard, log
// analysis), so a handful of encrypted rows froze every concurrent request
// for a burst — a steady source of intermittent UI lag. The derived key for a
// given (master key, salt) pair never changes, and the salt is embedded in
// each ciphertext, so repeated decrypts of the same row are pure cache hits.
// Keys are 32-byte Buffers keyed by saltHex; bounded LRU-ish (insertion-order
// eviction) so ciphertext churn can't grow the map without limit.
const _scryptCache = new Map<string, Buffer>();
const SCRYPT_CACHE_MAX = 5000;
function deriveFieldKey(masterKey: string, salt: Buffer, saltHex: string): Buffer {
  // Cache key includes a hash-free master-key discriminator length check only —
  // the master key is process-wide constant, so saltHex alone identifies the
  // derivation. If the key were ever rotated in-process, stale entries would
  // produce auth-tag failures, not wrong plaintext (GCM authenticates).
  const cached = _scryptCache.get(saltHex);
  if (cached) return cached;
  const key = scryptSync(masterKey, salt, 32);
  if (_scryptCache.size >= SCRYPT_CACHE_MAX) {
    const oldest = _scryptCache.keys().next().value;
    if (oldest !== undefined) _scryptCache.delete(oldest);
  }
  _scryptCache.set(saltHex, key);
  return key;
}

/**
 * Derive the keys for a LIST of stored values off the event loop, before they
 * are decrypted one by one.
 *
 * Every stored value has its own salt, so the first decrypt of each is one
 * scryptSync — about 33 ms in which this process answers nothing. A list read
 * maps decrypt over its rows: 19 AI-model keys held the loop for 624 ms at
 * every start (profiled, 2026-11-27), and the cost grows with every tenant
 * that stores a key of its own. The same derivation through the thread pool
 * leaves the loop free; decryptField then finds each key in the cache.
 *
 * Nothing here decides anything: a value that is not an encrypted frame, or a
 * derivation that fails, is skipped and decryptField treats it as before.
 */
export async function warmFieldKeys(values: Array<string | null | undefined>): Promise<number> {
  let masterKey: string;
  try { masterKey = getEncryptionKey(); } catch { return 0; }
  const salts = new Set<string>();
  for (const v of values) {
    if (typeof v !== "string" || !isEncrypted(v)) continue;
    const saltHex = v.split(":")[0];
    if (/^[0-9a-f]{32}$/i.test(saltHex) && !_scryptCache.has(saltHex)) salts.add(saltHex);
  }
  // At most the cache can hold, newest kept — and four at a time, the size of
  // the default thread pool, so a long list does not queue behind itself.
  const todo = [...salts].slice(-SCRYPT_CACHE_MAX);
  let derived = 0;
  for (let i = 0; i < todo.length; i += 4) {
    await Promise.all(todo.slice(i, i + 4).map((saltHex) => new Promise<void>((resolve) => {
      scryptAsync(masterKey, Buffer.from(saltHex, "hex"), 32, (err, key) => {
        if (!err && !_scryptCache.has(saltHex)) {
          if (_scryptCache.size >= SCRYPT_CACHE_MAX) {
            const oldest = _scryptCache.keys().next().value;
            if (oldest !== undefined) _scryptCache.delete(oldest);
          }
          _scryptCache.set(saltHex, key);
          derived++;
        }
        resolve();
      });
    })));
  }
  return derived;
}

/** The same rows, once the keys their `apiKey` values need have been derived off the event loop. */
export async function withKeysDerived<T>(rows: T[]): Promise<T[]> {
  await warmFieldKeys(rows.map((r) => (r as { apiKey?: string | null } | null)?.apiKey));
  return rows;
}

/**
 * Suffix of a ciphertext that is BOUND to a context (AES-GCM additional
 * authenticated data). A bound value decrypts only when the caller presents
 * the same context it was encrypted under, so a ciphertext copied from one
 * row, column or tenant into another does not decrypt there — the property the
 * September 2026 review asked for (D-10). The suffix is part of the format,
 * not a hint: a bound value with the suffix cut off fails authentication,
 * because the context is in the tag.
 */
const BOUND_SUFFIX = ":a1";

/** The context string for a stored secret: where it lives and whose it is. */
export function fieldContext(table: string, column: string, tenantId: string): string {
  return `${table}.${column}:${tenantId}`;
}

/**
 * Encrypt a field for storage. With `context` (see fieldContext) the result is
 * bound to it; without, it is the original unbound format every existing row
 * uses.
 */
export function encryptField(plaintext: string, context?: string): string {
  const ENCRYPTION_KEY = getEncryptionKey();
  const salt = randomBytes(16);
  // Fresh random salt per encryption — cache the derivation anyway so the
  // immediate decrypt-after-encrypt paths (verify/read-back) hit it.
  const key = deriveFieldKey(ENCRYPTION_KEY, salt, salt.toString('hex'));
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  if (context !== undefined) {
    if (typeof context !== 'string' || context.length === 0) throw new Error("encryptField: an empty context binds nothing");
    cipher.setAAD(Buffer.from(context, 'utf8'));
  }
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `${salt.toString('hex')}:${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted.toString('hex')}${context !== undefined ? BOUND_SUFFIX : ''}`;
}

/**
 * Is this the bound frame — `salt:iv:tag:ciphertext:a1` — rather than the
 * original `salt:iv:tag:ciphertext`?
 *
 * Counted in fields, never read off the end of the string. The marker is two
 * hex digits, and so is a one-byte ciphertext: an UNBOUND value whose single
 * ciphertext byte happened to be 0xa1 ends in ":a1" too, and `endsWith` called
 * it bound — so a one-character secret failed to decrypt once in 256
 * encryptions ("value is bound to a context and none was presented"). That is
 * what failed tests/field-key-separation in CI twice without reproducing.
 */
function isBoundFrame(encryptedStr: string): boolean {
  const parts = encryptedStr.split(':');
  return parts.length === 5 && `:${parts[4]}` === BOUND_SUFFIX;
}

/**
 * Decrypt a stored field.
 *
 * `context` given: the value MUST be bound to exactly that context. An unbound
 * (original-format) value is refused — otherwise binding would be optional for
 * whoever can write the column, who would simply plant an unbound ciphertext.
 * A column therefore passes a context only once every row in it is bound.
 * `context` omitted: the original behaviour, for the columns not yet bound; a
 * bound value presented without its context is refused rather than guessed at.
 */
export function decryptField(encryptedStr: string, context?: string): string {
  try {
    const ENCRYPTION_KEY = getEncryptionKey();
    const bound = isBoundFrame(encryptedStr);
    if (context !== undefined && !bound) throw new Error("value is not bound to a context, and this column requires it");
    if (context === undefined && bound) throw new Error("value is bound to a context and none was presented");
    const [saltHex, ivHex, authTagHex, ciphertextHex] = (bound ? encryptedStr.slice(0, -BOUND_SUFFIX.length) : encryptedStr).split(':');
    if (!saltHex || !ivHex || !authTagHex || !ciphertextHex) {
      if (context !== undefined) throw new Error("malformed encrypted field");
      return encryptedStr;
    }
    // Frame lengths are checked BEFORE the key is touched, and the decipher is
    // told the tag length. Without `authTagLength`, Node accepts any tag of
    // 4, 8, 12, 13, 14, 15 or 16 bytes at setAuthTag() — so a stored value whose
    // tag had been cut to 4 bytes still decrypted, and the integrity guarantee
    // silently fell from 128 bits to 32. (isEncrypted() rejects such a value,
    // but not every caller goes through it.) A malformed frame is a hard
    // failure, never a pass-through of the input.
    const salt = Buffer.from(saltHex, 'hex');
    const iv = Buffer.from(ivHex, 'hex');
    const authTag = Buffer.from(authTagHex, 'hex');
    const ciphertext = Buffer.from(ciphertextHex, 'hex');
    if (!/^[0-9a-f]+$/i.test(saltHex + ivHex + authTagHex + ciphertextHex)
        || salt.length !== 16 || iv.length !== 12 || authTag.length !== 16 || ciphertext.length === 0) {
      throw new Error(`malformed encrypted field (salt ${salt.length}B, iv ${iv.length}B, tag ${authTag.length}B)`);
    }
    const key = deriveFieldKey(ENCRYPTION_KEY, salt, saltHex);
    const decipher = createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
    decipher.setAuthTag(authTag);
    if (context !== undefined) decipher.setAAD(Buffer.from(context, 'utf8'));
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
  } catch (err: any) {
    _fieldLog.error(`decryptField failed — possible key rotation mismatch or corrupt ciphertext: ${err?.message ?? String(err)}`, { stack: err?.stack });
    throw new Error("Field decryption failed");
  }
}

export function isEncrypted(value: string): boolean {
  return /^[0-9a-f]{32}:[0-9a-f]{24}:[0-9a-f]{32}:[0-9a-f]+(?::a1)?$/.test(value);
}

// Chat/webhook providers whose top-level `apiEndpoint` column is itself a BEARER SECRET
// — a Slack/Discord/Teams/Mattermost/custom incoming-webhook URL embeds an unguessable
// token, so possession of the URL = the ability to post. These endpoints must be
// encrypted at rest like every other integration secret (they were previously stored
// plaintext while being masked on read — a DB/backup/replica leak exposed them). Kept in
// lockstep with the WEBHOOK_SECRET_PROVIDERS masking sets in integrationRoutes/productionSiem.
export const WEBHOOK_SECRET_PROVIDERS = new Set(['slack', 'discord', 'teams', 'mattermost', 'custom_webhook']);

/**
 * Encrypt a connector's `apiEndpoint` at rest ONLY for webhook-secret providers (a
 * generic REST base URL for other providers is not a credential). Idempotent
 * (already-ciphertext passes through) and a no-op for empty/non-webhook values, so it is
 * safe to call on every write. Callers must have already restored a resubmitted
 * "••••••••" mask sentinel and run the SSRF check on the plaintext before calling this.
 */
export function encryptWebhookEndpoint(provider: string | null | undefined, value: any): any {
  if (typeof value !== 'string' || value.length === 0) return value;
  if (!provider || !WEBHOOK_SECRET_PROVIDERS.has(provider)) return value;
  if (isEncrypted(value)) return value;
  return encryptField(value);
}

/** Dual-read companion: decrypt an `apiEndpoint` if it is ciphertext, else pass legacy
 * plaintext through unchanged — so existing plaintext rows keep dispatching while new
 * writes are encrypted. Call at every network read of a connector's apiEndpoint. */
export function decryptWebhookEndpoint(value: any): any {
  return (typeof value === 'string' && isEncrypted(value)) ? decryptField(value) : value;
}

// Dual-read for the TOTP seed at rest: new secrets are stored via encryptField
// (AES-256-GCM), but rows written before encryption hold a raw base32 seed. Return
// the decrypted base32 when the stored value is ciphertext, else pass the legacy
// plaintext through unchanged — so existing enrollments keep validating while new
// ones are encrypted. A backfill re-encrypts legacy rows lazily on next write.
export function decryptMfaSecret(stored: string): string {
  return isEncrypted(stored) ? decryptField(stored) : stored;
}

// ─────────────────────────────────────────────────────────────────────────────
// SSRF GUARD (shared) — block requests to private/loopback/metadata targets
// ─────────────────────────────────────────────────────────────────────────────

// Local AI model types (Ollama, vLLM, etc.) run on the same host and are
// allowed to use loopback/private addresses when explicitly flagged.
const LOCAL_AI_MODEL_TYPES = new Set([
  "local", "ollama", "vllm", "llamafile", "gguf", "transformers", "onnx", "tensorrt",
]);

/**
 * Returns true if `raw` is a safe outbound URL (public http/https host).
 * Blocks loopback, RFC-1918, CGNAT, link-local, IPv6 ULA/link-local,
 * IPv4-mapped IPv6, decimal/hex integer IPs, and cloud metadata endpoints.
 * When `modelType` is a local-AI type, loopback/private hosts are permitted.
 */
export function isAllowedFetchUrl(raw: string, modelType?: string): boolean {
  let url: URL;
  try { url = new URL(raw); } catch { return false; }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return false;
  let h = url.hostname.toLowerCase();
  // Normalize bracketed IPv6 form
  if (h.startsWith('[') && h.endsWith(']')) h = h.slice(1, -1);

  const isLocalModelType = !!modelType && LOCAL_AI_MODEL_TYPES.has(modelType);

  // Hostname-based metadata / internal targets
  if (h === 'metadata.google.internal' || h.endsWith('.internal') || h.endsWith('.local')) return false;
  if (!isLocalModelType && h === 'localhost') return false;

  // IPv6 loopback / ULA / link-local
  if (h === '::1') return isLocalModelType;
  if (/^fc[0-9a-f]{2}:/i.test(h) || /^fd[0-9a-f]{2}:/i.test(h) || /^fe80:/i.test(h)) return false;
  // IPv4-mapped IPv6: decode the embedded IPv4 and let the RFC-1918 / metadata
  // checks below evaluate it. Node's URL serializes these to hex-piece form
  // (::ffff:169.254.169.254 -> ::ffff:a9fe:a9fe), so the old ::ffff:<decimal>
  // string patterns never matched Node's output — every mapped RFC-1918,
  // link-local, and cloud-metadata address slipped through to `return true`
  // (an SSRF bypass to e.g. 169.254.169.254 instance-metadata).
  const mapped = h.match(/^::ffff:(.+)$/i);
  if (mapped) {
    let v4 = mapped[1];
    const hexPieces = v4.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
    if (hexPieces) {
      const hi = parseInt(hexPieces[1], 16), lo = parseInt(hexPieces[2], 16);
      v4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    }
    h = v4; // dotted quad (either decoded from hex or already decimal) → checks below
  }

  // Decimal or hex integer IP encodings (e.g. http://2130706433 == 127.0.0.1,
  // http://2852039166 == 169.254.169.254). The OS resolver (inet_aton) expands
  // these, so we must DECODE and range-check them — not wave them through for
  // local model types. Waving them through let a metadata/link-local address in
  // integer form bypass the 169.254.* block below (SSRF → cloud IMDS credential
  // theft), even though the dotted-quad form was correctly rejected.
  const intHost = /^\d{8,10}$/.test(h) ? parseInt(h, 10)
    : /^0x[0-9a-f]+$/i.test(h) ? parseInt(h, 16)
    : NaN;
  if (!Number.isNaN(intHost)) {
    if (intHost < 0 || intHost > 0xffffffff) return false; // outside IPv4 space → reject
    // Decode to a dotted quad and fall through to privatePatterns, so the
    // local-type carve-out (loopback / RFC-1918 only) applies uniformly.
    h = `${(intHost >>> 24) & 0xff}.${(intHost >>> 16) & 0xff}.${(intHost >>> 8) & 0xff}.${intHost & 0xff}`;
  }

  const privatePatterns = [
    /^127\.\d+\.\d+\.\d+$/,                         // loopback
    /^10\.\d+\.\d+\.\d+$/,                          // RFC-1918
    /^172\.(1[6-9]|2\d|3[01])\.\d+\.\d+$/,          // RFC-1918
    /^192\.168\.\d+\.\d+$/,                         // RFC-1918
    /^169\.254\.\d+\.\d+$/,                         // link-local / cloud metadata
    /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+$/, // CGNAT
    /^0\.0\.0\.0$/,
  ];
  if (privatePatterns.some(p => p.test(h))) {
    // Local model types run on the SAME host: permit loopback only. RFC-1918 / LAN
    // hosts are NOT "local" and are refused even here, matching the create/update
    // config gate (routes.ts) — a request-supplied local modelType must never open a
    // path to the internal network or cloud metadata. (Never allow 169.254/CGNAT.)
    if (isLocalModelType && /^127\.\d+\.\d+\.\d+$/.test(h)) return true;
    return false;
  }
  return true;
}

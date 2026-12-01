/**
 * SCIM 2.0 user provisioning (RFC 7643 / RFC 7644) — the HTTP surface.
 *
 * Two surfaces live here, deliberately separated by how they authenticate:
 *
 *   /api/scim/tokens      Tenant-admin management of SCIM bearer tokens.
 *                         Session-authenticated, tenant-isolated, admin-only,
 *                         and NOT reachable with an API key (a key edits its
 *                         own credential class, never mints a stronger one).
 *
 *   /scim/v2/*            What the identity provider (Okta, Entra ID) calls.
 *                         Bearer token ONLY — no session, no API key, no
 *                         cookie. The tenant is the token's tenant and is never
 *                         read from the request; a user in any other tenant is
 *                         a 404 on every read and write.
 *
 * Security model:
 *   - A token is a 256-bit random secret shown once; only its SHA-256 is
 *     stored (server/scim.ts). Lookup is by hash and the stored hash is then
 *     compared in constant time; revoked or unknown → 401 with a SCIM error.
 *   - Every provisioned role is clamped to the token's `maxRole` ceiling; the
 *     ceiling is never above admin; superadmin is refused. A token also cannot
 *     touch an EXISTING user above its ceiling (an analyst-ceiling token must
 *     not deactivate the tenant's admin), and superadmins are invisible to the
 *     surface entirely.
 *   - DELETE deactivates (isActive=false), never deletes: the audit trail and
 *     every FK that points at the user survive. Deactivation revokes the
 *     user's live sessions the same way the admin PATCH does.
 *   - A provisioned account has NO password. The user signs in through SSO or
 *     an admin-issued reset; SCIM never sets or reads credentials.
 *   - Bodies are capped at 64 KB (server/index.ts) and the surface is
 *     rate-limited per token and per source address through the fleet-wide
 *     cluster limiter store.
 *   - Off by default. A superadmin turns it on from the Single sign-on page
 *     (stored in system_settings, see server/directorySettings.ts), or the
 *     operator sets SCIM_ENABLED=true. While off, every /scim/v2 path is a
 *     plain 404 and token minting is refused with 503.
 *
 * #StumpIndustriesLLC;)
 */
import type { Express, Request, Response, NextFunction, RequestHandler } from "express";
import rateLimit from "express-rate-limit";
import { timingSafeEqual } from "crypto";
import { z } from "zod";
import { and, desc, eq, sql } from "drizzle-orm";
import { db } from "./db";
import { users, roles, scimTokens } from "@shared/schema";
import { storage } from "./storage";
import { invalidateAuthUserCache } from "./auth";
import { auditLog, SecurityEvents } from "./security";
import { requireAdmin, requireSuperAdmin, effectiveRoleFor, roleAtLeast } from "./rbac";
import { scimIsOn, setScimSwitch } from "./directorySettings";
import { asyncHandler } from "./lib/asyncHandler";
import { ClusterRateLimitStore } from "./lib/clusterRateLimitStore";
import { CacheService } from "./cacheService";
import { createChildLogger } from "./logger";
import {
  SCIM_CONTENT_TYPE, SCIM_LIST_SCHEMA, SCIM_USER_SCHEMA, SCIM_TOKEN_RE,
  SCIM_PROVISIONABLE_ROLES, SCIM_DEFAULT_MAX_ROLE,
  ScimError, scimErrorBody, generateScimToken, hashScimToken, scimTokenPrefixOf,
  resolveScimRole, roleWithinCeiling, parseScimFilter, parseScimPage, toScimUser,
  parseScimUserBody, applyScimPatch, serviceProviderConfig, userResourceType, userSchemaDocument,
  type ScimUserRow, type ScimPatchChanges,
} from "./scim";

const log = createChildLogger("scim");

/** SCIM_ENABLED=true in the environment, or switched on from the Single sign-on page. */
export async function scimEnabled(): Promise<boolean> {
  return (await scimIsOn()).enabled;
}

/** Requests per minute per token (and 5× that per source address). Floor 10. */
function scimRateLimitPerMin(): number {
  const n = Number(process.env.SCIM_RATE_LIMIT_PER_MIN);
  return Number.isFinite(n) && n >= 10 ? Math.floor(n) : 300;
}
// Read once: ClusterRateLimitStore takes its ceiling from the NUMBER it is
// initialised with (a function-valued limit is outside its contract).
const SCIM_PER_TOKEN_LIMIT = scimRateLimitPerMin();
const SCIM_PER_ADDRESS_LIMIT = SCIM_PER_TOKEN_LIMIT * 5;

// ── Boot-time schema ─────────────────────────────────────────────────────────

/**
 * Idempotent DDL so an UPGRADED install gets the table and columns at boot;
 * a fresh install gets them from `db:push` (shared/schema.ts declares both).
 * The shapes below mirror the schema declaration exactly — column types,
 * defaults, the FK name drizzle would generate — so a later push proposes no
 * change. Called from server/index.ts inside withStartupDdlLock.
 */
export async function ensureScimSchema(): Promise<void> {
  try {
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS scim_tokens (
        id           varchar PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id    varchar NOT NULL,
        name         text NOT NULL,
        token_hash   text NOT NULL,
        token_prefix text NOT NULL,
        max_role     text NOT NULL DEFAULT 'analyst',
        created_by   varchar,
        created_at   timestamp NOT NULL DEFAULT now(),
        last_used_at timestamp,
        revoked_at   timestamp,
        CONSTRAINT scim_tokens_tenant_id_tenants_id_fk FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
      )`);
    await db.execute(sql`CREATE INDEX IF NOT EXISTS idx_scim_tokens_tenant ON scim_tokens (tenant_id)`);
    await db.execute(sql`CREATE UNIQUE INDEX IF NOT EXISTS scim_tokens_hash_uniq ON scim_tokens (token_hash)`);
    // One statement per column: tests/db-push-drops-no-runtime-column.test.ts
    // reads each `ALTER TABLE … ADD COLUMN IF NOT EXISTS` on its own.
    await db.execute(sql`ALTER TABLE users ADD COLUMN IF NOT EXISTS scim_managed boolean NOT NULL DEFAULT false`);
    await db.execute(sql`ALTER TABLE users ADD COLUMN IF NOT EXISTS scim_external_id text`);
  } catch (e: any) {
    log.warn(`ensureScimSchema failed (non-fatal): ${e?.message ?? String(e)}`);
  }
}

// ── Helpers ──────────────────────────────────────────────────────────────────

function sendScim(res: Response, status: number, body: unknown): void {
  res.status(status).type(SCIM_CONTENT_TYPE).json(body);
}

function sendScimError(res: Response, status: number, detail: string, scimType?: string): void {
  if (status === 401) res.setHeader("WWW-Authenticate", 'Bearer realm="scim"');
  sendScim(res, status, scimErrorBody(status, detail, scimType));
}

function scimBaseUrl(req: Request): string {
  const configured = (process.env.PUBLIC_BASE_URL || "").trim().replace(/\/+$/, "");
  const origin = configured || `${req.protocol}://${req.get("host") ?? "localhost"}`;
  return `${origin}/scim/v2`;
}

/** The bearer the request presents, if it has the SCIM token shape. */
function presentedToken(req: Request): string | null {
  const h = req.headers.authorization;
  if (typeof h !== "string") return null;
  const m = h.match(/^Bearer\s+(\S+)$/i);
  if (!m) return null;
  return SCIM_TOKEN_RE.test(m[1]) ? m[1] : null;
}

type ScimTokenRow = typeof scimTokens.$inferSelect;
interface ScimRequest extends Request { scimToken?: ScimTokenRow }

// ── Rate limiting (fleet-wide, through the cluster limiter store) ────────────
//
// Two buckets. The token bucket is what "per token" means for a well-behaved
// IdP: one Okta org gets its own allowance whatever its egress addresses. The
// address bucket exists because the token bucket is keyed on a value the
// CALLER presents — a flood of freshly-invented tokens would otherwise get a
// fresh bucket each, and never be limited at all.
const scimIpLimiter = rateLimit({
  windowMs: 60_000,
  limit: SCIM_PER_ADDRESS_LIMIT,
  store: new ClusterRateLimitStore("http:scim-ip", 60_000),
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req: Request) => `ip:${req.ip ?? (req.socket as any)?.remoteAddress ?? "unknown"}`,
  validate: { keyGeneratorIpFallback: false },
  handler: (_req: Request, res: Response) => sendScimError(res, 429, "too many requests from this address", "tooMany"),
});
const scimTokenLimiter = rateLimit({
  windowMs: 60_000,
  limit: SCIM_PER_TOKEN_LIMIT,
  store: new ClusterRateLimitStore("http:scim-token", 60_000),
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req: Request) => {
    const t = presentedToken(req);
    return t ? `tok:${scimTokenPrefixOf(t)}` : `ip:${req.ip ?? (req.socket as any)?.remoteAddress ?? "unknown"}`;
  },
  validate: { keyGeneratorIpFallback: false },
  handler: (_req: Request, res: Response) => sendScimError(res, 429, "too many requests for this token", "tooMany"),
});

// ── Bearer authentication ────────────────────────────────────────────────────

/** 404 (not 401) while the feature is off: the surface does not exist. */
// A named function, not asyncHandler(...): the route inventory and every audit
// of a /scim/v2 chain read this middleware by its name.
const scimGate: RequestHandler = function scimGate(_req, res, next) {
  void scimEnabled().then(
    (on) => { if (on) next(); else sendScimError(res, 404, "SCIM provisioning is not enabled on this instance"); },
    next,
  );
};

const scimBearerAuth = async (req: ScimRequest, res: Response, next: NextFunction) => {
  const raw = presentedToken(req);
  const fail = (reason: string) => {
    auditLog(SecurityEvents.SCIM_AUTH_FAILURE, { reason, path: req.path, tokenPrefix: raw ? scimTokenPrefixOf(raw) : null }, req);
    return sendScimError(res, 401, "invalid or revoked SCIM bearer token");
  };
  if (!raw) return fail("missing_or_malformed_bearer");
  let row: ScimTokenRow | undefined;
  try {
    const hash = hashScimToken(raw);
    [row] = await db.select().from(scimTokens).where(eq(scimTokens.tokenHash, hash)).limit(1);
    // The index found the row by hash; the equality is still re-checked in
    // constant time so the comparison itself is never an oracle.
    if (!row || !timingSafeEqual(Buffer.from(hash, "utf8"), Buffer.from(row.tokenHash, "utf8"))) return fail("unknown_token");
  } catch (e: any) {
    log.error(`SCIM token lookup failed: ${e?.message ?? String(e)}`);
    res.setHeader("Retry-After", "2");
    return sendScimError(res, 503, "authentication temporarily unavailable");
  }
  if (row.revokedAt) return fail("revoked_token");
  req.scimToken = row;
  // Telemetry only; coalesced so a busy IdP does not write on every call.
  void db.execute(sql`UPDATE scim_tokens SET last_used_at = now() WHERE id = ${row.id} AND (last_used_at IS NULL OR last_used_at < now() - interval '60 seconds')`)
    .catch(() => { /* telemetry */ });
  next();
};

/** Key management is an interactive action — never reachable with an API key. */
function denyApiKeyAuth(req: any, res: Response, next: NextFunction) {
  if (req.authMethod === "api_key") {
    return res.status(403).json({ error: "scim_token_management_requires_session", message: "API keys cannot manage SCIM tokens; use an interactive session." });
  }
  next();
}

// ── Tenant-scoped user access ────────────────────────────────────────────────

/** COALESCE(roles.name, users.role) — the same effective role storage.getUser resolves. */
const effectiveRoleSql = sql<string>`COALESCE(${roles.name}, ${users.role}, 'viewer')`;
/** superadmin is cross-tenant platform authority: never listed, never addressable. */
const notSuperadmin = sql`${effectiveRoleSql} <> 'superadmin'`;

const userProjection = {
  id: users.id,
  email: users.email,
  firstName: users.firstName,
  lastName: users.lastName,
  role: effectiveRoleSql,
  isActive: users.isActive,
  scimExternalId: users.scimExternalId,
  scimManaged: users.scimManaged,
  createdAt: users.createdAt,
  updatedAt: users.updatedAt,
};

async function findTenantUser(tenantId: string, id: string): Promise<ScimUserRow | undefined> {
  if (typeof id !== "string" || id.length === 0 || id.length > 64) return undefined;
  const [row] = await db.select(userProjection).from(users).leftJoin(roles, eq(users.roleId, roles.id))
    .where(and(eq(users.id, id), eq(users.tenantId, tenantId), notSuperadmin)).limit(1);
  return row as ScimUserRow | undefined;
}

async function emailTaken(email: string, exceptId?: string): Promise<boolean> {
  const rows = await db.select({ id: users.id }).from(users)
    .where(sql`lower(${users.email}) = lower(${email})`).limit(2);
  return rows.some((r: { id: string }) => r.id !== exceptId);
}

/** Deactivation ends every live session the same way the admin PATCH does. */
async function deactivateSessions(userId: string, tokenId: string): Promise<void> {
  try { await storage.revokeAllUserSessions(userId, `scim:${tokenId}`); } catch (e: any) { log.warn(`session-audit revoke failed for ${userId}: ${e?.message ?? String(e)}`); }
  try {
    await db.execute(sql`
      DELETE FROM sessions
      WHERE sess->>'nativeUserId' = ${userId}
         OR sess->'passport'->>'user' = ${userId}
         OR sess->'passport'->'user'->'claims'->>'sub' = ${userId}
    `);
  } catch (e: any) { log.warn(`session-store cleanup failed for ${userId}: ${e?.message ?? String(e)}`); }
  invalidateAuthUserCache(userId);
}

function usersListCacheInvalidate(): void {
  try { CacheService.getInstance().deletePattern("query", "^users:"); } catch { /* cache is best-effort */ }
}

function handleScimError(res: Response, e: any, what: string): void {
  if (e instanceof ScimError) return sendScimError(res, e.status, e.detail, e.scimType);
  if (e?.code === "23505" || /unique/i.test(String(e?.message ?? ""))) return sendScimError(res, 409, "a user with this userName already exists", "uniqueness");
  log.error(`SCIM ${what} failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
  sendScimError(res, 500, "internal error");
}

/**
 * Apply attribute changes to an existing tenant user under the token's
 * ceiling. Shared by PUT and PATCH so the two cannot drift.
 */
async function applyChanges(req: ScimRequest, target: ScimUserRow, changes: ScimPatchChanges, mode: "put" | "patch"): Promise<ScimUserRow> {
  const token = req.scimToken!;
  if (!roleWithinCeiling(target.role, token.maxRole)) {
    throw new ScimError(403, "this user's role exceeds the token's provisionable ceiling", "mutability");
  }
  const set: Record<string, unknown> = { scimManaged: true, updatedAt: new Date() };
  if (changes.userName !== undefined && changes.userName !== target.email) {
    if (await emailTaken(changes.userName, target.id)) throw new ScimError(409, "a user with this userName already exists", "uniqueness");
    set.email = changes.userName;
  }
  if (changes.givenName !== undefined) set.firstName = changes.givenName;
  if (changes.familyName !== undefined) set.lastName = changes.familyName;
  if (changes.externalId !== undefined) set.scimExternalId = changes.externalId;
  let clamped = false;
  if (changes.role !== undefined) {
    const r = resolveScimRole(changes.role, token.maxRole);
    clamped = r.clamped;
    if (r.role !== target.role) { set.role = r.role; set.roleId = null; }
  }
  const deactivating = changes.active === false && target.isActive !== false;
  if (changes.active !== undefined) set.isActive = changes.active;

  await db.update(users).set(set as any).where(and(eq(users.id, target.id), eq(users.tenantId, token.tenantId)));
  if (deactivating) await deactivateSessions(target.id, token.id);
  else invalidateAuthUserCache(target.id);
  usersListCacheInvalidate();

  const event = deactivating ? SecurityEvents.SCIM_USER_DEACTIVATED : SecurityEvents.SCIM_USER_UPDATED;
  auditLog(event, {
    description: deactivating ? `SCIM deactivated user ${target.email}` : `SCIM ${mode.toUpperCase()} updated user ${target.email}`,
    tenantId: token.tenantId, resourceType: "user", resourceId: target.id,
    scimTokenId: token.id, scimTokenName: token.name, changes: Object.keys(set).filter((k) => k !== "updatedAt"), roleClamped: clamped,
  }, req);
  if (clamped) log.warn(`SCIM role request clamped to ceiling '${token.maxRole}' for user ${target.id} (token ${token.tokenPrefix})`);
  const fresh = await findTenantUser(token.tenantId, target.id);
  if (!fresh) throw new ScimError(404, "user not found", "noTarget");
  return fresh;
}

// ── Registration ─────────────────────────────────────────────────────────────

export function registerScimRoutes(app: Express, isAuthenticated: any, enforceTenantIsolation: any, apiLimiter: any): void {
  // ── Admin: SCIM token lifecycle (session + tenant + admin; never an API key) ──

  const createTokenSchema = z.object({
    name: z.string().trim().min(1).max(100),
    maxRole: z.enum(SCIM_PROVISIONABLE_ROLES).optional(),
  }).strip();

  app.post("/api/scim/tokens", apiLimiter, isAuthenticated, enforceTenantIsolation, requireAdmin, denyApiKeyAuth, async (req: any, res: Response) => {
    try {
      if (!(await scimEnabled())) {
        return res.status(503).json({ error: "scim_disabled", message: "SCIM provisioning is off. A superadmin turns it on under Sign-in & Access → Single sign-on." });
      }
      const tenantId: string | null = req.tenantId ?? null;
      if (!tenantId) return res.status(400).json({ error: "tenant_required", message: "Select a tenant to mint a SCIM token for." });
      const parsed = createTokenSchema.safeParse(req.body ?? {});
      if (!parsed.success) return res.status(400).json({ error: "validation_failed", details: parsed.error.flatten() });
      const maxRole = parsed.data.maxRole ?? SCIM_DEFAULT_MAX_ROLE;
      // The ceiling is bounded twice: the enum above never admits superadmin,
      // and the caller cannot issue a ceiling above their own effective role.
      if (!roleAtLeast(effectiveRoleFor(req), maxRole)) {
        return res.status(403).json({ error: "ceiling_exceeds_caller", message: `You cannot issue a SCIM token with ceiling '${maxRole}' — it exceeds your own role.` });
      }
      const gen = generateScimToken();
      const [row] = await db.insert(scimTokens).values({
        tenantId, name: parsed.data.name, tokenHash: gen.tokenHash, tokenPrefix: gen.tokenPrefix, maxRole,
        createdBy: req.user?.claims?.sub || req.user?.id || null,
      }).returning();
      auditLog(SecurityEvents.SCIM_TOKEN_CREATED, {
        description: `SCIM token '${row.name}' created (ceiling ${maxRole})`, tenantId, resourceType: "scim_token", resourceId: row.id, maxRole, tokenPrefix: row.tokenPrefix,
      }, req);
      res.status(201).json({
        id: row.id, name: row.name, tenantId: row.tenantId, maxRole: row.maxRole, tokenPrefix: row.tokenPrefix, createdAt: row.createdAt,
        // Shown ONCE. Only the hash is stored.
        token: gen.rawToken,
        baseUrl: scimBaseUrl(req),
      });
    } catch (e: any) {
      log.error(`create SCIM token failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
      res.status(500).json({ error: "scim_token_create_failed" });
    }
  });

  // Whether provisioning is on, and the base URL an identity provider is given.
  // The sign-in page shows it beside the token list so an admin can set up
  // Entra or Okta provisioning without reading docs for the URL.
  app.get("/api/scim/status", apiLimiter, isAuthenticated, enforceTenantIsolation, requireAdmin, denyApiKeyAuth, asyncHandler(async (req: any, res: Response) => {
    const { enabled, source } = await scimIsOn();
    res.json({
      enabled,
      // "env": SCIM_ENABLED=true in .env, which this page cannot overrule.
      source,
      canToggle: roleAtLeast(effectiveRoleFor(req), "superadmin") && source !== "env",
      baseUrl: scimBaseUrl(req),
    });
  }));

  // Turn SCIM on or off for the whole install, with no restart. Deployment-wide
  // (one /scim/v2 surface per server), so superadmin only, like LDAP sync.
  app.put("/api/scim/status", apiLimiter, isAuthenticated, requireSuperAdmin, denyApiKeyAuth, asyncHandler(async (req: any, res: Response) => {
    try {
      if (typeof req.body?.enabled !== "boolean") return res.status(400).json({ error: "validation_failed", message: "enabled must be true or false" });
      if (process.env.SCIM_ENABLED === "true" && req.body.enabled === false) {
        return res.status(409).json({ error: "scim_env_forced", message: "SCIM is on because the server's .env sets SCIM_ENABLED=true. Remove that line to control it from here." });
      }
      await setScimSwitch(req.body.enabled);
      auditLog(SecurityEvents.SYSTEM_CONFIG_UPDATED, { description: `SCIM provisioning turned ${req.body.enabled ? "on" : "off"}`, operation: "scim_switch", enabled: req.body.enabled }, req);
      const { enabled, source } = await scimIsOn();
      res.json({ enabled, source, canToggle: source !== "env", baseUrl: scimBaseUrl(req) });
    } catch (e: any) {
      log.error(`SCIM switch failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
      res.status(500).json({ error: "scim_switch_failed" });
    }
  }));

  app.get("/api/scim/tokens", apiLimiter, isAuthenticated, enforceTenantIsolation, requireAdmin, denyApiKeyAuth, async (req: any, res: Response) => {
    try {
      const tenantId: string | null = req.tenantId ?? null;
      if (!tenantId && !req.isSuperAdmin) return res.status(400).json({ error: "tenant_required" });
      const rows = await db.select({
        id: scimTokens.id, name: scimTokens.name, tenantId: scimTokens.tenantId, maxRole: scimTokens.maxRole,
        tokenPrefix: scimTokens.tokenPrefix, createdBy: scimTokens.createdBy, createdAt: scimTokens.createdAt,
        lastUsedAt: scimTokens.lastUsedAt, revokedAt: scimTokens.revokedAt,
      }).from(scimTokens).where(tenantId ? eq(scimTokens.tenantId, tenantId) : undefined).orderBy(desc(scimTokens.createdAt)).limit(500);
      res.json(rows);
    } catch (e: any) {
      log.error(`list SCIM tokens failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
      res.status(500).json({ error: "scim_token_list_failed" });
    }
  });

  app.delete("/api/scim/tokens/:id", apiLimiter, isAuthenticated, enforceTenantIsolation, requireAdmin, denyApiKeyAuth, async (req: any, res: Response) => {
    try {
      const tenantId: string | null = req.tenantId ?? null;
      if (!tenantId && !req.isSuperAdmin) return res.status(400).json({ error: "tenant_required" });
      const id = String(req.params.id ?? "");
      if (!id || id.length > 64) return res.status(404).json({ error: "not_found" });
      const [row] = await db.update(scimTokens).set({ revokedAt: new Date() })
        .where(and(eq(scimTokens.id, id), tenantId ? eq(scimTokens.tenantId, tenantId) : undefined))
        .returning({ id: scimTokens.id, name: scimTokens.name, tenantId: scimTokens.tenantId, tokenPrefix: scimTokens.tokenPrefix, revokedAt: scimTokens.revokedAt });
      if (!row) return res.status(404).json({ error: "not_found" });
      auditLog(SecurityEvents.SCIM_TOKEN_REVOKED, {
        description: `SCIM token '${row.name}' revoked`, tenantId: row.tenantId, resourceType: "scim_token", resourceId: row.id, tokenPrefix: row.tokenPrefix,
      }, req);
      res.json({ success: true, id: row.id, revokedAt: row.revokedAt });
    } catch (e: any) {
      log.error(`revoke SCIM token failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
      res.status(500).json({ error: "scim_token_revoke_failed" });
    }
  });

  // ── /scim/v2 — bearer token only ─────────────────────────────────────────
  const scimMw = [scimGate, scimIpLimiter, scimTokenLimiter, scimBearerAuth];

  app.get("/scim/v2/ServiceProviderConfig", ...scimMw, async (req: ScimRequest, res: Response) => {
    sendScim(res, 200, serviceProviderConfig(scimBaseUrl(req)));
  });
  app.get("/scim/v2/ResourceTypes", ...scimMw, async (req: ScimRequest, res: Response) => {
    const base = scimBaseUrl(req);
    sendScim(res, 200, { schemas: [SCIM_LIST_SCHEMA], totalResults: 1, startIndex: 1, itemsPerPage: 1, Resources: [userResourceType(base)] });
  });
  app.get("/scim/v2/ResourceTypes/:id", ...scimMw, async (req: ScimRequest, res: Response) => {
    if (req.params.id !== "User") return sendScimError(res, 404, "resource type not found");
    sendScim(res, 200, userResourceType(scimBaseUrl(req)));
  });
  app.get("/scim/v2/Schemas", ...scimMw, async (req: ScimRequest, res: Response) => {
    const base = scimBaseUrl(req);
    sendScim(res, 200, { schemas: [SCIM_LIST_SCHEMA], totalResults: 1, startIndex: 1, itemsPerPage: 1, Resources: [userSchemaDocument(base)] });
  });
  app.get("/scim/v2/Schemas/:id", ...scimMw, async (req: ScimRequest, res: Response) => {
    if (req.params.id !== SCIM_USER_SCHEMA) return sendScimError(res, 404, "schema not found");
    sendScim(res, 200, userSchemaDocument(scimBaseUrl(req)));
  });

  app.get("/scim/v2/Users", ...scimMw, async (req: ScimRequest, res: Response) => {
    try {
      const token = req.scimToken!;
      const filter = parseScimFilter(req.query.filter);
      const { startIndex, count } = parseScimPage(req.query as Record<string, unknown>);
      const predicate = filter
        ? (filter.attr === "userName" ? sql`lower(${users.email}) = lower(${filter.value})` : eq(users.scimExternalId, filter.value))
        : undefined;
      const where = and(eq(users.tenantId, token.tenantId), notSuperadmin, predicate);
      const [{ n }] = await db.select({ n: sql<number>`COUNT(*)::int` }).from(users).leftJoin(roles, eq(users.roleId, roles.id)).where(where);
      const rows = count === 0 ? [] : await db.select(userProjection).from(users).leftJoin(roles, eq(users.roleId, roles.id))
        .where(where).orderBy(users.createdAt, users.id).limit(count).offset(startIndex - 1);
      const base = scimBaseUrl(req);
      sendScim(res, 200, {
        schemas: [SCIM_LIST_SCHEMA],
        totalResults: Number(n) || 0,
        startIndex,
        itemsPerPage: rows.length,
        Resources: rows.map((r: unknown) => toScimUser(r as ScimUserRow, base)),
      });
    } catch (e: any) { handleScimError(res, e, "list users"); }
  });

  app.get("/scim/v2/Users/:id", ...scimMw, async (req: ScimRequest, res: Response) => {
    try {
      const token = req.scimToken!;
      const row = await findTenantUser(token.tenantId, req.params.id);
      if (!row) return sendScimError(res, 404, "user not found", "noTarget");
      sendScim(res, 200, toScimUser(row, scimBaseUrl(req)));
    } catch (e: any) { handleScimError(res, e, "get user"); }
  });

  app.post("/scim/v2/Users", ...scimMw, async (req: ScimRequest, res: Response) => {
    try {
      const token = req.scimToken!;
      const input = parseScimUserBody(req.body);
      const { role, clamped } = resolveScimRole(input.role, token.maxRole);
      if (await emailTaken(input.userName)) return sendScimError(res, 409, "a user with this userName already exists", "uniqueness");
      const [created] = await db.insert(users).values({
        email: input.userName,
        firstName: input.givenName ?? null,
        lastName: input.familyName ?? null,
        role,
        roleId: null,
        tenantId: token.tenantId,
        isActive: input.active ?? true,
        // No credential is ever set here: the account signs in via SSO or an
        // admin-issued reset.
        passwordHash: null,
        scimManaged: true,
        scimExternalId: input.externalId ?? null,
      }).returning({ id: users.id });
      usersListCacheInvalidate();
      auditLog(SecurityEvents.SCIM_USER_CREATED, {
        description: `SCIM provisioned user ${input.userName} as ${role}`, tenantId: token.tenantId, resourceType: "user", resourceId: created.id,
        scimTokenId: token.id, scimTokenName: token.name, role, roleClamped: clamped, active: input.active ?? true,
      }, req);
      if (clamped) log.warn(`SCIM role request clamped to ceiling '${token.maxRole}' for new user ${created.id} (token ${token.tokenPrefix})`);
      const row = await findTenantUser(token.tenantId, created.id);
      if (!row) return sendScimError(res, 500, "user was created but could not be read back");
      const base = scimBaseUrl(req);
      res.setHeader("Location", `${base}/Users/${row.id}`);
      sendScim(res, 201, toScimUser(row, base));
    } catch (e: any) { handleScimError(res, e, "create user"); }
  });

  app.put("/scim/v2/Users/:id", ...scimMw, async (req: ScimRequest, res: Response) => {
    try {
      const token = req.scimToken!;
      const target = await findTenantUser(token.tenantId, req.params.id);
      if (!target) return sendScimError(res, 404, "user not found", "noTarget");
      const input = parseScimUserBody(req.body);
      // A PUT replaces the attributes the IdP manages. Role is only replaced when
      // the IdP actually sends one — an IdP that maps no role must not demote.
      const changes: ScimPatchChanges = {
        userName: input.userName,
        givenName: input.givenName ?? null,
        familyName: input.familyName ?? null,
        externalId: input.externalId ?? null,
        ...(input.active !== undefined ? { active: input.active } : {}),
        ...(input.role !== undefined ? { role: input.role } : {}),
      };
      const fresh = await applyChanges(req, target, changes, "put");
      sendScim(res, 200, toScimUser(fresh, scimBaseUrl(req)));
    } catch (e: any) { handleScimError(res, e, "replace user"); }
  });

  app.patch("/scim/v2/Users/:id", ...scimMw, async (req: ScimRequest, res: Response) => {
    try {
      const token = req.scimToken!;
      const target = await findTenantUser(token.tenantId, req.params.id);
      if (!target) return sendScimError(res, 404, "user not found", "noTarget");
      const changes = applyScimPatch(req.body);
      const fresh = await applyChanges(req, target, changes, "patch");
      sendScim(res, 200, toScimUser(fresh, scimBaseUrl(req)));
    } catch (e: any) { handleScimError(res, e, "patch user"); }
  });

  // DELETE deactivates. The row, its audit trail and every FK that points at
  // it survive; a re-provisioned user is the same account, reactivated.
  app.delete("/scim/v2/Users/:id", ...scimMw, async (req: ScimRequest, res: Response) => {
    try {
      const token = req.scimToken!;
      const target = await findTenantUser(token.tenantId, req.params.id);
      if (!target) return sendScimError(res, 404, "user not found", "noTarget");
      await applyChanges(req, target, { active: false }, "patch");
      res.status(204).end();
    } catch (e: any) { handleScimError(res, e, "deactivate user"); }
  });

  // Anything else under /scim is a SCIM 404, never the SPA's index.html.
  app.use("/scim", (_req: Request, res: Response) => sendScimError(res, 404, "not found"));
}

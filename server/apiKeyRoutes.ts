import { Router } from "express";
import { createChildLogger } from "./logger";
const apiKeyLog = createChildLogger("apiKey");
import { storage } from "./storage";
import { createHash, randomBytes } from "crypto";
import { requireAdmin, effectiveRoleFor, roleAtLeast } from "./rbac";
import { db } from "./db";
import { safeDate } from "./lib/dates";
import { apiKeys, users } from "@shared/schema";
import { eq, and, desc } from "drizzle-orm";
import { auditLog, SecurityEvents } from "./security";
import {
  API_KEY_SCOPES, sanitizeScopes, generateApiKey, ipAllowed,
  toSafeApiKey,
} from "./apiKeyService";
import ipaddr from "ipaddr.js";

// Validate an allowlist entry is a plain IP or CIDR (IPv4/IPv6).
function isValidIpOrCidr(s: string): boolean {
  try {
    if (s.includes("/")) { ipaddr.parseCIDR(s.trim()); return true; }
    ipaddr.process(s.trim()); return true;
  } catch { return false; }
}

/**
 * When a key is rotated with a grace window, the OLD secret is retired by
 * setting its expiresAt. That window may only SHORTEN the old secret's life,
 * never extend it.
 *
 * Rotation previously overwrote expiresAt with `now + graceHours`
 * unconditionally, which turned a containment action into a lifetime EXTENSION
 * for any key whose policy expiry fell inside the requested window: a key
 * expiring in one hour, rotated with graceHours=168, kept working for another
 * seven days — while the audit record still reported a 168h retirement, so the
 * extension was invisible. Take whichever instant comes first.
 */
export function rotationRetireAt(
  existingExpiresAt: Date | string | null | undefined,
  graceHours: number,
  nowMs: number = Date.now(),
): Date {
  const graceEnd = new Date(nowMs + graceHours * 3600_000);
  if (existingExpiresAt === null || existingExpiresAt === undefined || existingExpiresAt === "") return graceEnd;
  const existing = new Date(existingExpiresAt as any);
  if (isNaN(existing.getTime())) return graceEnd;
  return existing.getTime() < graceEnd.getTime() ? existing : graceEnd;
}

// Is the caller an admin (sees/manages all tenant keys vs only their own)?
function isAdminReq(req: any): boolean {
  return ["admin", "superadmin"].includes(req.user?.role) || req.isSuperAdmin === true;
}
function callerId(req: any): string | undefined {
  return req.user?.claims?.sub || req.user?.id;
}

// Key management (create/patch/rotate/delete) must NOT be reachable via API-key
// auth. A key authenticates AS its owner and the mutation routes below only
// verify ownership (a key editing its OWN record trivially passes), while the
// coarse write-floor in auth.ts admits any key holding a single write-ish scope.
// Without this guard, a key scoped down to e.g. ["write:logs"] could PATCH its
// own record to scopes:["admin"] (or POST a fresh admin key), escaping the very
// scope confinement that is supposed to restrict it and regaining the owner's
// full authority. Key lifecycle is an interactive/owner action — require a
// human session (native/OIDC/SAML), never a bearer key.
function denyApiKeyAuth(req: any, res: any, next: any) {
  if (req.authMethod === "api_key") {
    return res.status(403).json({
      error: "key_management_requires_session",
      message: "API keys cannot manage API keys; use an interactive session.",
    });
  }
  next();
}

export function registerApiKeyRoutes(app: any, isAuthenticated: any, enforceTenantIsolation: any, apiLimiter: any) {
  // ── API Key Management (enterprise) ──────────────────────────────────────
  // Ownership model: any authenticated user manages their OWN keys; admins see
  // and manage every key in the tenant. A key authenticates AS its owner, so it
  // can never exceed the owner's role; scopes further restrict it.

  // Fetch one key scoped to the caller's visibility, or null.
  async function fetchKey(req: any, id: string) {
    const tenantId = req.tenantId;
    const [row] = await db.select().from(apiKeys).where(and(eq(apiKeys.id, id), eq(apiKeys.tenantId, tenantId)));
    if (!row) return null;
    if (!isAdminReq(req) && row.userId !== callerId(req)) return null; // not yours
    // An admin manages the tenant's keys — but not a key that authenticates as
    // someone who outranks them. Rotating a superadmin-owned key handed a
    // tenant admin a fresh superadmin credential (rotate copies userId and
    // issuedRole and returns the new secret). Same rule the password-reset
    // route applies: the target's role must not exceed the caller's.
    if (row.userId !== callerId(req)) {
      const caller = effectiveRoleFor(req);
      const [owner] = await db.select({ role: users.role }).from(users).where(eq(users.id, row.userId)).limit(1);
      if (owner?.role && !roleAtLeast(caller, owner.role as any)) return null;
      const issued = (row as any).issuedRole as string | null | undefined;
      if (issued && !roleAtLeast(caller, issued as any)) return null;
    }
    return row;
  }

  // Permission catalog — so the UI always renders every scope with its
  // description, straight from the server's source of truth.
  app.get("/api/api-keys/scopes", apiLimiter, isAuthenticated, async (_req: any, res: any) => {
    res.json(API_KEY_SCOPES);
  });

  app.get("/api/api-keys", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      const keys = await storage.getApiKeys(tenantId);
      // Non-admins see only their own keys.
      const visible = isAdminReq(req) ? keys : keys.filter((k: any) => k.userId === callerId(req));
      res.json(visible.map(toSafeApiKey));
    } catch (error: any) {
      apiKeyLog.error(`Error fetching API keys: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to fetch API keys" });
    }
  });

  app.get("/api/api-keys/:id", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const row = await fetchKey(req, req.params.id);
      if (!row) return res.status(404).json({ error: "API key not found" });
      res.json(toSafeApiKey(row));
    } catch (error: any) {
      apiKeyLog.error(`Error fetching API key: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to fetch API key" });
    }
  });

  // Create — available to any authenticated user (creates a key they own).
  app.post("/api/api-keys", apiLimiter, isAuthenticated, denyApiKeyAuth, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const userId = callerId(req);
      const tenantId = req.tenantId;
      // A grant is view/triage only, and it is a PER-REQUEST clamp. A key minted
      // inside a switched customer view outlives that clamp: it stores the
      // customer's tenant against the owner's id, and authentication then
      // rebuilt the role from the owner's home record — a persistent customer
      // administrator (V89-002). Refuse issuance rather than mint a credential
      // no single authorization policy intended to grant.
      if ((req as any).grantSwitched) {
        auditLog(SecurityEvents.UNAUTHORIZED_ACCESS, {
          reason: "api_key_create_in_switched_grant", tenantId,
          homeTenantId: (req as any).homeTenantId, userId,
        }, req);
        return res.status(403).json({
          error: "API keys must be created from your own tenant. A tenant grant is view and triage only, so a key issued from it would outlive that limit.",
        });
      }
      // The same rule for a tenant reached through the tenant hierarchy. Even
      // where the parent's admin keeps their role (a 'manage' link), that role
      // is decided per request from the CURRENT links; a key would freeze it,
      // and keep working after the link is set to triage or the tenant is moved
      // to another parent. A key for a child tenant is created by a user of
      // that tenant.
      if ((req as any).hierarchySwitched) {
        // Filed under the caller's HOME tenant, not the child's: the row names
        // the home tenant, and a child's audit log must not show its parent.
        const filedUnder = Object.create(req);
        filedUnder.user = { ...(req.user ?? {}), tenantId: (req as any).homeTenantId };
        auditLog(SecurityEvents.UNAUTHORIZED_ACCESS, {
          reason: "api_key_create_in_hierarchy_child", childTenantId: tenantId,
          homeTenantId: (req as any).homeTenantId, userId,
        }, filedUnder);
        return res.status(403).json({
          error: "API keys must be created from your own tenant. Your access to this child tenant comes from the tenant hierarchy and is decided on every request; a key issued here would keep it after the link changes. Ask a user of this tenant to create the key.",
        });
      }
      const { name, description, scopes, expiresAt, allowedIps, rateLimitPerMin } = req.body;
      if (!name || typeof name !== "string" || !name.trim()) {
        return res.status(400).json({ error: "Name is required" });
      }

      const validatedScopes = sanitizeScopes(scopes);
      // An empty scope list means "inherit the owner's full access". So if the
      // caller *intended* to restrict the key but every scope id was invalid
      // (typo, renamed scope), sanitizeScopes would silently return [] and mint
      // a full-access key. Reject that instead of failing open.
      if (Array.isArray(scopes) && scopes.length > 0 && validatedScopes.length === 0) {
        return res.status(400).json({ error: "None of the provided scopes are valid. Omit 'scopes' for a full-access key, or supply valid scope ids." });
      }
      const ips: string[] = Array.isArray(allowedIps)
        ? allowedIps.filter((s: unknown) => typeof s === "string" && s.trim()).map((s: string) => s.trim())
        : [];
      const badIp = ips.find((ip) => !isValidIpOrCidr(ip));
      if (badIp) return res.status(400).json({ error: `Invalid IP/CIDR in allowlist: ${badIp}` });

      let expiry: Date | null = null;
      if (expiresAt) {
        const d = new Date(expiresAt);
        if (isNaN(d.getTime())) return res.status(400).json({ error: "Invalid expiresAt" });
        if (d.getTime() <= Date.now()) return res.status(400).json({ error: "expiresAt must be in the future" });
        expiry = d;
      }
      const rateLimit = Number.isFinite(Number(rateLimitPerMin)) && Number(rateLimitPerMin) > 0
        ? Math.min(Math.floor(Number(rateLimitPerMin)), 100000) : null;

      const { rawKey, keyHash, keyPrefix } = generateApiKey();
      const [created] = await db.insert(apiKeys).values({
        tenantId, userId, name: name.trim(),
        description: typeof description === "string" ? description.slice(0, 500) : null,
        keyHash, keyPrefix,
        // The EFFECTIVE role at issuance, as an upper bound the key carries for
        // life. Belt and braces beside the refusal above: any future path that
        // reaches this insert from a lowered request still cannot mint a key
        // that authenticates above what that request could do.
        issuedRole: effectiveRoleFor(req),
        scopes: validatedScopes,
        allowedIps: ips,
        rateLimitPerMin: rateLimit,
        expiresAt: expiry,
        isActive: true,
      } as any).returning();

      auditLog(SecurityEvents.CONFIG_CHANGED, {
        action: "api_key_created", apiKeyId: created.id, name: created.name,
        scopes: validatedScopes, hasIpAllowlist: ips.length > 0, expiresAt: expiry?.toISOString() ?? null,
        userId, tenantId,
      }, req);

      // rawKey is returned exactly ONCE — it is never retrievable again.
      res.status(201).json({ ...toSafeApiKey(created), rawKey });
    } catch (error: any) {
      apiKeyLog.error(`Error creating API key: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to create API key" });
    }
  });

  // Update metadata/policy (not the secret). Owner or admin.
  app.patch("/api/api-keys/:id", apiLimiter, isAuthenticated, denyApiKeyAuth, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const row = await fetchKey(req, req.params.id);
      if (!row) return res.status(404).json({ error: "API key not found" });

      const { name, description, scopes, expiresAt, allowedIps, rateLimitPerMin, isActive } = req.body;
      const patch: Record<string, any> = {};
      if (name !== undefined) { if (!String(name).trim()) return res.status(400).json({ error: "Name cannot be empty" }); patch.name = String(name).trim(); }
      if (description !== undefined) patch.description = description == null ? null : String(description).slice(0, 500);
      if (scopes !== undefined) {
        // Mirror the CREATE guard: an empty scope list means "inherit the
        // owner's full access", so if the caller intended to restrict the key
        // but every scope id was invalid (typo/renamed), sanitizeScopes returns
        // [] and this PATCH would silently ESCALATE a restricted key to full
        // access. Reject instead of failing open.
        const validatedScopes = sanitizeScopes(scopes);
        if (Array.isArray(scopes) && scopes.length > 0 && validatedScopes.length === 0) {
          return res.status(400).json({ error: "None of the provided scopes are valid. Omit 'scopes' for a full-access key, or supply valid scope ids." });
        }
        patch.scopes = validatedScopes;
      }
      if (allowedIps !== undefined) {
        const ips: string[] = Array.isArray(allowedIps) ? allowedIps.filter((s: unknown) => typeof s === "string" && s.trim()).map((s: string) => s.trim()) : [];
        const badIp = ips.find((ip) => !isValidIpOrCidr(ip));
        if (badIp) return res.status(400).json({ error: `Invalid IP/CIDR in allowlist: ${badIp}` });
        patch.allowedIps = ips;
      }
      if (expiresAt !== undefined) {
        if (expiresAt === null || expiresAt === "") patch.expiresAt = null;
        else { const d = new Date(expiresAt); if (isNaN(d.getTime())) return res.status(400).json({ error: "Invalid expiresAt" }); patch.expiresAt = d; }
      }
      if (rateLimitPerMin !== undefined) {
        patch.rateLimitPerMin = rateLimitPerMin == null ? null
          : Number.isFinite(Number(rateLimitPerMin)) && Number(rateLimitPerMin) > 0 ? Math.min(Math.floor(Number(rateLimitPerMin)), 100000) : null;
      }
      if (isActive !== undefined) patch.isActive = !!isActive;
      if (Object.keys(patch).length === 0) return res.json(toSafeApiKey(row));

      const [updated] = await db.update(apiKeys).set(patch).where(eq(apiKeys.id, row.id)).returning();
      auditLog(SecurityEvents.CONFIG_CHANGED, {
        action: "api_key_updated", apiKeyId: row.id, fields: Object.keys(patch),
        userId: callerId(req), tenantId: req.tenantId,
      }, req);
      res.json(toSafeApiKey(updated));
    } catch (error: any) {
      apiKeyLog.error(`Error updating API key: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to update API key" });
    }
  });

  // Rotate — issue a NEW secret, preserve all metadata/policy, and retire the
  // old secret (optionally after a grace window so callers can roll over).
  app.post("/api/api-keys/:id/rotate", apiLimiter, isAuthenticated, denyApiKeyAuth, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const row = await fetchKey(req, req.params.id);
      if (!row) return res.status(404).json({ error: "API key not found" });
      // Refuse to rotate a key that is already revoked/inactive/expired. Rotate
      // clones the source's metadata into a fresh ACTIVE secret; doing that from a
      // deliberately-revoked (but not-yet-purged) key silently revives that
      // credential lineage. A dead key must stay dead — create a new key instead.
      if (!row.isActive || row.revokedAt || (row.expiresAt && new Date(row.expiresAt as any) <= new Date())) {
        return res.status(409).json({ error: "Cannot rotate a revoked, inactive, or expired key. Create a new key instead." });
      }
      const graceHours = Math.min(Math.max(Number(req.body?.graceHours) || 0, 0), 168); // 0–7 days

      const { rawKey, keyHash, keyPrefix } = generateApiKey();
      const [created] = await db.insert(apiKeys).values({
        tenantId: row.tenantId, userId: row.userId,
        name: row.name, description: row.description,
        keyHash, keyPrefix,
        scopes: row.scopes ?? [], allowedIps: row.allowedIps ?? [],
        rateLimitPerMin: row.rateLimitPerMin, expiresAt: row.expiresAt,
        // The role ceiling the key was minted under is part of its lineage: a key
        // issued to an analyst must not authenticate as an admin after rotation
        // just because the owner (or a tenant admin rotating it) is one now.
        issuedRole: (row as any).issuedRole ?? null,
        isActive: true, rotatedFromId: row.id, rotatedAt: new Date(),
      } as any).returning();

      // Retire the old secret: immediately, or let it expire after the grace window.
      // Grace may only shorten the old secret's life — never push its expiry out.
      let retireAt: Date | null = null;
      if (graceHours > 0) {
        retireAt = rotationRetireAt(row.expiresAt as any, graceHours);
        await db.update(apiKeys).set({ expiresAt: retireAt }).where(eq(apiKeys.id, row.id));
      } else {
        await db.update(apiKeys).set({ isActive: false, revokedAt: new Date(), revokedBy: callerId(req) }).where(eq(apiKeys.id, row.id));
      }

      // Record the instant the old secret actually dies, not just the requested
      // window — when the source key's own expiry lands sooner, `graceHours`
      // alone overstates how long the retired secret stays usable.
      auditLog(SecurityEvents.CONFIG_CHANGED, {
        action: "api_key_rotated", oldKeyId: row.id, newKeyId: created.id, graceHours,
        oldKeyRetiresAt: retireAt ? retireAt.toISOString() : "immediate",
        userId: callerId(req), tenantId: req.tenantId,
      }, req);
      res.status(201).json({
        ...toSafeApiKey(created), rawKey, graceHours,
        oldKeyRetiresAt: retireAt ? retireAt.toISOString() : null,
      });
    } catch (error: any) {
      apiKeyLog.error(`Error rotating API key: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to rotate API key" });
    }
  });

  app.delete("/api/api-keys/:id", apiLimiter, isAuthenticated, denyApiKeyAuth, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const row = await fetchKey(req, req.params.id);
      if (!row) return res.status(404).json({ error: "API key not found" });
      await storage.revokeApiKey(row.id, callerId(req) || "unknown");
      auditLog(SecurityEvents.CONFIG_CHANGED, {
        action: "api_key_revoked", apiKeyId: row.id, name: row.name,
        userId: callerId(req), tenantId: req.tenantId,
      }, req);
      res.json({ message: "API key revoked" });
    } catch (error: any) {
      apiKeyLog.error(`Error revoking API key: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to revoke API key" });
    }
  });

  // IP Access Rules
  // Admin-only: these are network security configuration (which sources are
  // allowed/blocked). Exposing them to ordinary users hands an analyst — or a
  // compromised analyst account — the network security posture. Matches the
  // requireAdmin create/update/delete and the admin-only UI.
  app.get("/api/ip-access-rules", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      const rules = await storage.getIpAccessRules(tenantId);
      // Map isActive boolean to status string expected by the client
      res.json(rules.map((r: any) => ({ ...r, status: r.isActive ? 'active' : 'inactive' })));
    } catch (error: any) {
      apiKeyLog.error(`Error fetching IP access rules: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to fetch IP access rules" });
    }
  });

  app.post("/api/ip-access-rules", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      const userId = req.user?.claims?.sub;
      const { ruleType, ipAddress, cidrRange, description, expiresAt } = req.body;
      if (!ruleType || !ipAddress) return res.status(400).json({ error: "Rule type and IP address are required" });
      // Validate the rule so a malformed entry can't be stored — enforcement now acts on
      // these rows, so a bad IP would silently never match (block that never blocks) or,
      // for an allow rule, contribute to an allowlist that locks everyone out.
      if (ruleType !== "allow" && ruleType !== "block") {
        return res.status(400).json({ error: "Rule type must be 'allow' or 'block'" });
      }
      if (!isValidIpOrCidr(ipAddress)) {
        return res.status(400).json({ error: "ipAddress must be a valid IP or CIDR" });
      }
      if (cidrRange && !isValidIpOrCidr(cidrRange)) {
        return res.status(400).json({ error: "cidrRange must be a valid IP or CIDR" });
      }

      const rule = await storage.createIpAccessRule({
        tenantId,
        ruleType,
        ipAddress,
        cidrRange: cidrRange || null,
        description: description || null,
        isActive: true,
        createdBy: userId,
        expiresAt: safeDate(expiresAt),
      });
      res.json({ ...rule, status: 'active' });
    } catch (error: any) {
      apiKeyLog.error(`Error creating IP access rule: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to create IP access rule" });
    }
  });

  // Single-item GET (API_GAPS backlog closure). Tenant-scoped via the same
  // list-scan the PATCH uses; a cross-tenant id is simply not found → 404.
  app.get("/api/ip-access-rules/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const rule = (await storage.getIpAccessRules(req.tenantId)).find(r => r.id === req.params.id);
      if (!rule) return res.status(404).json({ error: "Rule not found" });
      res.json(rule);
    } catch (error: any) {
      apiKeyLog.error(`Error fetching IP access rule: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to fetch IP access rule" });
    }
  });

  app.patch("/api/ip-access-rules/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      const existing = await storage.getIpAccessRules(tenantId);
      if (!existing.some(r => r.id === req.params.id)) {
        return res.status(404).json({ error: "Rule not found" });
      }
      // Whitelist allowed fields to prevent arbitrary field injection into DB rows
      const { ruleType, ipAddress, cidrRange, description, isActive, status, expiresAt } = req.body;
      // Mirror the POST route's validation: enforcement acts on these rows, so a
      // rule PATCHed to a non-enum ruleType or an unparseable IP/CIDR silently
      // becomes inert (a block that never blocks, or an allow that bricks the
      // allowlist into deny-all). Reject the mutation instead of persisting it.
      if (ruleType !== undefined && ruleType !== "allow" && ruleType !== "block") {
        return res.status(400).json({ error: "Rule type must be 'allow' or 'block'" });
      }
      if (ipAddress !== undefined && !isValidIpOrCidr(ipAddress)) {
        return res.status(400).json({ error: "ipAddress must be a valid IP or CIDR" });
      }
      if (cidrRange !== undefined && cidrRange !== null && cidrRange !== "" && !isValidIpOrCidr(cidrRange)) {
        return res.status(400).json({ error: "cidrRange must be a valid IP or CIDR" });
      }
      // Accept both isActive (boolean) and status ('active'/'inactive') from the client
      const resolvedIsActive = isActive !== undefined ? isActive
        : status !== undefined ? status === 'active'
        : undefined;
      const rule = await storage.updateIpAccessRule(req.params.id, {
        ...(ruleType !== undefined && { ruleType }),
        ...(ipAddress !== undefined && { ipAddress }),
        ...(cidrRange !== undefined && { cidrRange }),
        ...(description !== undefined && { description }),
        ...(resolvedIsActive !== undefined && { isActive: resolvedIsActive }),
        ...(expiresAt !== undefined && { expiresAt: safeDate(expiresAt) }),
      });
      if (!rule) return res.status(404).json({ error: "Rule not found" });
      res.json({ ...rule, status: rule.isActive ? 'active' : 'inactive' });
    } catch (error: any) {
      apiKeyLog.error(`Error updating IP access rule: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to update IP access rule" });
    }
  });

  app.delete("/api/ip-access-rules/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      const existing = await storage.getIpAccessRules(tenantId);
      if (!existing.some(r => r.id === req.params.id)) {
        return res.status(404).json({ error: "Rule not found" });
      }
      await storage.deleteIpAccessRule(req.params.id);
      res.json({ message: "Rule deleted" });
    } catch (error: any) {
      apiKeyLog.error(`Error deleting IP access rule: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to delete IP access rule" });
    }
  });

  // Compliance Framework and Report routes
  app.get("/api/compliance/frameworks", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      const frameworks = await storage.getComplianceFrameworks(tenantId);
      res.json(frameworks);
    } catch (error: any) {
      apiKeyLog.error(`Error fetching compliance frameworks: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to fetch compliance frameworks" });
    }
  });

  app.get("/api/compliance/frameworks/:id", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      const frameworks = await storage.getComplianceFrameworks(tenantId);
      const framework = frameworks.find((f: any) => f.id === req.params.id);
      if (!framework) return res.status(404).json({ error: "Compliance framework not found" });
      res.json(framework);
    } catch (error: any) {
      apiKeyLog.error(`Error fetching compliance framework: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to fetch compliance framework" });
    }
  });

  app.post("/api/compliance/frameworks", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      // Whitelist fields to prevent tenantId/id injection from req.body
      const { name, description, version, controls } = req.body;
      if (!name) return res.status(400).json({ error: "Framework name is required" });
      const framework = await storage.createComplianceFramework({ name, description, version, controls, tenantId });
      res.json(framework);
    } catch (error: any) {
      apiKeyLog.error(`Error creating compliance framework: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to create compliance framework" });
    }
  });

  app.get("/api/compliance/reports", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      const reports = await storage.getComplianceReports(tenantId);
      res.json(reports);
    } catch (error: any) {
      apiKeyLog.error(`Error fetching compliance reports: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to fetch compliance reports" });
    }
  });

  app.post("/api/compliance/reports/generate", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      const userId = req.user?.claims?.sub;
      const { frameworkId, frameworkName } = req.body;
      if (!frameworkName) return res.status(400).json({ error: "Framework name is required" });

      const validFrameworks = ["pci_dss", "hipaa", "soc2", "iso27001", "nist_csf", "gdpr", "cis_controls", "custom"] as const;
      const framework = validFrameworks.includes(frameworkId as any) ? frameworkId as typeof validFrameworks[number] : "custom";

      const report = await storage.createComplianceReport({
        tenantId,
        name: frameworkName,
        framework,
        sections: [],
        createdBy: userId || null,
      } as any);

      setTimeout(async () => {
        try {
          await storage.updateComplianceReport(report.id, { updatedAt: new Date() } as any);
          apiKeyLog.info(`Compliance report ${report.id} queued for processing`);
        } catch (e) {
          apiKeyLog.error(`Error completing compliance report: ${(e as any)?.message ?? String((e as any))}`, { stack: (e as any)?.stack });
        }
      }, 3000).unref();

      res.json(report);
    } catch (error: any) {
      apiKeyLog.error(`Error generating compliance report: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to generate compliance report" });
    }
  });
}

// INTEGRATION REQUIRED - Add to server/index.ts:
// import { registerDeceptionRoutes } from "./deceptionRoutes";
// registerDeceptionRoutes(app);

/**
 * ExSIEM Deception Layer — REST API Routes v1.0.0
 *
 * GET    /api/deception/honeypots           — list all honeypots with stats
 * POST   /api/deception/honeypots           — create new honeypot
 * PATCH  /api/deception/honeypots/:id       — update (toggle active, change config)
 * DELETE /api/deception/honeypots/:id       — delete
 * GET    /api/deception/events              — paginated deception events
 * GET    /api/deception/stats               — summary stats
 * POST   /api/deception/test/:id            — test trigger a honeypot
 * GET    /api/deception/honey-tokens        — list honey tokens
 * POST   /api/deception/honey-tokens        — generate new honey token
 */

import type { Express, Request, Response } from "express";
import { escapeLike } from "./storage";
import { db } from "./db";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation } from "./security";
import { requireAdmin } from "./rbac";
import {
  honeypotsTable as honeypots,
  deceptionEventsTable as deceptionEvents,
  createHoneypot,
  deactivateHoneypot,
  reconcileHoneypotRoute,
  testTriggerHoneypot,
  getHoneypotStats,
  isReservedHoneypotPath,
  assertHoneypotPathAvailable,
  trapContentTypeIsActive,
  type Honeypot,
} from "./deceptionEngine";
import { eq, and, desc, gte, ilike, sql, count } from "drizzle-orm";
import { z } from "zod";
import { randomBytes } from "crypto";
import { createChildLogger } from "./logger";

const log = createChildLogger("deception-routes");

// ── Zod schemas ───────────────────────────────────────────────────────────────

// A honeypot path is registered as an Express route (app.all(path, …)). It MUST
// be a literal absolute path: a wildcard/param/regex value like "*", "/api/(.*)",
// or "/{*splat}" from a tenant-scoped admin would install a GLOBAL catch-all route
// affecting EVERY tenant's requests (returning that tenant's decoy for all 404s,
// flooding their SOC). Reject anything but plain URL path characters.
// Coerce an empty/whitespace-only string to undefined FIRST. The Add-Trap form always
// sends `path` from its state (initialized ""); for honey_token (and any blank-path
// submit) the path field is hidden, so `path:""` reached the validator and failed the
// leading-"/" regex — a 400 BEFORE the handler's friendlier per-type "path is required"
// check could run, making the "Honey Token" option a dead selection. Treat "" as absent
// so the handler decides per honeypotType.
const honeypotPath = z.preprocess(
  (v) => (typeof v === "string" && v.trim() === "" ? undefined : v),
  z.string()
    .max(512)
    .regex(/^\/[A-Za-z0-9._~%\-\/]*$/, "path must be a literal absolute path (no wildcards, params, or regex)")
    // A honeypot path becomes an app.all() route registered BEFORE the real routes,
    // so a path under a real application namespace (/api/*, /downloads/*, /assets/*,
    // the root, …) would SHADOW the genuine handler for every tenant. Reject those
    // here with a clear 400 (defense-in-depth: registerHoneypotRoute also refuses).
    .refine((p) => !isReservedHoneypotPath(p), {
      message: "path collides with a reserved application namespace (e.g. /api, /downloads, /assets, or /) and would shadow real routes",
    })
    .optional()
);

const createHoneypotSchema = z.object({
  name: z.string().min(1).max(200),
  description: z.string().optional(),
  honeypotType: z.enum(["http_endpoint", "fake_login", "honey_token", "canary_file", "fake_service", "dns_sinkhole"]),
  path: honeypotPath,
  tokenValue: z.string().optional(),
  alertSeverity: z.enum(["critical", "high", "medium"]).default("critical"),
  responseTemplate: z.string().optional(),
  metadata: z.any().optional(),
});

const updateHoneypotSchema = z.object({
  name: z.string().min(1).max(200).optional(),
  description: z.string().optional(),
  isActive: z.boolean().optional(),
  path: honeypotPath,
  tokenValue: z.string().optional(),
  alertSeverity: z.enum(["critical", "high", "medium"]).optional(),
  responseTemplate: z.string().optional(),
  metadata: z.any().optional(),
});

// ── Script-capable decoy bodies are superadmin-only ──────────────────────────
//
// A trap serves on the shared product origin, same-origin with the SPA and every
// tenant's session cookies, and its response deliberately carries no headers that
// would distinguish it from any other route (that is what made every canary
// fingerprintable). So a `text/html` or XML decoy body executes script in the
// real origin — cross-tenant, from a per-tenant admin's input.
//
// A superadmin already controls the whole deployment, so authoring one is not an
// escalation; a tenant admin authoring one is. Tenant admins keep the inert types
// (text/plain, application/json, text/csv), which cover the .env / config / API
// decoys; the fake login page needs superadmin.
//
// Returns the approval flag to persist, or an error to return. Never reads the
// flag from request input.
function authorizeTrapBody(
  req: Request,
  responseTemplate: string | undefined,
): { ok: true; activeContentApproved: boolean } | { ok: false; message: string } {
  if (!responseTemplate) return { ok: true, activeContentApproved: false };

  let contentType: unknown;
  try {
    contentType = (JSON.parse(responseTemplate) as { contentType?: unknown }).contentType;
  } catch {
    // An unparseable template serves the generic fallback body, so there is
    // nothing script-capable to authorize.
    return { ok: true, activeContentApproved: false };
  }

  if (!trapContentTypeIsActive(contentType)) return { ok: true, activeContentApproved: false };

  const role = (req as any).user?.role;
  // A superadmin's API key is not the superadmin signed in: script on the
  // shared origin is a platform-level grant (middleware/interactiveSession.ts).
  if (role !== "superadmin" || (req as any).authMethod === "api_key") {
    return {
      ok: false,
      message:
        "A decoy body of this content type can execute script on the shared application origin, " +
        "so it may only be authored by a superadmin signed in interactively (not with an API key). Use text/plain, application/json or text/csv, " +
        "or ask a superadmin to create this honeypot.",
    };
  }
  return { ok: true, activeContentApproved: true };
}

// ── Token generators ─────────────────────────────────────────────────────────

function generateGithubToken(): string {
  return `ghp_FAKE_exsiem_canary_${randomBytes(20).toString("hex")}`;
}

function generateAwsKey(): string {
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  const buf = randomBytes(16);
  const suffix = Array.from(buf, b => chars[b % chars.length]).join("");
  return `AKIAEXSIEM${suffix}`;
}

function generateAwsSecret(): string {
  return `exsiem+canary/${randomBytes(30).toString("base64").replace(/[+/=]/g, "X").slice(0, 40)}`;
}

function generateSlackToken(): string {
  return `xoxb-canary-exsiem-${randomBytes(8).toString("hex")}-${randomBytes(12).toString("hex")}`;
}

function generateGenericApiKey(): string {
  return `exsiem_canary_${randomBytes(24).toString("hex")}`;
}

function generateTokenForType(tokenType: string): string {
  switch (tokenType) {
    case "github": return generateGithubToken();
    case "aws_access_key": return generateAwsKey();
    case "aws_secret": return generateAwsSecret();
    case "slack": return generateSlackToken();
    default: return generateGenericApiKey();
  }
}

// ── Route registration ────────────────────────────────────────────────────────

export function registerDeceptionRoutes(app: Express): void {
  // ── Auth & tenant isolation applied inline per route ──────────────────────

  // GET /api/deception/honeypots
  // Admin-only: this lists every trap's path/type/response template. The whole
  // value of deception is that ordinary users (and the insider threats these
  // honeypots target) don't know where the traps are — so reading the trap
  // configuration must be as privileged as creating it (POST/PATCH/DELETE are
  // already requireAdmin). The deception UI is admin-gated, so nothing else
  // consumes this.
  app.get("/api/deception/honeypots", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = (req as any).tenantId as string;
      const rows = await db
        .select()
        .from(honeypots)
        .where(eq(honeypots.tenantId, tenantId))
        .orderBy(desc(honeypots.createdAt));
      res.json(rows);
    } catch (err: any) {
      log.error(`GET /honeypots error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Internal server error" });
    }
  });

  // POST /api/deception/honeypots
  app.post("/api/deception/honeypots", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = (req as any).tenantId as string;
      const userId = (req as any).user?.id || (req as any).user?.claims?.sub;
      const body = createHoneypotSchema.parse(req.body);

      // Validate that HTTP-style honeypots have a path
      if (
        ["http_endpoint", "fake_login", "canary_file", "fake_service"].includes(body.honeypotType) &&
        !body.path
      ) {
        return res.status(400).json({ message: "path is required for this honeypot type" });
      }

      // For honey tokens, auto-generate if not provided
      if (body.honeypotType === "honey_token" && !body.tokenValue) {
        body.tokenValue = generateGenericApiKey();
      }

      const auth = authorizeTrapBody(req, body.responseTemplate);
      if (!auth.ok) return res.status(403).json({ message: auth.message });

      const hp = await createHoneypot({
        tenantId,
        createdBy: userId,
        ...body,
        activeContentApproved: auth.activeContentApproved,
      });

      res.status(201).json(hp);
    } catch (err: any) {
      if (err instanceof z.ZodError) {
        return res.status(400).json({ message: "Validation error", errors: err.issues });
      }
      if (err?.code === "HONEYPOT_PATH_TAKEN") {
        return res.status(409).json({ message: err.message });
      }
      log.error(`POST /honeypots error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Internal server error" });
    }
  });

  // PATCH /api/deception/honeypots/:id
  // Single-item GET (API_GAPS backlog closure). Tenant-scoped in the query, so a
  // cross-tenant id returns 404 — same boundary as the PATCH/DELETE below.
  app.get("/api/deception/honeypots/:id", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = (req as any).tenantId as string;
      const [honeypot] = await db
        .select()
        .from(honeypots)
        .where(and(eq(honeypots.id, req.params.id), eq(honeypots.tenantId, tenantId)))
        .limit(1);
      if (!honeypot) return res.status(404).json({ message: "Honeypot not found" });
      res.json(honeypot);
    } catch (err: any) {
      log.error(`GET /api/deception/honeypots/:id failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to fetch honeypot" });
    }
  });

  app.patch("/api/deception/honeypots/:id", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = (req as any).tenantId as string;
      const { id } = req.params;
      const body = updateHoneypotSchema.parse(req.body);

      // Normalize the honey-token value on update, mirroring createHoneypot's
      // write-time trim (deceptionEngine.ts). The scanner cache trims tokenValue
      // (refreshHoneyTokenCache) but checkHoneyToken confirms with an EXACT DB match,
      // so a value PATCHed with surrounding whitespace (realistic copy-paste) would be
      // scanned as its trimmed form yet never confirm — a tripped canary that silently
      // fires no alert. Trim here so both paths see the same value on update too.
      if (typeof body.tokenValue === "string") body.tokenValue = body.tokenValue.trim();

      // A honeypot (re)ENTERING activeRoutes — a path change OR a reactivation
      // (isActive:true) OR any update that leaves it active and gets re-registered —
      // must pass the same cross-tenant collision guard as create. Previously the
      // guard ran ONLY when `body.path` was present, so a PATCH {isActive:true} with
      // no `path` reactivated a decoy onto a global path another tenant had since
      // taken — two tenants active on one path, and honeypotDispatch attributes ALL
      // hits to the lexicographically-smallest tenantId (cross-tenant hit
      // mis-attribution, the exact thing this guard exists to prevent). Guard on the
      // EFFECTIVE post-update path (the new path if supplied, else the current row's)
      // BEFORE the write, so a rejection leaves no active-but-unregistered row.
      const willBeActive = body.isActive !== false;
      let effectivePath = body.path;
      if (effectivePath === undefined && willBeActive) {
        const [existing] = await db
          .select({ path: honeypots.path })
          .from(honeypots)
          .where(and(eq(honeypots.id, id), eq(honeypots.tenantId, tenantId)))
          .limit(1);
        effectivePath = existing?.path ?? undefined;
      }
      if (body.path !== undefined || willBeActive) {
        await assertHoneypotPathAvailable(effectivePath, tenantId);
      }

      // Re-authorize the body only when this PATCH actually rewrites it. A PATCH
      // that just flips isActive or moves the path must neither grant approval
      // nor strip a superadmin's existing one, so the column is left untouched.
      let approvalUpdate: { activeContentApproved: boolean } | Record<string, never> = {};
      if (body.responseTemplate !== undefined) {
        const auth = authorizeTrapBody(req, body.responseTemplate);
        if (!auth.ok) return res.status(403).json({ message: auth.message });
        approvalUpdate = { activeContentApproved: auth.activeContentApproved };
      }

      const [updated] = await db
        .update(honeypots)
        .set({
          ...body,
          ...approvalUpdate,
          updatedAt: new Date(),
        })
        .where(and(eq(honeypots.id, id), eq(honeypots.tenantId, tenantId)))
        .returning();

      if (!updated) {
        return res.status(404).json({ message: "Honeypot not found" });
      }

      // Reconcile the live-route registry with the new row. Deactivation removes
      // the trap; any other change (reactivation, path change, etc.) rebuilds it
      // — previously only the deactivate case was wired, so reactivating or
      // moving a honeypot left it silently 404'ing despite isActive=true.
      if (body.isActive === false) {
        await deactivateHoneypot(id, tenantId);
      } else {
        reconcileHoneypotRoute(updated as Honeypot);
      }

      res.json(updated);
    } catch (err: any) {
      if (err instanceof z.ZodError) {
        return res.status(400).json({ message: "Validation error", errors: err.issues });
      }
      if (err?.code === "HONEYPOT_PATH_TAKEN") {
        return res.status(409).json({ message: err.message });
      }
      log.error(`PATCH /honeypots/:id error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Internal server error" });
    }
  });

  // DELETE /api/deception/honeypots/:id
  app.delete("/api/deception/honeypots/:id", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = (req as any).tenantId as string;
      const { id } = req.params;

      // Deactivate first (removes from route registry)
      await deactivateHoneypot(id, tenantId);

      const [deleted] = await db
        .delete(honeypots)
        .where(and(eq(honeypots.id, id), eq(honeypots.tenantId, tenantId)))
        .returning({ id: honeypots.id });

      if (!deleted) {
        return res.status(404).json({ message: "Honeypot not found" });
      }

      res.json({ success: true });
    } catch (err: any) {
      log.error(`DELETE /honeypots/:id error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Internal server error" });
    }
  });

  // GET /api/deception/events
  app.get("/api/deception/events", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = (req as any).tenantId as string;
      const page = Math.max(1, parseInt(String(req.query.page || "1"), 10));
      const limit = Math.min(200, Math.max(1, parseInt(String(req.query.limit || "50"), 10)));
      const offset = (page - 1) * limit;
      const honeypotId = req.query.honeypotId as string | undefined;
      const sourceIp = req.query.sourceIp as string | undefined;
      const timeRange = req.query.timeRange as string | undefined; // "1h"|"24h"|"7d"|"30d"

      const conditions: any[] = [eq(deceptionEvents.tenantId, tenantId)];

      if (honeypotId) {
        conditions.push(eq(deceptionEvents.honeypotId, honeypotId));
      }
      if (sourceIp) {
        conditions.push(ilike(deceptionEvents.sourceIp, `%${escapeLike(String(sourceIp))}%`));
      }
      if (timeRange) {
        const ms: Record<string, number> = {
          "1h": 60 * 60 * 1000,
          "24h": 24 * 60 * 60 * 1000,
          "7d": 7 * 24 * 60 * 60 * 1000,
          "30d": 30 * 24 * 60 * 60 * 1000,
        };
        const cutoff = new Date(Date.now() - (ms[timeRange] || ms["24h"]));
        conditions.push(gte(deceptionEvents.createdAt, cutoff));
      }

      const [events, totalCount] = await Promise.all([
        db
          .select()
          .from(deceptionEvents)
          .where(and(...conditions))
          .orderBy(desc(deceptionEvents.createdAt))
          .limit(limit)
          .offset(offset),
        db
          .select({ count: count() })
          .from(deceptionEvents)
          .where(and(...conditions)),
      ]);

      res.json({
        events,
        total: Number(totalCount[0]?.count ?? 0),
        page,
        limit,
        pages: Math.ceil(Number(totalCount[0]?.count ?? 0) / limit),
      });
    } catch (err: any) {
      log.error(`GET /events error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Internal server error" });
    }
  });

  // GET /api/deception/stats
  app.get("/api/deception/stats", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = (req as any).tenantId as string;
      const stats = await getHoneypotStats(tenantId);
      res.json(stats);
    } catch (err: any) {
      log.error(`GET /stats error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Internal server error" });
    }
  });

  // POST /api/deception/test/:id
  app.post("/api/deception/test/:id", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = (req as any).tenantId as string;
      const { id } = req.params;
      await testTriggerHoneypot(id, tenantId);
      res.json({ success: true, message: "Test trigger fired successfully" });
    } catch (err: any) {
      log.error(`POST /test/:id error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      const status = err?.message === "Honeypot not found" ? 404 : 500;
      res.status(status).json({ message: status === 404 ? "Honeypot not found" : "Failed to trigger honeypot test" });
    }
  });

  // GET /api/deception/honey-tokens
  // Admin-only for the same reason as the honeypot list: honey-tokens are decoy
  // credentials/files planted to catch misuse; disclosing which tokens are
  // canaries to ordinary users defeats them.
  app.get("/api/deception/honey-tokens", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = (req as any).tenantId as string;
      const rows = await db
        .select()
        .from(honeypots)
        .where(
          and(
            eq(honeypots.tenantId, tenantId),
            eq(honeypots.honeypotType, "honey_token"),
          ),
        )
        .orderBy(desc(honeypots.createdAt));
      res.json(rows);
    } catch (err: any) {
      log.error(`GET /honey-tokens error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Internal server error" });
    }
  });

  // POST /api/deception/honey-tokens
  app.post("/api/deception/honey-tokens", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = (req as any).tenantId as string;
      const userId = (req as any).user?.id || (req as any).user?.claims?.sub;

      const schema = z.object({
        name: z.string().min(1).max(200),
        description: z.string().optional(),
        tokenType: z.enum(["github", "aws_access_key", "aws_secret", "slack", "generic"]).default("generic"),
        alertSeverity: z.enum(["critical", "high", "medium"]).default("critical"),
      });

      const body = schema.parse(req.body);
      const tokenValue = generateTokenForType(body.tokenType);

      const hp = await createHoneypot({
        tenantId,
        name: body.name,
        description: body.description,
        honeypotType: "honey_token",
        tokenValue,
        alertSeverity: body.alertSeverity,
        metadata: { tokenType: body.tokenType },
        createdBy: userId,
      });

      res.status(201).json(hp);
    } catch (err: any) {
      if (err instanceof z.ZodError) {
        return res.status(400).json({ message: "Validation error", errors: err.issues });
      }
      log.error(`POST /honey-tokens error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Internal server error" });
    }
  });

  // GET /api/deception/attacker-intel — top attacker IPs with aggregated stats
  app.get("/api/deception/attacker-intel", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = (req as any).tenantId as string;
      const weekAgo = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000);

      const rows = await db
        .select({
          sourceIp: deceptionEvents.sourceIp,
          hitCount: count(),
          firstSeen: sql<string>`MIN(${deceptionEvents.createdAt})`,
          lastSeen: sql<string>`MAX(${deceptionEvents.createdAt})`,
          trapsTriggered: sql<string>`COUNT(DISTINCT ${deceptionEvents.honeypotId})`,
        })
        .from(deceptionEvents)
        .where(
          and(
            eq(deceptionEvents.tenantId, tenantId),
            gte(deceptionEvents.createdAt, weekAgo),
            eq(deceptionEvents.isTest, false),
          ),
        )
        .groupBy(deceptionEvents.sourceIp)
        .orderBy(sql`COUNT(*) DESC`)
        .limit(50);

      res.json(rows);
    } catch (err: any) {
      log.error(`GET /attacker-intel error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Internal server error" });
    }
  });

  // GET /api/deception/attacker-intel/summary — the two headline numbers.
  //
  // /attacker-intel returns only the TOP 50 source IPs by hit count. The console
  // folded its summary cards over that list, so "Total Unique IPs" hard-capped
  // at 50 and "Total Hits This Week", labelled "across all traps", was a sum over
  // just those 50 busiest IPs. A label that says "total" over a top-N list is the
  // most misleading form of this defect: the number looks plausible at every
  // scale and is wrong at all of them.
  app.get("/api/deception/attacker-intel/summary", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = (req as any).tenantId as string;
      const weekAgo = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000);
      const [row] = await db
        .select({
          uniqueIps: sql<number>`COUNT(DISTINCT ${deceptionEvents.sourceIp})::int`,
          totalHits: sql<number>`COUNT(*)::int`,
          trapsTriggered: sql<number>`COUNT(DISTINCT ${deceptionEvents.honeypotId})::int`,
        })
        .from(deceptionEvents)
        .where(
          and(
            eq(deceptionEvents.tenantId, tenantId),
            gte(deceptionEvents.createdAt, weekAgo),
            eq(deceptionEvents.isTest, false),
          ),
        );
      res.json({
        uniqueIps: Number(row?.uniqueIps) || 0,
        totalHits: Number(row?.totalHits) || 0,
        trapsTriggered: Number(row?.trapsTriggered) || 0,
      });
    } catch (err: any) {
      log.error(`GET /attacker-intel/summary error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Internal server error" });
    }
  });

  log.info("Deception routes registered");
}

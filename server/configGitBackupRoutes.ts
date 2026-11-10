/**
 * Routes for the configuration backup to Git (server/configGitBackup.ts).
 *
 * Every route is administrator-only and tenant-scoped. The repository receives
 * a tenant's whole detection and response content; choosing where that goes is
 * not an analyst's decision, and a run is a bulk export that leaves an audit
 * record like the database backup does.
 *
 * The access token is write-only: it goes in on PUT and is never returned —
 * the settings carry `hasToken`.
 */
import type { Express, Request, Response } from "express";
import { z } from "zod";
import { isAuthenticated } from "./auth";
import { requireAdmin } from "./rbac";
import { apiLimiter, enforceTenantIsolation, auditLog, SecurityEvents } from "./security";
import { createChildLogger } from "./logger";
import { isSecretMask } from "./lib/secretMask";
import { asyncHandler } from "./lib/asyncHandler";
import {
  getConfigGitSettings, saveConfigGitSettings, deleteConfigGitSettings, listConfigGitRuns,
  runConfigGitBackup, testConfigGitRemote, snapshotTenantConfig, configGitEnvironment,
  ConfigGitInputError, CONFIG_BACKUP_SCHEDULES, ensureConfigGitTables,
} from "./configGitBackup";

const log = createChildLogger("config-git-backup-routes");

const schedules = Object.keys(CONFIG_BACKUP_SCHEDULES) as [string, ...string[]];
const settingsSchema = z.object({
  remoteUrl: z.string().min(1).max(2048),
  branch: z.string().min(1).max(200).default("main"),
  pathPrefix: z.string().min(1).max(200).default("exsiem-config"),
  authUsername: z.string().max(200).optional().nullable(),
  // Absent or the mask the client shows for a stored secret: keep what is stored.
  // null or "": remove it.
  authToken: z.string().max(4096).optional().nullable(),
  schedule: z.enum(schedules).default("manual"),
  isEnabled: z.boolean().default(true),
});
const testSchema = z.object({
  remoteUrl: z.string().min(1).max(2048),
  branch: z.string().min(1).max(200).default("main"),
  authUsername: z.string().max(200).optional().nullable(),
  authToken: z.string().max(4096).optional().nullable(),
}).optional();

const actorOf = (req: Request): string | null => {
  const u = (req as any).user;
  return u?.claims?.email ?? u?.email ?? u?.claims?.sub ?? null;
};
const tenantOf = (req: Request): string => (req as any).tenantId as string;

function fail(res: Response, what: string, err: any) {
  if (err instanceof z.ZodError) return res.status(400).json({ message: "Validation error", errors: err.issues });
  if (err instanceof ConfigGitInputError) return res.status(400).json({ message: err.message, field: err.field });
  log.error(`${what} failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
  return res.status(500).json({ message: `Failed to ${what}` });
}

export function registerConfigGitBackupRoutes(app: Express): void {
  // enforceTenantIsolation is async; asyncHandler hands a rejection to next().
  // It keeps the guard's NAME so the route inventory and the scope ratchet
  // record these routes as tenant-isolated (the pattern tenantHierarchy.ts set).
  const tenantIsolation = asyncHandler(enforceTenantIsolation);
  Object.defineProperty(tenantIsolation, "name", { value: "enforceTenantIsolation" });

  // The tables are created here, at registration, on every worker — not on the
  // first request and not only on the leader that starts the scheduler — so
  // they exist by the time anything can read them (the question
  // tests/runtime-tables-exist-after-boot asks of every runtime-created table).
  ensureConfigGitTables().catch((e: any) => log.error(`could not create the configuration backup tables: ${e?.message ?? String(e)}`, { stack: e?.stack }));

  app.get("/api/config-backup/git", apiLimiter, isAuthenticated, requireAdmin, tenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    try {
      const [settings, environment] = await Promise.all([getConfigGitSettings(tenantOf(req)), configGitEnvironment()]);
      res.json({ settings, environment });
    } catch (err) { fail(res, "load the configuration backup settings", err); }
  }));

  app.put("/api/config-backup/git", apiLimiter, isAuthenticated, requireAdmin, tenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    try {
      const body = settingsSchema.parse(req.body);
      const authToken = body.authToken === undefined || isSecretMask(body.authToken) ? undefined : body.authToken;
      const saved = await saveConfigGitSettings(tenantOf(req), { ...body, authToken, schedule: body.schedule as keyof typeof CONFIG_BACKUP_SCHEDULES }, actorOf(req));
      auditLog(SecurityEvents.CONFIG_CHANGE, {
        action: "config_git_backup_saved", tenantId: tenantOf(req), remoteUrl: saved.remoteUrl, branch: saved.branch,
        pathPrefix: saved.pathPrefix, schedule: saved.schedule, isEnabled: saved.isEnabled, hasToken: saved.hasToken,
      }, req);
      res.json({ settings: saved });
    } catch (err) { fail(res, "save the configuration backup settings", err); }
  }));

  app.delete("/api/config-backup/git", apiLimiter, isAuthenticated, requireAdmin, tenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    try {
      const removed = await deleteConfigGitSettings(tenantOf(req));
      if (!removed) return res.status(404).json({ message: "No repository is configured" });
      auditLog(SecurityEvents.CONFIG_CHANGE, { action: "config_git_backup_removed", tenantId: tenantOf(req) }, req);
      res.json({ removed: true, message: "Repository settings and the run log were removed. Nothing in the repository itself was changed." });
    } catch (err) { fail(res, "remove the configuration backup settings", err); }
  }));

  // Reachability and credential check. Writes nothing to the repository.
  app.post("/api/config-backup/git/test", apiLimiter, isAuthenticated, requireAdmin, tenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    try {
      const candidate = testSchema.parse(req.body && Object.keys(req.body).length ? req.body : undefined);
      const result = await testConfigGitRemote(tenantOf(req), candidate
        ? { ...candidate, authToken: isSecretMask(candidate.authToken) ? undefined : candidate.authToken }
        : undefined);
      // The request was well-formed either way; whether the repository answered is the body.
      res.json(result);
    } catch (err) { fail(res, "test the repository", err); }
  }));

  // What a backup would write, without writing it: object counts per kind, how
  // many secrets were replaced, and which kinds hit the row cap.
  app.get("/api/config-backup/git/preview", apiLimiter, isAuthenticated, requireAdmin, tenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    try {
      const snap = await snapshotTenantConfig(tenantOf(req));
      res.json({ files: snap.files.size, objects: snap.counts, redactions: snap.redactions, incomplete: snap.truncated });
    } catch (err) { fail(res, "preview the configuration backup", err); }
  }));

  app.post("/api/config-backup/git/run", apiLimiter, isAuthenticated, requireAdmin, tenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    try {
      const outcome = await runConfigGitBackup(tenantOf(req), "manual", actorOf(req));
      auditLog(SecurityEvents.DATA_EXPORT, {
        action: outcome.status === "failed" ? "config_git_backup_failed" : "config_git_backup_run", tenantId: tenantOf(req),
        status: outcome.status, commit: outcome.commit, filesChanged: outcome.filesChanged, redactions: outcome.redactions,
      }, req);
      // A backup that did not happen is not a 200 (the rule the database backup
      // route follows): the operator must not read "ok" over a push that failed.
      const http = outcome.status === "failed" ? 422 : outcome.status === "busy" ? 409 : outcome.status === "not_configured" ? 404 : 200;
      res.status(http).json(http === 200 ? outcome : { ...outcome, message: outcome.error });
    } catch (err) { fail(res, "run the configuration backup", err); }
  }));

  app.get("/api/config-backup/git/runs", apiLimiter, isAuthenticated, requireAdmin, tenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    try {
      res.json(await listConfigGitRuns(tenantOf(req), Number(req.query.limit) || 25));
    } catch (err) { fail(res, "load the configuration backup history", err); }
  }));
}

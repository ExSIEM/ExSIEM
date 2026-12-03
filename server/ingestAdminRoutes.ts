/**
 * Admin CRUD surface for the round-2 connectors that ship mapping/transport
 * logic but no HTTP router of their own: Azure collectors, perimeter firewall
 * connectors, and file-watch sources.
 *
 * (CloudTrail, per-tenant SSO and detection-coverage each expose their own
 * router and are mounted directly; this module exists so the remaining three
 * are reachable without scattering near-identical CRUD blocks through
 * routes.ts.)
 *
 * House rules enforced here, uniformly:
 *   - **Tenant scope from the request, never the body.** Every handler uses
 *     `req.tenantId` as resolved by enforceTenantIsolation. A body-supplied
 *     tenantId is ignored outright — accepting one is how a tenant admin ends up
 *     reading or rewriting another tenant's connector.
 *   - **Secrets masked on every read.** Each module owns its masking helper
 *     (redactAzureCollector / maskFirewallConnector); list and get responses go
 *     through it. Nothing here ever returns a decrypted credential.
 *   - **Admin for mutations.** A connector holds credentials to a cloud account
 *     or a firewall management plane, and a firewall connector can BLOCK
 *     TRAFFIC — that is a production-impacting capability, so writes are
 *     admin-only and audited. Reads are analyst-and-up.
 *   - **Audited.** Creating, editing or deleting one of these changes what the
 *     platform ingests or what it can do to the network; that belongs in the
 *     audit trail, not just a log line.
 *
 * #StumpIndustriesLLC;)
 */

import { Router, type Request, type Response } from "express";
import { isValidationError } from "./lib/validationError";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation, apiLimiter, auditLog, SecurityEvents } from "./security";
import { requireAdmin, requireAnalyst } from "./rbac";
import { createChildLogger } from "./logger";

import {
  loadAzureCollectors, loadAzureCollectorById, createAzureCollector,
  updateAzureCollector, deleteAzureCollector, testAzureConnectivity,
  redactAzureCollector, validateAzureCollector,
} from "./azureEventHub";
import {
  listFirewallConnectors, getFirewallConnector, createFirewallConnector,
  updateFirewallConnector, deleteFirewallConnector, testFirewallConnector,
  maskFirewallConnector, transientFirewallConnector, dispatchFirewallBlock,
} from "./firewallConnectors";
import {
  listFileWatchSources, getFileWatchSource, createFileWatchSource,
  updateFileWatchSource, deleteFileWatchSource, validateFileWatchConfig,
  getFileTailerStats,
} from "./fileTailer";

const log = createChildLogger("ingest-admin");

const tid = (req: Request): string => (req as any).tenantId;
const actor = (req: Request): string | null =>
  (req as any).user?.claims?.sub ?? (req as any).user?.id ?? null;

/** Uniform error handling: log server-side, return a generic message. */
function fail(res: Response, where: string, e: any): Response {
  log.error(`${where}: ${e?.message ?? String(e)}`, { stack: e?.stack });
  return res.status(500).json({ error: `${where} failed` });
}

export function createIngestAdminRouter(): Router {
  const r = Router();

  // ── Azure collectors ───────────────────────────────────────────────────────
  r.get("/azure-collectors", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation,
    async (req, res) => {
      try {
        const rows = await loadAzureCollectors(tid(req));
        res.json(rows.map((c: any) => redactAzureCollector(c)));
      } catch (e) { fail(res, "list azure collectors", e); }
    });

  r.get("/azure-collectors/:id", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation,
    async (req, res) => {
      try {
        // Ownership is enforced in SQL by passing the tenant — a foreign id
        // resolves to null and 404s rather than leaking existence.
        const row = await loadAzureCollectorById(req.params.id, tid(req));
        if (!row) return res.status(404).json({ error: "Collector not found" });
        res.json(redactAzureCollector(row as any));
      } catch (e) { fail(res, "get azure collector", e); }
    });

  r.post("/azure-collectors", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation,
    async (req, res) => {
      try {
        // Returns an error MESSAGE or null — not a {ok,errors} object.
        const invalid = validateAzureCollector({ ...req.body, tenantId: tid(req) } as any);
        if (invalid) return res.status(400).json({ error: invalid });
        const row = await createAzureCollector({ ...req.body, tenantId: tid(req) } as any);
        auditLog(SecurityEvents.CONFIG_CHANGE,
          { action: "azure_collector_created", id: (row as any)?.id, tenantId: tid(req) }, req);
        res.status(201).json(redactAzureCollector(row as any));
      } catch (e) { fail(res, "create azure collector", e); }
    });

  r.patch("/azure-collectors/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation,
    async (req, res) => {
      try {
        const row = await updateAzureCollector(req.params.id, req.body, tid(req));
        if (!row) return res.status(404).json({ error: "Collector not found" });
        auditLog(SecurityEvents.CONFIG_CHANGE,
          { action: "azure_collector_updated", id: req.params.id, tenantId: tid(req) }, req);
        res.json(redactAzureCollector(row as any));
      } catch (e) {
        if (isValidationError(e)) return res.status(400).json({ error: e.message });
        fail(res, "update azure collector", e);
      }
    });

  r.delete("/azure-collectors/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation,
    async (req, res) => {
      try {
        const ok = await deleteAzureCollector(req.params.id, tid(req));
        if (!ok) return res.status(404).json({ error: "Collector not found" });
        auditLog(SecurityEvents.CONFIG_CHANGE,
          { action: "azure_collector_deleted", id: req.params.id, tenantId: tid(req) }, req);
        res.json({ success: true });
      } catch (e) { fail(res, "delete azure collector", e); }
    });

  r.post("/azure-collectors/:id/test", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation,
    async (req, res) => {
      try {
        const row = await loadAzureCollectorById(req.params.id, tid(req));
        if (!row) return res.status(404).json({ error: "Collector not found" });
        res.json(await testAzureConnectivity(row as any));
      } catch (e) { fail(res, "test azure collector", e); }
    });

  // ── Firewall connectors ────────────────────────────────────────────────────
  r.get("/firewall-connectors", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation,
    async (req, res) => {
      try {
        const rows = await listFirewallConnectors(tid(req));
        res.json(rows.map((c) => maskFirewallConnector(c)));
      } catch (e) { fail(res, "list firewall connectors", e); }
    });

  r.get("/firewall-connectors/:id", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation,
    async (req, res) => {
      try {
        const row = await getFirewallConnector(req.params.id, tid(req));
        if (!row) return res.status(404).json({ error: "Connector not found" });
        res.json(maskFirewallConnector(row));
      } catch (e) { fail(res, "get firewall connector", e); }
    });

  r.post("/firewall-connectors", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation,
    async (req, res) => {
      try {
        const row = await createFirewallConnector({ ...req.body, tenantId: tid(req) } as any);
        auditLog(SecurityEvents.CONFIG_CHANGE,
          { action: "firewall_connector_created", id: (row as any)?.id, vendor: (row as any)?.vendor, tenantId: tid(req) }, req);
        res.status(201).json(maskFirewallConnector(row));
      } catch (e: any) {
        // Marked intent first; the wording match stays as a fallback for throws
        // that have not been converted yet. It is the fallback, not the rule —
        // a validation message is not required to contain a particular adjective.
        if (isValidationError(e) || /valid|require|unsupported|unknown vendor/i.test(String(e?.message))) {
          return res.status(400).json({ error: e.message });
        }
        fail(res, "create firewall connector", e);
      }
    });

  r.patch("/firewall-connectors/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation,
    async (req, res) => {
      try {
        const row = await updateFirewallConnector(req.params.id, req.body, tid(req));
        if (!row) return res.status(404).json({ error: "Connector not found" });
        auditLog(SecurityEvents.CONFIG_CHANGE,
          { action: "firewall_connector_updated", id: req.params.id, tenantId: tid(req) }, req);
        res.json(maskFirewallConnector(row));
      } catch (e: any) {
        if (isValidationError(e) || /valid|require|unsupported|unknown vendor/i.test(String(e?.message))) {
          return res.status(400).json({ error: e.message });
        }
        fail(res, "update firewall connector", e);
      }
    });

  r.delete("/firewall-connectors/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation,
    async (req, res) => {
      try {
        const ok = await deleteFirewallConnector(req.params.id, tid(req));
        if (!ok) return res.status(404).json({ error: "Connector not found" });
        auditLog(SecurityEvents.CONFIG_CHANGE,
          { action: "firewall_connector_deleted", id: req.params.id, tenantId: tid(req) }, req);
        res.json({ success: true });
      } catch (e) { fail(res, "delete firewall connector", e); }
    });

  /**
   * Connectivity check. Accepts either a saved connector id OR an unsaved draft
   * body, so an operator can validate credentials in the setup form BEFORE
   * persisting them — the draft is built through transientFirewallConnector so
   * it gets the same validation and never touches the database.
   */
  r.post("/firewall-connectors/test", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation,
    async (req, res) => {
      try {
        const cfg = req.body?.id
          ? await getFirewallConnector(String(req.body.id), tid(req))
          : transientFirewallConnector(tid(req), req.body ?? {});
        if (!cfg) return res.status(404).json({ error: "Connector not found" });
        res.json(await testFirewallConnector(cfg));
      } catch (e: any) {
        if (/valid|require|unsupported|unknown vendor/i.test(String(e?.message))) {
          return res.status(400).json({ error: e.message });
        }
        fail(res, "test firewall connector", e);
      }
    });

  /**
   * Manual block/unblock — the analyst-facing door to the same effector SOAR
   * uses. Admin-only: this changes what traffic the perimeter permits.
   * The response reports `effected` verbatim; a block that no device
   * acknowledged comes back effected:false rather than a cheerful 200.
   */
  r.post("/firewall-connectors/block", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation,
    async (req, res) => {
      try {
        const ip = String(req.body?.ip ?? "").trim();
        if (!ip) return res.status(400).json({ error: "ip is required" });
        const unblock = req.body?.unblock === true;
        const reason = String(req.body?.reason ?? "").trim()
          || `Manual ${unblock ? "unblock" : "block"} by ${actor(req) ?? "operator"}`;
        const result = await dispatchFirewallBlock(tid(req), ip, { reason, unblock });
        auditLog(SecurityEvents.CONFIG_CHANGE, {
          action: unblock ? "firewall_unblock" : "firewall_block",
          ip, effected: result.effected, method: result.method, tenantId: tid(req),
        }, req);
        res.json(result);
      } catch (e) { fail(res, "firewall block", e); }
    });

  // ── File-watch sources ─────────────────────────────────────────────────────
  r.get("/file-watch-sources", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation,
    async (req, res) => {
      try { res.json(await listFileWatchSources(tid(req))); }
      catch (e) { fail(res, "list file-watch sources", e); }
    });

  r.get("/file-watch-sources/:id", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation,
    async (req, res) => {
      try {
        const row = await getFileWatchSource(req.params.id, tid(req));
        if (!row) return res.status(404).json({ error: "Source not found" });
        res.json(row);
      } catch (e) { fail(res, "get file-watch source", e); }
    });

  // Dry-run a watch config: which files the glob resolves to right now, and
  // whether the multiline pattern / encoding are accepted — BEFORE anything is
  // saved. validateFileWatchConfig() was exported for exactly this and no route
  // exposed it, so the UI could only learn about a typo'd glob by saving an
  // "enabled" source that watched nothing.
  r.post("/file-watch-sources/validate", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation,
    async (req, res) => {
      try {
        const b = req.body ?? {};
        const v = await validateFileWatchConfig({
          pathGlob: String(b.pathGlob ?? ""),
          excludeGlob: b.excludeGlob ?? null,
          multilinePattern: b.multilinePattern ?? null,
          encoding: b.encoding ?? null,
        });
        res.json(v);
      } catch (e) { fail(res, "validate file watch source", e); }
    });

  r.post("/file-watch-sources", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation,
    async (req, res) => {
      try {
        // Async, and it validates the GLOB fields (it stats the filesystem to
        // report what the pattern currently matches) — pass only those.
        const v = await validateFileWatchConfig({
          pathGlob: String(req.body?.pathGlob ?? ""),
          excludeGlob: req.body?.excludeGlob ?? null,
          multilinePattern: req.body?.multilinePattern ?? null,
          encoding: req.body?.encoding ?? null,
        });
        if (!v.ok) return res.status(400).json({ error: "Validation failed", details: v.errors, warnings: v.warnings });
        const row = await createFileWatchSource({ ...req.body, tenantId: tid(req) } as any);
        auditLog(SecurityEvents.CONFIG_CHANGE,
          { action: "file_watch_source_created", id: (row as any)?.id, tenantId: tid(req) }, req);
        res.status(201).json(row);
      } catch (e) { fail(res, "create file-watch source", e); }
    });

  r.patch("/file-watch-sources/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation,
    async (req, res) => {
      try {
        const row = await updateFileWatchSource(req.params.id, tid(req), req.body ?? {});
        if (!row) return res.status(404).json({ error: "Source not found" });
        auditLog(SecurityEvents.CONFIG_CHANGE,
          { action: "file_watch_source_updated", id: req.params.id, tenantId: tid(req) }, req);
        res.json(row);
      } catch (e) { fail(res, "update file-watch source", e); }
    });

  r.delete("/file-watch-sources/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation,
    async (req, res) => {
      try {
        const ok = await deleteFileWatchSource(req.params.id, tid(req));
        if (!ok) return res.status(404).json({ error: "Source not found" });
        auditLog(SecurityEvents.CONFIG_CHANGE,
          { action: "file_watch_source_deleted", id: req.params.id, tenantId: tid(req) }, req);
        res.json({ success: true });
      } catch (e) { fail(res, "delete file-watch source", e); }
    });

  // getFileTailerStats() is the NODE's tailer, not this tenant's: sources loaded,
  // files tracked, bytes read and events dropped across every watcher on the
  // host. requireAnalyst let any analyst read it; there is no tenant projection
  // of a global counter, so this is admin-only (DEF-81-001).
  r.get("/file-watch-stats", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation,
    (_req, res) => {
      try { res.json(getFileTailerStats()); }
      catch (e) { fail(res, "file-watch stats", e); }
    });

  return r;
}

export function registerIngestAdminRoutes(app: any): void {
  app.use("/api", createIngestAdminRouter());
  log.info("Ingest admin API mounted: /api/azure-collectors, /api/firewall-connectors, /api/file-watch-sources");
}

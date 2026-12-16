/**
 * GeoIP — database status and the lookups the map surfaces use. *
 * Lifted verbatim out of server/routes.ts as part of splitting that file, and
 * registered at exactly the position the block occupied so Express matching
 * order is unchanged. tests/route-inventory-stable.test.ts proves it: a
 * behaviour-preserving extraction produces NO diff in the recorded table.
 */
import type { Express } from "express";
import { isAuthenticated } from "../auth";
import * as maxmind from "../maxmindService";
import { requireAdmin, requireSuperAdmin } from "../rbac";
import { SecurityEvents, apiLimiter, auditLog } from "../security";
import { createChildLogger } from "../logger";

const routeLog = createChildLogger("routes:geoip");

export function registerGeoipRoutes(app: Express): void {
app.get("/api/geoip/maxmind", apiLimiter, isAuthenticated, requireAdmin, async (_req: any, res) => {
  try {
    // With what the schedule will do next, so the screen can say it.
    const { readGeoipFacts, geoipAutoSyncDecision, geoipFreshness } = await import("../geoipAutoSync");
    const facts = await readGeoipFacts();
    const d = geoipAutoSyncDecision(facts);
    res.json({ ...(await maxmind.getConfig()), autoSync: { everyDays: facts.everyDays, active: d.action !== "off", reason: d.reason, freshness: geoipFreshness(facts) } });
  } catch (error: any) {
    routeLog.error(`GET /api/geoip/maxmind failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to load MaxMind config" });
  }
});

// The MaxMind account, licence key and the GeoIP database itself are ONE per
// deployment — every tenant's events are enriched from the same table — so
// changing them (save, test the licence, sync/replace the database) is
// superadmin work. They were tenant `admin`. Reading the status and looking an
// address up stay admin. tests/process-wide-routes-superadmin-only.test.ts.
app.put("/api/geoip/maxmind", apiLimiter, isAuthenticated, requireSuperAdmin, async (req: any, res) => {
  try {
    const { accountId, licenseKey, editionId, enabled } = req.body ?? {};
    const cfg = await maxmind.saveConfig({ accountId, licenseKey, editionId, enabled });
    maxmind.invalidateAvailability();
    auditLog(SecurityEvents.CONFIG_CHANGED, {
      action: "maxmind_config_saved", editionId: cfg.editionId, enabled: cfg.enabled, hasLicense: cfg.hasLicense,
    }, req);
    res.json(cfg);
  } catch (error: any) {
    res.status(400).json({ message: error?.message ?? "Failed to save MaxMind config" });
  }
});

app.post("/api/geoip/maxmind/test", apiLimiter, isAuthenticated, requireSuperAdmin, async (_req: any, res) => {
  try {
    res.json(await maxmind.testLicense());
  } catch (error: any) {
    res.status(500).json({ ok: false, message: error?.message ?? "Test failed" });
  }
});

app.post("/api/geoip/maxmind/sync", apiLimiter, isAuthenticated, requireSuperAdmin, async (req: any, res) => {
  try {
    // Optional local-file source for air-gapped installs / offline load.
    const fromFile = typeof req.body?.fromFile === "string" ? req.body.fromFile : undefined;
    const status = await maxmind.sync({ fromFile });
    maxmind.invalidateAvailability();
    auditLog(SecurityEvents.CONFIG_CHANGED, { action: "maxmind_sync", state: status.state, networkCount: status.networkCount }, req);
    res.status(status.state === "error" ? 502 : 200).json(status);
  } catch (error: any) {
    res.status(409).json({ message: error?.message ?? "Sync failed" });
  }
});

app.get("/api/geoip/maxmind/lookup/:ip", apiLimiter, isAuthenticated, requireAdmin, async (req: any, res) => {
  try {
    const row = await maxmind.lookup(req.params.ip);
    if (!row) return res.status(404).json({ message: "No GeoIP match in the local database for that IP" });
    res.json(row);
  } catch (error: any) {
    res.status(400).json({ message: error?.message ?? "Lookup failed" });
  }
});
}

/**
 * The local vulnerability mirror's status and controls.
 *
 *   GET  /api/vulnerabilities/mirror        what is mirrored, how old it is, what
 *                                           is syncing, and which of the fleet's
 *                                           hosts it can and cannot answer for
 *   POST /api/vulnerabilities/mirror/sync   start a sync now (admin)
 *
 * The data itself is public and global, so these routes carry no tenant data —
 * but they are authenticated and tenant-isolated like every route beside them,
 * and starting a sync (which downloads up to a gigabyte and writes the shared
 * tables) is an admin action.
 *
 * Gate: tests/osv-mirror-routes.test.ts.
 *
 * #StumpIndustriesLLC;)
 */
import type { Express } from "express";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation, apiLimiter } from "./security";
import { requireAdmin, requireAnalyst } from "./rbac";
import { asyncHandler } from "./lib/asyncHandler";
import { readOsvMirrorConfig, type OsvMirrorConfig } from "./osvMirrorConfig";
import { readMirrorStates, type MirrorStateRow } from "./osvMirrorStore";
import {
  currentPrefixes, currentProgress, fleetEcosystemsFromDb, importDirectoryExists, lastSyncReport, syncMirror, syncRunning,
  type SyncProgress, type SyncReport,
} from "./osvMirrorSync";
import { decideMirrorUse } from "./osvMirrorLookup";

export interface MirrorArchiveStatus {
  archive: string;
  prefixes: string[];
  syncedAt: string | null;
  ageHours: number | null;
  /** Past the freshness window: a connected manager has stopped answering from it. */
  stale: boolean;
  mode: string | null;
  advisories: number;
  entries: number;
  lastError: string | null;
  lastAttemptAt: string | null;
}

export interface MirrorFleetCoverage {
  ecosystem: string;
  /** "mirror": answered locally. "online": falls back to api.osv.dev, with the reason. */
  answeredBy: "mirror" | "online";
  reason: string | null;
}

export interface MirrorStatus {
  enabled: boolean;
  offline: boolean;
  /** The ecosystems in force (operator's list plus, in auto mode, the fleet's). */
  prefixes: string[];
  auto: boolean;
  maxAgeHours: number;
  syncIntervalHours: number;
  source: string;
  importDir: string;
  importDirExists: boolean;
  archives: MirrorArchiveStatus[];
  coverage: MirrorFleetCoverage[];
  syncing: SyncProgress | null;
  lastRun: SyncReport | null;
}

/** Pure: one archive's row as the screen shows it. */
export function archiveStatus(row: MirrorStateRow, cfg: Pick<OsvMirrorConfig, "maxAgeHours">, now: Date): MirrorArchiveStatus {
  const ageHours = row.syncedAt ? Math.max(0, Math.round((now.getTime() - row.syncedAt.getTime()) / 360_000) / 10) : null;
  return {
    archive: row.archive,
    prefixes: row.prefixes,
    syncedAt: row.syncedAt ? row.syncedAt.toISOString() : null,
    ageHours,
    stale: ageHours !== null && ageHours > cfg.maxAgeHours,
    mode: row.mode,
    advisories: row.advisoryCount,
    entries: row.affectedCount,
    lastError: row.lastError,
    lastAttemptAt: row.attemptedAt ? row.attemptedAt.toISOString() : null,
  };
}

/** Pure: for each ecosystem the fleet runs, who answers its scans and why not the mirror. */
export function fleetCoverage(
  cfg: Pick<OsvMirrorConfig, "enabled" | "maxAgeHours" | "offline">,
  states: readonly MirrorStateRow[],
  fleet: readonly string[],
  now: Date,
): MirrorFleetCoverage[] {
  return [...fleet].sort().map((ecosystem) => {
    const d = decideMirrorUse(cfg, states, ecosystem, now);
    return d.use ? { ecosystem, answeredBy: "mirror" as const, reason: d.stale ? "offline: answering from an archive older than the freshness window" : null }
                 : { ecosystem, answeredBy: "online" as const, reason: d.reason };
  });
}

export async function describeMirror(now: Date = new Date()): Promise<MirrorStatus> {
  const cfg = readOsvMirrorConfig();
  const [states, fleet, prefixes, dirExists] = await Promise.all([
    readMirrorStates(),
    fleetEcosystemsFromDb().catch(() => [] as string[]),
    currentPrefixes(cfg),
    importDirectoryExists(cfg),
  ]);
  return {
    enabled: cfg.enabled,
    offline: cfg.offline,
    prefixes,
    auto: cfg.auto,
    maxAgeHours: cfg.maxAgeHours,
    syncIntervalHours: cfg.syncIntervalHours,
    source: cfg.offline ? "import directory only (EXSIEM_OFFLINE)" : cfg.baseUrl,
    importDir: cfg.importDir,
    importDirExists: dirExists,
    archives: states.map((s) => archiveStatus(s, cfg, now)),
    coverage: fleetCoverage(cfg, states, fleet, now),
    syncing: syncRunning() ? (currentProgress() ?? { archive: "", phase: "starting", records: 0, since: now.toISOString() }) : null,
    lastRun: lastSyncReport(),
  };
}

export function registerOsvMirrorRoutes(app: Express): void {
  // enforceTenantIsolation is async; asyncHandler hands a rejection to next().
  // It keeps the guard's NAME so the route inventory and the scope ratchet
  // still record these routes as tenant-isolated.
  const tenantIsolation = asyncHandler(enforceTenantIsolation);
  Object.defineProperty(tenantIsolation, "name", { value: "enforceTenantIsolation" });

  app.get("/api/vulnerabilities/mirror", apiLimiter, isAuthenticated, requireAnalyst, tenantIsolation, asyncHandler(async (_req, res) => {
    res.json(await describeMirror());
  }));

  app.post("/api/vulnerabilities/mirror/sync", apiLimiter, isAuthenticated, requireAdmin, tenantIsolation, asyncHandler(async (_req, res) => {
    if (syncRunning()) return res.status(409).json({ message: "A mirror sync is already running", syncing: currentProgress() });
    // Started, not awaited: an Ubuntu first sync is minutes of download and ingest.
    // The screen polls GET above for progress and the outcome.
    void syncMirror("manual").catch(() => undefined);
    res.status(202).json({ message: "Mirror sync started" });
  }));
}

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
import { archiveForEcosystem, ecosystemMatchesPrefix, readOsvMirrorConfig, type OsvMirrorConfig } from "./osvMirrorConfig";
import { readMirrorStates, type MirrorStateRow } from "./osvMirrorStore";
import {
  currentPrefixes, currentProgress, fleetEcosystemsFromDb, importDirectoryExists, lastSyncReport, syncMirror, syncRunning,
  type SyncProgress, type SyncReport,
} from "./osvMirrorSync";
import { decideMirrorUse } from "./osvMirrorLookup";
import { nvdMatchingEnabled } from "./nvdFeed";
import { getNvdStoreStatus, type NvdStoreStatus } from "./nvdStore";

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
  /** Is the database READY: every archive asked for downloaded and current. */
  readiness: MirrorReadiness;
  /** The other half of the data: NVD, for Windows and macOS software. Informational; it does not change `readiness`. */
  software: SoftwareDataStatus;
}

export interface SoftwareDataStatus {
  /** Matching of Windows and macOS software against NVD is on at all (NVD_MATCHING_ENABLED). */
  matching: boolean;
  /** The persistent store is on (NVD_STORE_ENABLED). */
  stored: boolean;
  offline: boolean;
  curated: number;
  cached: number;
  stale: number;
  ttlHours: number;
  newestAsOf: string | null;
  oldestAsOf: string | null;
  /** Something an administrator should look at, as opposed to a download still under way. */
  attention: boolean;
  message: string;
}

/** Pure: what the NVD store holds, said the way the card says it. */
export function softwareDataStatus(nvd: NvdStoreStatus, matching: boolean, now: Date): SoftwareDataStatus {
  const { curated, cached, stale, oldestAsOf, newestAsOf } = nvd.totals;
  const base = {
    matching, stored: nvd.enabled, offline: nvd.offline, curated, cached, stale, ttlHours: nvd.ttlHours,
    newestAsOf: newestAsOf === null ? null : new Date(newestAsOf).toISOString(),
    oldestAsOf: oldestAsOf === null ? null : new Date(oldestAsOf).toISOString(),
  };
  const age = (ms: number) => { const h = Math.max(0, (now.getTime() - ms) / 3_600_000); return h < 1 ? "under an hour" : h < 48 ? `${Math.round(h)} h` : `${Math.round(h / 24)} days`; };
  if (!matching) return { ...base, attention: false, message: "Matching of Windows and macOS software against NVD is switched off (NVD_MATCHING_ENABLED=false)." };
  if (!nvd.enabled) return { ...base, attention: false, message: "The local NVD store is switched off (NVD_STORE_ENABLED=false): every restart re-reads NVD, and an offline manager matches no software." };
  if (nvd.error) return { ...base, attention: true, message: `The NVD store could not be read (${nvd.error.slice(0, 160)}); software scans ask NVD directly.` };
  if (cached === 0) {
    return nvd.offline
      ? { ...base, attention: true, message: "Nothing is stored and this manager is offline: Windows and macOS software is not assessed until an export from a connected manager is imported (tools/nvd-store.ts)." }
      : { ...base, attention: false, message: "Nothing is stored yet; it fills in the background from five minutes after the manager starts, and a software scan fetches what it needs meanwhile." };
  }
  const held = `${cached} of ${curated} products`;
  if (cached < curated) {
    return nvd.offline
      ? { ...base, attention: true, message: `${held} held (oldest read ${age(oldestAsOf!)} ago); this manager is offline, so the rest are not assessed until an export is imported.` }
      : { ...base, attention: false, message: `${held} downloaded so far (newest read ${age(newestAsOf!)} ago); the rest follow in the background.` };
  }
  if (stale > 0) {
    return { ...base, attention: nvd.offline, message: `All ${curated} products held, ${stale} older than the ${nvd.ttlHours} h refresh window${nvd.offline ? "; offline, so they are served as stale and labelled so" : "; they refresh in the background"}.` };
  }
  return { ...base, attention: false, message: `All ${curated} products held; the oldest was read ${age(oldestAsOf!)} ago.` };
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
  const [states, fleet, prefixes, dirExists, nvd] = await Promise.all([
    readMirrorStates(),
    fleetEcosystemsFromDb().catch(() => [] as string[]),
    currentPrefixes(cfg),
    importDirectoryExists(cfg),
    getNvdStoreStatus(),
  ]);
  const base = {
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
  return { ...base, readiness: mirrorReadiness(base), software: softwareDataStatus(nvd, nvdMatchingEnabled(), now) };
}

export interface MirrorReadiness {
  status: "verified" | "unverified" | "attention";
  message: string;
  /** Archives the configuration asks for, and how many of them are synced and fresh. */
  expected: number;
  ready: number;
}

/**
 * Is the vulnerability database READY — every archive the configuration asks for
 * downloaded, current, and covering every release asked of it? Pure over the
 * status the screen already reads, so the setup checklist and the card say the
 * same thing. "Verified" is only ever a measured fact: an archive whose last
 * completed sync covers its releases and is inside the freshness window.
 */
export function mirrorReadiness(status: Pick<MirrorStatus, "enabled" | "offline" | "prefixes" | "archives" | "maxAgeHours" | "syncing" | "importDir">): MirrorReadiness {
  if (!status.enabled) {
    return { status: "unverified", expected: 0, ready: 0, message: "The local vulnerability database is switched off (OSV_MIRROR_ENABLED=false): every Linux scan asks api.osv.dev, one package at a time, and an air-gapped manager assesses nothing." };
  }
  const wanted = new Map<string, string[]>();
  for (const p of status.prefixes) {
    const a = archiveForEcosystem(p).toLowerCase();
    wanted.set(a, [...(wanted.get(a) ?? []), p]);
  }
  if (wanted.size === 0) {
    return { status: "unverified", expected: 0, ready: 0, message: "Nothing is selected to download yet: register a Linux host, or set OSV_MIRROR_ECOSYSTEMS (the installer sets auto,starter)." };
  }
  const readyNames: string[] = [];
  const failed: string[] = [];
  const pending: string[] = [];
  for (const [archive, prefixes] of wanted) {
    const row = status.archives.find((a) => a.archive.toLowerCase() === archive);
    const covers = !!row && prefixes.every((p) => row.prefixes.some((held) => ecosystemMatchesPrefix(p, held)));
    if (row && row.syncedAt && covers && !row.stale) readyNames.push(row.archive);
    else if (row?.lastError) failed.push(`${row.archive}: ${row.lastError.slice(0, 160)}`);
    else pending.push(archive);
  }
  const expected = wanted.size;
  const ready = readyNames.length;
  if (ready === expected) {
    return { status: "verified", expected, ready, message: `All ${expected} archive${expected === 1 ? "" : "s"} downloaded and current (${readyNames.join(", ")}): Linux scans for these distributions are answered locally.` };
  }
  const progress = `${ready} of ${expected} archive${expected === 1 ? "" : "s"} ready`;
  if (status.syncing) {
    return { status: "unverified", expected, ready, message: `${status.offline ? "Importing" : "Downloading"} ${status.syncing.archive || "…"} (${status.syncing.phase}) — ${progress}. Scans for the ready distributions are already answered locally.` };
  }
  if (failed.length > 0) {
    const how = status.offline
      ? `Offline: copy the OSV archives into ${status.importDir}.`
      : "It retries every 30 minutes; Sync now on the Vulnerability Overview retries at once.";
    return { status: "attention", expected, ready, message: `${progress}. ${failed[0]}${failed.length > 1 ? ` (+${failed.length - 1} more)` : ""}. ${how}` };
  }
  return { status: "unverified", expected, ready, message: `${progress}; the rest ${status.offline ? `wait for archives in ${status.importDir}` : "start downloading shortly after the manager boots"}.` };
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

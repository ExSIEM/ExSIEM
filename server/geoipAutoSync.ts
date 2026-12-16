/**
 * Keeping the GeoIP database current.
 *
 * MaxMind republishes GeoLite2 regularly; addresses move between networks and
 * countries all the time. ExSIEM downloaded the database when an administrator
 * pressed Sync and never again, so every install's geolocation — the country
 * on an offense, impossible-travel, the map — aged from that day with nothing
 * saying so.
 *
 * Once a license is linked and GeoIP is enabled, one worker per node checks
 * every six hours. When the database is at least GEOIP_AUTO_SYNC_DAYS old
 * (default 7; 0 turns this off) it asks MaxMind for the current archive's
 * checksum — a few bytes — and downloads only if it differs from the one
 * loaded. A check that finds nothing new is recorded as a check, so "last
 * synced" stays the truth about the data and "last checked" shows the
 * schedule is alive.
 *
 * Nothing is attempted when the server is offline (EXSIEM_OFFLINE), when no
 * license is linked, or when the database came from a file an operator loaded
 * by hand and no license exists to refresh it with. An air-gapped install is
 * told the database's age in System Health instead.
 *
 * `geoipAutoSyncDecision` and `geoipFreshness` are pure.
 */
import { createChildLogger } from "./logger";
import { cycleWatch } from "./cycleWatch";

const log = createChildLogger("geoip-auto-sync");

export const GEOIP_AUTO_SYNC_DEFAULT_DAYS = 7;
/** Older than this and System Health warns, whatever the schedule is doing. */
export const GEOIP_STALE_DAYS = 45;
const CHECK_EVERY_MS = 6 * 3600_000;
const ADVISORY_LOCK_KEY = 778_312_042;
const DAY_MS = 86_400_000;

export function geoipAutoSyncDays(env: Record<string, string | undefined> = process.env): number {
  const raw = (env.GEOIP_AUTO_SYNC_DAYS ?? "").trim();
  if (raw === "") return GEOIP_AUTO_SYNC_DEFAULT_DAYS;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? Math.min(365, Math.floor(n)) : GEOIP_AUTO_SYNC_DEFAULT_DAYS;
}

export interface GeoipFacts {
  enabled: boolean;
  hasLicense: boolean;
  offline: boolean;
  everyDays: number;
  state: "never" | "syncing" | "success" | "error";
  lastSyncAt: string | null;
  lastCheckedAt: string | null;
  now: number;
}

export type GeoipAutoAction = "off" | "skip" | "check";
export interface GeoipAutoDecision { action: GeoipAutoAction; reason: string }

const ageDays = (iso: string | null, now: number): number | null => {
  if (!iso) return null;
  const t = Date.parse(iso);
  return Number.isFinite(t) ? Math.max(0, (now - t) / DAY_MS) : null;
};

/** Should MaxMind be asked now? Pure. */
export function geoipAutoSyncDecision(f: GeoipFacts): GeoipAutoDecision {
  if (f.everyDays <= 0) return { action: "off", reason: "GEOIP_AUTO_SYNC_DAYS=0" };
  if (!f.enabled) return { action: "off", reason: "GeoIP from MaxMind is not enabled" };
  if (!f.hasLicense) return { action: "off", reason: "no MaxMind license is linked, so there is nothing to download with" };
  if (f.offline) return { action: "off", reason: "this server is offline (EXSIEM_OFFLINE)" };
  if (f.state === "syncing") return { action: "skip", reason: "a sync is running" };
  const synced = ageDays(f.lastSyncAt, f.now);
  // Never loaded (or the last load failed before any succeeded): the first
  // download is the operator's to start, so a wrong key is seen when it is typed.
  if (synced === null) return { action: "skip", reason: "the database has not been loaded yet — the first sync is started by hand" };
  if (synced < f.everyDays) return { action: "skip", reason: `the database is ${synced.toFixed(1)} days old; it is checked at ${f.everyDays}` };
  // Asked recently and told "unchanged" (or it failed): not again for a day.
  const checked = ageDays(f.lastCheckedAt, f.now);
  if (checked !== null && checked < 1) return { action: "skip", reason: "MaxMind was asked within the last day" };
  return { action: "check", reason: `the database is ${Math.floor(synced)} days old` };
}

export interface GeoipFreshness { level: "ok" | "warning" | "not_verified"; title: string; message: string }

/** What System Health says about the database's age. Pure. */
export function geoipFreshness(f: GeoipFacts & { lastCheckNote: string | null; error: string | null; networkCount: number }): GeoipFreshness {
  if (!f.enabled && f.networkCount === 0) {
    return { level: "not_verified", title: "No local GeoIP database", message: "IP geolocation has no local database: link a MaxMind (GeoLite2) license under System → Health → IP geolocation, or load the archive from a file. Until then addresses are not placed on a country." };
  }
  const synced = ageDays(f.lastSyncAt, f.now);
  if (synced === null) {
    return { level: f.state === "error" ? "warning" : "not_verified", title: "The GeoIP database has not been loaded", message: f.error ? `The last sync failed: ${f.error}` : "A MaxMind license is saved but the database has not been synced yet — press Sync now under System → Health → IP geolocation." };
  }
  const d = geoipAutoSyncDecision(f);
  const age = `The GeoIP database (${f.networkCount.toLocaleString("en-US")} networks) was loaded ${Math.floor(synced)} day${Math.floor(synced) === 1 ? "" : "s"} ago.`;
  const auto = d.action === "off" ? `It is not refreshed automatically: ${d.reason}.` : `It is refreshed automatically every ${f.everyDays} days${f.lastCheckNote ? ` (last check: ${f.lastCheckNote})` : ""}.`;
  if (synced >= GEOIP_STALE_DAYS) {
    return { level: "warning", title: "The GeoIP database is out of date", message: `${age} ${auto} Addresses change country and network over time, so the countries shown on offenses and used by impossible-travel are less reliable the older it gets.${d.action === "off" ? " Sync it, or load a newer archive from a file." : ""}` };
  }
  if (f.state === "error" && f.error) {
    return { level: "warning", title: "The last GeoIP sync failed", message: `${age} The last attempt failed: ${f.error}. ${auto}` };
  }
  return { level: "ok", title: "The GeoIP database is current", message: `${age} ${auto}` };
}

export type GeoipAutoRun = "off" | "skipped" | "unchanged" | "updated" | "failed";

/** One pass. The MaxMind calls are parameters so the gate can run it without the network. */
export async function geoipAutoSyncPass(o: {
  facts: GeoipFacts;
  loadedSha256: string | null;
  remoteSha256: () => Promise<{ ok: true; sha256: string } | { ok: false; message: string }>;
  sync: () => Promise<{ state: string; error: string | null; networkCount: number }>;
  note: (text: string) => Promise<unknown>;
}): Promise<{ ran: GeoipAutoRun; detail: string }> {
  const d = geoipAutoSyncDecision(o.facts);
  if (d.action === "off") return { ran: "off", detail: d.reason };
  if (d.action === "skip") return { ran: "skipped", detail: d.reason };
  const remote = await o.remoteSha256();
  if (!remote.ok) {
    await o.note(`could not check — ${remote.message}`);
    return { ran: "failed", detail: remote.message };
  }
  if (o.loadedSha256 && remote.sha256 === o.loadedSha256) {
    await o.note("MaxMind has not published a newer database");
    return { ran: "unchanged", detail: "same checksum as the database already loaded" };
  }
  const r = await o.sync();
  if (r.state !== "success") {
    await o.note(`a newer database was published but loading it failed — ${r.error ?? "unknown error"}`);
    return { ran: "failed", detail: r.error ?? "sync failed" };
  }
  await o.note(`loaded a newer database (${r.networkCount.toLocaleString("en-US")} networks)`);
  return { ran: "updated", detail: `${r.networkCount} networks` };
}

/** The facts as they stand now, read from the stored configuration. */
export async function readGeoipFacts(now = Date.now()): Promise<GeoipFacts & { lastCheckNote: string | null; error: string | null; networkCount: number; archiveSha256: string | null }> {
  const maxmind = await import("./maxmindService");
  const cfg = await maxmind.getConfig();
  const s = cfg.syncStatus;
  return {
    enabled: cfg.enabled, hasLicense: cfg.hasLicense, offline: process.env.EXSIEM_OFFLINE === "true", everyDays: geoipAutoSyncDays(),
    state: s.state, lastSyncAt: s.lastSyncAt, lastCheckedAt: s.lastCheckedAt ?? null, now,
    lastCheckNote: s.lastCheckNote ?? null, error: s.error, networkCount: s.networkCount, archiveSha256: s.archiveSha256 ?? null,
  };
}

const _watch = cycleWatch("geoip-auto-sync", { limitMs: 20 * 60_000 });
let timer: ReturnType<typeof setInterval> | null = null;
let running = false;

/** Start the schedule. Call on one worker per node; nodes take turns through an advisory lock. */
export function startGeoipAutoSync(): void {
  if (timer || geoipAutoSyncDays() <= 0) return;
  const tick = async () => {
    if (_watch.busy(running)) return;
    running = true;
    let client: any = null;
    try {
      const facts = await readGeoipFacts();
      if (geoipAutoSyncDecision(facts).action !== "check") return;
      const { ddlPool } = await import("./db");
      client = await ddlPool.connect();
      if (!(await client.query(`SELECT pg_try_advisory_lock(${ADVISORY_LOCK_KEY}) AS got`)).rows[0]?.got) return;
      try {
        const maxmind = await import("./maxmindService");
        // Read again under the lock: another node may have just done it.
        const fresh = await readGeoipFacts();
        const r = await geoipAutoSyncPass({
          facts: fresh, loadedSha256: fresh.archiveSha256,
          remoteSha256: () => maxmind.remoteArchiveSha256(), sync: () => maxmind.sync(), note: (t) => maxmind.noteAutoCheck(t),
        });
        if (r.ran === "updated") log.info(`[GeoIP] automatic refresh loaded a newer MaxMind database (${r.detail})`);
        else if (r.ran === "failed") log.warn(`[GeoIP] automatic refresh did not complete: ${r.detail}`);
        else if (r.ran === "unchanged") log.info("[GeoIP] automatic check: MaxMind has not published a newer database");
      } finally {
        await client.query(`SELECT pg_advisory_unlock(${ADVISORY_LOCK_KEY})`).catch(() => {});
      }
    } catch (e: any) {
      log.warn(`[GeoIP] automatic check failed: ${e?.message ?? String(e)}`);
    } finally {
      try { client?.release(); } catch { /* already gone */ }
      running = false;
    }
  };
  timer = setInterval(() => { void tick(); }, CHECK_EVERY_MS);
  timer.unref?.();
  const first = setTimeout(() => { void tick(); }, 5 * 60_000);
  first.unref?.();
}

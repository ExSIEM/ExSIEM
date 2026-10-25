/**
 * Settings and ecosystem selection for the local OSV mirror.
 *
 * The mirror (server/osvMirrorSync.ts, osvMirrorStore.ts, osvMirrorLookup.ts)
 * keeps the distribution advisories OSV publishes in this manager's own
 * database, so a scan of a Linux host is answered locally instead of by one
 * round trip to api.osv.dev per package. What it keeps is chosen here.
 *
 * AN ECOSYSTEM PREFIX is what the scanner already speaks (mapOsToEcosystem):
 * "Ubuntu:22.04", "Debian:12", "Alpine:v3.20", "Rocky Linux:9", "Red Hat",
 * "SUSE". An advisory entry belongs to a prefix when its ecosystem equals it or
 * extends it past a colon — "Ubuntu:22.04" covers "Ubuntu:22.04:LTS" and
 * deliberately NOT "Ubuntu:Pro:22.04:LTS" or "Ubuntu:24.04". The first segment
 * is also the name of the archive OSV publishes ("Ubuntu/all.zip"), which is how
 * a prefix finds the file to download.
 *
 * WHY A SELECTION AT ALL. Ubuntu alone is 3.2 million package entries across
 * its releases (7.8 GB of JSON before trimming). A manager that watches a fleet
 * on 22.04 and 24.04 has no use for 16.04's, so the mirror keeps the releases in
 * force and no others.
 *
 * TWO SETTINGS, TWO JOBS. "auto" mirrors what the fleet's own hosts report (a
 * release that appears later is picked up on the next sync; until then its hosts
 * are answered online, and the status page says so). "starter" adds the releases
 * of the mainstream distributions that are still supported — enough that
 * detection is READY the moment the first agent registers, instead of starting a
 * gigabyte download then and answering online until it finishes.
 *
 * The CODE DEFAULT is "auto": a process that merely starts (a test runner's
 * server, a developer's checkout) downloads nothing for a release no host runs.
 * What an INSTALL chooses is "auto,starter": install.sh writes it into .env and
 * the Compose stacks pass it, so a freshly installed manager begins fetching the
 * starter set as soon as it is up. An operator's own value is always kept.
 *
 * Gate: tests/osv-mirror-config.test.ts.
 *
 * #StumpIndustriesLLC;)
 */

export const DEFAULT_OSV_BASE_URL = "https://storage.googleapis.com/osv-vulnerabilities";

/**
 * The starter set: what the manager downloads at install so detection is ready
 * before the first host registers. The small distributions are mirrored whole
 * (every release, a few MB each); Ubuntu, the one large archive, is limited to
 * the releases that are still supported. Sizes are in docs/CONFIGURATION.md.
 */
export const STARTER_PREFIXES: readonly string[] = Object.freeze([
  "Debian", "Alpine", "Rocky Linux", "AlmaLinux", "Red Hat", "SUSE", "openSUSE",
  "Ubuntu:22.04", "Ubuntu:24.04", "Ubuntu:26.04",
]);
export const DEFAULT_IMPORT_DIR = "/var/lib/exsiem/osv-import";

export interface OsvMirrorConfig {
  /** OSV_MIRROR_ENABLED. false: nothing is downloaded, imported or consulted. */
  enabled: boolean;
  /** OSV_MIRROR_ECOSYSTEMS minus the "auto" token. */
  explicitPrefixes: string[];
  /** The list contained "auto" (the default): add the releases the fleet runs. */
  auto: boolean;
  /** The list contained "starter" (what an install sets): add STARTER_PREFIXES. */
  starter: boolean;
  /** A mirror older than this stops answering scans (unless the manager is offline). */
  maxAgeHours: number;
  /** How often the scheduler refreshes an archive. */
  syncIntervalHours: number;
  baseUrl: string;
  importDir: string;
  /** EXSIEM_OFFLINE: never touch the network; the import directory still works. */
  offline: boolean;
}

function boundedInt(raw: string | undefined, fallback: number, min: number, max: number): number {
  const n = Number.parseInt(String(raw ?? "").trim(), 10);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

export function readOsvMirrorConfig(env: NodeJS.ProcessEnv = process.env): OsvMirrorConfig {
  const rawList = String(env.OSV_MIRROR_ECOSYSTEMS ?? "auto");
  const tokens = rawList.split(",").map((t) => t.trim()).filter(Boolean);
  const isKeyword = (t: string) => ["auto", "starter"].includes(t.toLowerCase());
  const empty = tokens.length === 0;
  const auto = empty || tokens.some((t) => t.toLowerCase() === "auto");
  const starter = tokens.some((t) => t.toLowerCase() === "starter");
  return {
    enabled: String(env.OSV_MIRROR_ENABLED ?? "true").trim().toLowerCase() !== "false",
    explicitPrefixes: normalizePrefixes(tokens.filter((t) => !isKeyword(t))),
    auto,
    starter,
    maxAgeHours: boundedInt(env.OSV_MIRROR_MAX_AGE_HOURS, 72, 1, 8760),
    syncIntervalHours: boundedInt(env.OSV_MIRROR_SYNC_HOURS, 24, 1, 720),
    baseUrl: (String(env.OSV_MIRROR_BASE_URL ?? "").trim() || DEFAULT_OSV_BASE_URL).replace(/\/+$/, ""),
    importDir: String(env.OSV_MIRROR_IMPORT_DIR ?? "").trim() || DEFAULT_IMPORT_DIR,
    offline: String(env.EXSIEM_OFFLINE ?? "").trim().toLowerCase() === "true",
  };
}

/** Trim, drop empties and duplicates (case-insensitively), keep first spelling. */
export function normalizePrefixes(list: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of list) {
    const p = String(raw ?? "").trim().replace(/:+$/, "");
    if (!p) continue;
    const k = p.toLowerCase();
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(p);
  }
  return out;
}

/** The archive OSV publishes this ecosystem in: the text before the first colon. */
export function archiveForEcosystem(ecosystem: string): string {
  return String(ecosystem ?? "").split(":")[0].trim();
}

/** Does `ecosystem` equal `prefix` or extend it past a colon? Case-insensitive. */
export function ecosystemMatchesPrefix(ecosystem: string, prefix: string): boolean {
  const e = String(ecosystem ?? "").toLowerCase();
  const p = String(prefix ?? "").toLowerCase();
  if (!p) return false;
  return e === p || e.startsWith(`${p}:`);
}

export function matchesAnyPrefix(ecosystem: string, prefixes: readonly string[]): boolean {
  return prefixes.some((p) => ecosystemMatchesPrefix(ecosystem, p));
}

/**
 * The prefixes in force: the operator's list, the starter set if asked for, and,
 * in auto mode, one per ecosystem the fleet's hosts map to. A prefix already
 * covered by a broader one ("Ubuntu" covers "Ubuntu:22.04", "Debian" covers
 * "Debian:12") is dropped so the status page does not list the same data twice.
 */
export function effectivePrefixes(
  config: Pick<OsvMirrorConfig, "explicitPrefixes" | "auto"> & { starter?: boolean },
  fleetEcosystems: readonly string[],
): string[] {
  const all = normalizePrefixes([
    ...config.explicitPrefixes,
    ...(config.starter ? STARTER_PREFIXES : []),
    ...(config.auto ? fleetEcosystems : []),
  ]);
  return all.filter((p) => !all.some((o) => o !== p && ecosystemMatchesPrefix(p, o)));
}

/** Can the mirror, as configured, answer a scan for this host ecosystem? */
export function configuredCovers(prefixes: readonly string[], ecosystem: string): boolean {
  return prefixes.some((p) => ecosystemMatchesPrefix(ecosystem, p));
}

// ── Scheduling policy (pure, so the config gate can pin it without a database) ─

/**
 * After a failed attempt an archive is left alone this long (a manual sync ignores
 * it). Without it a first sync that keeps failing — no route out yet, a full disk —
 * would start a fresh download of the 770 MB Ubuntu archive on every 15-minute tick.
 */
export const RETRY_BACKOFF_MS = 30 * 60_000;
/** The scheduler's first look, after boot: the starter set starts downloading at once, not on the next quarter-hour. */
export const FIRST_TICK_MS = 45_000;

/**
 * Smallest archives first. The starter set is about a gigabyte and Ubuntu is most
 * of it; downloading the small ones first means detection is answering for
 * Debian, Alpine and the RPM families within a minute or two while Ubuntu is
 * still arriving. Hosts the fleet actually runs jump the queue.
 */
const ARCHIVE_WEIGHT: Record<string, number> = {
  alpine: 1, "rocky linux": 2, almalinux: 3, opensuse: 4, suse: 5, "red hat": 6, debian: 7, npm: 8, ubuntu: 9,
};
export function orderArchives(archives: readonly string[], fleetArchives: ReadonlySet<string>): string[] {
  const weight = (a: string) => ARCHIVE_WEIGHT[a.toLowerCase()] ?? 5;
  const fleet = (a: string) => (fleetArchives.has(a.toLowerCase()) ? 0 : 1);
  return [...archives].sort((x, y) => fleet(x) - fleet(y) || weight(x) - weight(y) || x.localeCompare(y));
}

/**
 * Answering a package scan from the local OSV mirror.
 *
 * The scanner (server/vulnScanner.ts scanPackagesDetailed) asks "which advisories
 * affect these (package, version) pairs on this ecosystem?" and used to put the
 * question to api.osv.dev. lookupMirror answers it from the manager's own tables
 * when it honestly can, and says it cannot when it cannot — null means "ask
 * online", never "nothing found".
 *
 * WHEN THE MIRROR MAY ANSWER (decideMirrorUse), all of:
 *   - OSV_MIRROR_ENABLED is not false;
 *   - the ecosystem is one the last COMPLETED sync of its archive covered
 *     (a release added to the configuration is not trusted until it has been
 *     downloaded — an empty table must never read as "no vulnerabilities");
 *   - the ecosystem's versions are ones we can order: dpkg, rpm and apk for
 *     distribution packages (server/osvVersion.ts), and for application
 *     dependencies npm, Go and crates.io (SemVer), PyPI (PEP 440), Maven,
 *     RubyGems, NuGet and Packagist (server/osvAppVersion.ts);
 *   - that archive finished a sync within OSV_MIRROR_MAX_AGE_HOURS — or the
 *     manager is offline (EXSIEM_OFFLINE), where the mirror is the only source
 *     there is and an old answer, labelled with its date, beats none.
 * Any database error also yields null: a mirror that cannot be read is a mirror
 * that has not answered.
 *
 * WHAT A HIT IS. A candidate (name, version) matches an advisory when an entry
 * for that package name, in an ecosystem equal to or extending the host's
 * ("Ubuntu:22.04" matches "Ubuntu:22.04:LTS"), either lists the version or has
 * an ECOSYSTEM range containing it under that ecosystem's own version ordering
 * (server/osvVersion.ts). For an application ecosystem a SEMVER range counts
 * too, "lists" means equal under the ecosystem's ordering ("3.2.0" is PyPI's
 * "3.2"), and names are compared in canonical form (canonicalPackageName:
 * PEP 503 for PyPI). The answer is shaped like the OSV records the online
 * path reads, so the scanner's severity, CVE and fixed-in extraction is the
 * SAME code for both sources.
 *
 * Gate: tests/osv-mirror-lookup.test.ts.
 *
 * #StumpIndustriesLLC;)
 */
import { compareVersions, isAppScheme, schemeForEcosystem, versionInRanges, type VersionScheme } from "./osvVersion";
import { canonicalCandidateVersion, canonicalPackageName } from "./osvAppVersion";
import {
  readAffected, readAdvisories, readMirrorStates,
  type AffectedRow, type AdvisoryRow, type MirrorStateRow,
} from "./osvMirrorStore";
import { archiveForEcosystem, configuredCovers, ecosystemMatchesPrefix, readOsvMirrorConfig, type OsvMirrorConfig } from "./osvMirrorConfig";
import type { HostRelease } from "./vulnScanner";
import { createChildLogger } from "./logger";

const log = createChildLogger("osv-mirror");

export interface MirrorCandidate { name: string; version: string }

export interface MirrorVuln {
  id: string;
  aliases: string[];
  summary: string | null;
  details: string | null;
  severity: unknown[];
  database_specific?: { severity: string };
  affected: Array<{ package: { ecosystem: string; name: string }; ranges: unknown; versions?: unknown }>;
}

export interface MirrorAnswer {
  /** Parallel to the candidates passed in: the advisory ids affecting each. */
  hits: string[][];
  /** Advisory id → a record in OSV's shape, with only the entries for the candidates' packages. */
  details: Map<string, MirrorVuln>;
  /** When the archive behind this answer last finished syncing. */
  asOf: Date;
  /** The mirror answered from an archive older than OSV_MIRROR_MAX_AGE_HOURS because the manager is offline. */
  stale: boolean;
}

export type MirrorDecision =
  | { use: true; scheme: VersionScheme; asOf: Date; stale: boolean }
  | { use: false; reason: string };

/**
 * Pure: may the mirror answer a scan for this ecosystem right now? `release` is
 * the host's own release inside a vendor-wide ecosystem (vulnScanner
 * hostReleaseOf): a mirror narrowed to that release's prefixes — a Red Hat host
 * asks for "Red Hat", and a mirror holding only "Red Hat:enterprise_linux:9"
 * holds all of a RHEL 9 host's entries — answers it as the whole family would.
 */
export function decideMirrorUse(
  config: Pick<OsvMirrorConfig, "enabled" | "maxAgeHours" | "offline">,
  states: readonly Pick<MirrorStateRow, "archive" | "syncedAt" | "prefixes">[],
  ecosystem: string,
  now: Date,
  release: Pick<HostRelease, "label" | "prefixes"> | null = null,
): MirrorDecision {
  if (!config.enabled) return { use: false, reason: "the mirror is switched off (OSV_MIRROR_ENABLED=false)" };
  const scheme = schemeForEcosystem(ecosystem);
  if (!scheme) return { use: false, reason: `no version ordering is implemented for ${ecosystem}` };
  const archive = archiveForEcosystem(ecosystem).toLowerCase();
  const state = states.find((s) => s.archive.toLowerCase() === archive);
  if (!state || !state.syncedAt) return { use: false, reason: `the ${archiveForEcosystem(ecosystem)} archive has not finished its first sync` };
  const releaseHeld = !!release?.prefixes?.length && release.prefixes.every((p) => configuredCovers(state.prefixes, p));
  if (!configuredCovers(state.prefixes, ecosystem) && !releaseHeld) {
    return { use: false, reason: `${ecosystem}${release ? ` (nor all of ${release.label})` : ""} was not part of the last completed ${archiveForEcosystem(ecosystem)} sync` };
  }
  const ageMs = now.getTime() - state.syncedAt.getTime();
  const stale = ageMs > config.maxAgeHours * 3_600_000;
  if (stale && !config.offline) return { use: false, reason: `the ${archiveForEcosystem(ecosystem)} mirror is older than ${config.maxAgeHours} h` };
  return { use: true, scheme, asOf: state.syncedAt, stale };
}

/** Pure: the advisory ids affecting one (name, version), from the entries read for its package. */
export function advisoriesAffecting(
  scheme: VersionScheme,
  ecosystem: string,
  candidate: MirrorCandidate,
  rows: readonly AffectedRow[],
): string[] {
  const ids = new Set<string>();
  const app = isAppScheme(scheme);
  const name = app ? canonicalPackageName(ecosystem, candidate.name) : candidate.name;
  const version = app ? canonicalCandidateVersion(ecosystem, candidate.version) : candidate.version;
  for (const row of rows) {
    if (row.packageName !== name || ids.has(row.advisoryId)) continue;
    if (!ecosystemMatchesPrefix(row.ecosystem, ecosystem)) continue;
    const list = Array.isArray(row.versions) ? (row.versions as unknown[]) : [];
    const listed = list.includes(version)
      || (app && list.some((v) => typeof v === "string" && compareVersions(scheme, version, v) === 0));
    if (listed || versionInRanges(scheme, version, row.ranges)) ids.add(row.advisoryId);
  }
  return [...ids];
}

/** Pure: an advisory row plus its entries, in the shape OSV serves. */
export function buildMirrorVuln(adv: AdvisoryRow, entries: readonly AffectedRow[]): MirrorVuln {
  const vuln: MirrorVuln = {
    id: adv.id,
    aliases: adv.cveIds,
    summary: adv.summary,
    details: adv.details,
    severity: Array.isArray(adv.severity) ? adv.severity : [],
    affected: entries.map((e) => ({
      package: { ecosystem: e.ecosystem, name: e.packageName },
      ranges: e.ranges,
      ...(e.versions ? { versions: e.versions } : {}),
    })),
  };
  if (adv.dbSeverity) vuln.database_specific = { severity: adv.dbSeverity };
  return vuln;
}

// The states table is a handful of rows read on every scan; a short memo keeps a
// fleet check-in burst from asking for it hundreds of times a minute.
const STATE_MEMO_MS = 30_000;
/** Package names read from the entries table per query. */
export const NAMES_PER_READ = 200;
let stateMemo: { at: number; states: MirrorStateRow[] } | null = null;

export function clearMirrorStateMemo(): void { stateMemo = null; }

async function states(now: number): Promise<MirrorStateRow[]> {
  if (stateMemo && now - stateMemo.at < STATE_MEMO_MS) return stateMemo.states;
  const fresh = await readMirrorStates();
  stateMemo = { at: now, states: fresh };
  return fresh;
}

export interface LookupOptions {
  now?: Date;
  config?: OsvMirrorConfig;
  /** The host's own release inside a vendor-wide ecosystem (decideMirrorUse). */
  release?: Pick<HostRelease, "label" | "prefixes"> | null;
}

/**
 * Null when the mirror cannot answer (see the header): the caller asks online.
 * Never throws.
 */
export async function lookupMirror(
  ecosystem: string,
  candidates: readonly MirrorCandidate[],
  options: LookupOptions = {},
): Promise<MirrorAnswer | null> {
  try {
    const config = options.config ?? readOsvMirrorConfig();
    if (!config.enabled) return null;
    const now = options.now ?? new Date();
    const decision = decideMirrorUse(config, await states(now.getTime()), ecosystem, now, options.release ?? null);
    if (!decision.use) return null;

    // Names are read a slice at a time and only the entries of advisories that HIT
    // are kept, so a host with thousands of packages never holds every candidate
    // entry of the distribution in memory at once (a kernel source package alone
    // carries thousands of entries).
    // Application names are stored in canonical form (osvMirrorStore), so they are read that way.
    const lookupName = (n: string) => (isAppScheme(decision.scheme) ? canonicalPackageName(ecosystem, n) : n);
    const byName = new Map<string, number[]>();
    candidates.forEach((c, i) => { const k = lookupName(c.name); const l = byName.get(k); if (l) l.push(i); else byName.set(k, [i]); });
    const names = [...byName.keys()];
    const hits: string[][] = candidates.map(() => []);
    const entriesByAdvisory = new Map<string, AffectedRow[]>();
    for (let i = 0; i < names.length; i += NAMES_PER_READ) {
      const slice = names.slice(i, i + NAMES_PER_READ);
      const rows = await readAffected(slice, ecosystem);
      const rowsByName = new Map<string, AffectedRow[]>();
      for (const r of rows) {
        const list = rowsByName.get(r.packageName);
        if (list) list.push(r); else rowsByName.set(r.packageName, [r]);
      }
      const sliceHits = new Set<string>();
      for (const name of slice) {
        for (const idx of byName.get(name) ?? []) {
          hits[idx] = advisoriesAffecting(decision.scheme, ecosystem, candidates[idx], rowsByName.get(name) ?? []);
          for (const id of hits[idx]) sliceHits.add(id);
        }
      }
      for (const r of rows) {
        if (!sliceHits.has(r.advisoryId)) continue;
        const list = entriesByAdvisory.get(r.advisoryId);
        if (list) list.push(r); else entriesByAdvisory.set(r.advisoryId, [r]);
      }
    }
    const hitIds = [...new Set(hits.flat())];
    const advisories = hitIds.length > 0 ? await readAdvisories(hitIds) : [];
    const details = new Map<string, MirrorVuln>();
    const present = new Set(advisories.map((a) => a.id));
    for (const adv of advisories) details.set(adv.id, buildMirrorVuln(adv, entriesByAdvisory.get(adv.id) ?? []));
    // An entry whose advisory row is missing cannot be described; dropping the
    // hit would silently shrink the answer, so the mirror declines instead.
    if (hitIds.some((id) => !present.has(id))) {
      log.warn(`mirror lookup for ${ecosystem}: ${hitIds.filter((id) => !present.has(id)).length} advisory row(s) missing for matched entries; asking online instead`);
      return null;
    }
    return { hits, details, asOf: decision.asOf, stale: decision.stale };
  } catch (err: unknown) {
    log.warn(`mirror lookup for ${ecosystem} failed, asking online instead: ${err instanceof Error ? err.message : String(err)}`);
    return null;
  }
}

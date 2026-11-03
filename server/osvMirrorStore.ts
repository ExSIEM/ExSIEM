/**
 * The local OSV mirror's storage: what an advisory is reduced to, and the
 * database reads and writes around it.
 *
 * WHAT IS KEPT. A raw OSV record carries everything a human reading an advisory
 * page would want — references, credits, the full prose, a purl and a binary list
 * for every package. A scan needs far less: which package, in which ecosystem,
 * is affected over which versions, how bad it is, which CVEs it is. trimAdvisory
 * reduces a record to exactly that, and only for the ecosystems the operator
 * mirrors (server/osvMirrorConfig.ts). Measured on the real archives that is
 * 7.8 GB → ~650 MB of JSON for ALL of Ubuntu, and a single release is a small
 * fraction of that.
 *
 * ONE DELIBERATE REDUCTION, stated so nobody has to rediscover it: when a
 * DISTRIBUTION entry carries ECOSYSTEM ranges, its `versions` list is dropped.
 * OSV generates that list FROM the ranges (Debian's carries 6.5 million version
 * strings that restate 188,000 ranges), so keeping it would multiply the
 * database several times over for no information. An entry with no range at
 * all keeps its list, because there it IS the data. tests/osv-version.test.ts
 * measures, against real records, that every version an entry lists is inside
 * its ranges.
 *
 * APPLICATION ecosystems (npm, PyPI, Maven, Go, RubyGems, Packagist,
 * crates.io, NuGet — server/osvAppVersion.ts) are kept differently, because
 * their records are made differently: npm, Go and crates.io type their ranges
 * SEMVER, which the distro rule dropped (the npm archive stored next to
 * nothing), and PyPI, Maven, RubyGems, NuGet and Packagist list affected
 * versions OSV enumerated from the package REGISTRY — not from the ranges, and
 * not always inside them (measured: 1,816 readable PyPI versions and 2,467
 * Packagist betas OSV lists outside their own ranges). So both are kept, and a
 * version is affected when it is listed or inside a range. Their package names
 * are stored in canonical form (PEP 503 for PyPI; NuGet and Packagist without
 * case), so a lockfile's "PyYAML" finds the advisory filed as "pyyaml".
 *
 * WITHDRAWN advisories are removed, not stored: a record OSV has withdrawn must
 * stop producing findings, and "stored but flagged" would leave every reader to
 * remember to filter it.
 *
 * Tables are GLOBAL (public data, identical for every tenant): migrations/0038.
 *
 * Gate: tests/osv-mirror-store.test.ts.
 *
 * #StumpIndustriesLLC;)
 */
import { sql } from "drizzle-orm";
import { db, withStartupDdlLock } from "./db";
import { matchesAnyPrefix } from "./osvMirrorConfig";
import { appSchemeForEcosystem, canonicalPackageName } from "./osvAppVersion";
import { createChildLogger } from "./logger";

const log = createChildLogger("osv-mirror");

// ── Reduction (pure) ───────────────────────────────────────────────────────────

export interface MirrorRangeEvent { introduced?: string; fixed?: string; last_affected?: string; limit?: string }
export interface MirrorRange { type: "ECOSYSTEM" | "SEMVER"; events: MirrorRangeEvent[] }
export interface TrimmedAffected {
  ecosystem: string;
  packageName: string;
  ranges: MirrorRange[];
  /** A distro entry: only when it has no ECOSYSTEM range. An application entry: whenever OSV lists them. */
  versions: string[] | null;
}
export interface TrimmedAdvisory {
  id: string;
  archive: string;
  /** ISO-8601, millisecond precision. */
  modified: string;
  summary: string | null;
  details: string | null;
  cveIds: string[];
  severity: Array<{ type: string; score: string }> | null;
  dbSeverity: string | null;
  affected: TrimmedAffected[];
}

const MAX_ID = 200;
const MAX_DETAILS = 500;
const MAX_SUMMARY = 500;
const MAX_FIELD = 300;
const MAX_EVENTS_PER_RANGE = 2_000;
const MAX_VERSIONS_PER_ENTRY = 20_000;
const MAX_SEVERITY_ENTRIES = 6;
const CVE_RE = /^CVE-\d{4}-\d{4,}$/i;
/** A distribution's own record for one CVE: UBUNTU-CVE-2026-8924 tracks CVE-2026-8924. */
const DISTRO_CVE_RE = /^[A-Z][A-Z0-9]*-(CVE-\d{4}-\d{4,})$/i;

/**
 * Which trimming rules produced the rows a mirror holds. A sync whose stored
 * revision is older than this one reads its archive in full once, so a change to
 * what trimAdvisory keeps reaches a mirror that would otherwise only ever take
 * deltas of the records OSV changes (and an import is read again even when the
 * file has not changed).
 *   1  the original rules
 *   2  a security notice's CVEs are read from its UBUNTU-CVE-… / DEBIAN-CVE-…
 *      references (cveIdsOf), so the scanner can tell a USN from the per-CVE
 *      records it bundles and report each CVE once
 *   3  application ecosystems keep SEMVER ranges and their version lists, and
 *      their names in canonical form (the header). Only those archives are read
 *      again: trimRevisionFor() — a distro archive's rows did not change, and
 *      re-reading Ubuntu's 770 MB for nothing is not a migration.
 */
export const TRIM_REVISION = 3;
/** The revision an archive's rows must have been trimmed under. */
export function trimRevisionFor(archive: string): number {
  return appSchemeForEcosystem(archive) ? TRIM_REVISION : 2;
}
const EVENT_KEYS = ["introduced", "fixed", "last_affected", "limit"] as const;

function asObject(v: unknown): Record<string, unknown> | null {
  return v !== null && typeof v === "object" && !Array.isArray(v) ? v as Record<string, unknown> : null;
}
function shortString(v: unknown, max: number): string | null {
  return typeof v === "string" && v ? v.slice(0, max) : null;
}

/**
 * CVE identifiers the record names. A distribution advisory is usually
 * DEBIAN-CVE-… / UBUNTU-CVE-… / ALPINE-CVE-… and says which CVE it tracks in
 * `upstream` (Alma and Rocky use `related`), so reading only `id` and `aliases`
 * leaves a finding with no CVE on it.
 */
export function cveIdsOf(raw: Record<string, unknown>): string[] {
  const out = new Set<string>();
  const take = (v: unknown) => { if (typeof v === "string" && CVE_RE.test(v)) out.add(v.toUpperCase()); };
  // An Ubuntu security notice (USN-…) names the CVEs it fixes only through the
  // per-CVE records it bundles, "UBUNTU-CVE-2026-8924"; read the CVE out of such
  // a REFERENCE too, or the notice carries none and cannot be matched to its
  // CVEs. (A record's own id is not read that way: a DEBIAN-CVE-… record names
  // its CVE in `upstream`.)
  const takeRef = (v: unknown) => {
    take(v);
    const m = typeof v === "string" ? DISTRO_CVE_RE.exec(v) : null;
    if (m) out.add(m[1].toUpperCase());
  };
  take(raw.id);
  for (const key of ["aliases", "upstream", "related"] as const) {
    const list = raw[key];
    if (Array.isArray(list)) for (const v of list) takeRef(v);
  }
  return [...out];
}

/**
 * Why an advisory could not be stored faithfully (OPS-10 / OPS-11). Set by
 * trimAdvisoryChecked; classifyAdvisory turns it into a `malformed` verdict,
 * which is never a delete — the mirror keeps the last version it could read.
 */
interface TrimProblems {
  /** affected[] entries that are not objects or lack package.ecosystem / package.name. */
  malformedEntries: number;
  /** In-scope entries that listed ranges/versions of which none could be read. */
  unreadableApplicability: number;
  /** A range or version list longer than the mirror stores: truncating it would change what the advisory applies to. */
  overLimit: string | null;
}

function trimRanges(raw: unknown, keepSemver: boolean, problems?: TrimProblems): MirrorRange[] {
  const out: MirrorRange[] = [];
  for (const r of Array.isArray(raw) ? raw : []) {
    const range = asObject(r);
    const type = String(range?.type ?? "").toUpperCase();
    if (!range || !(type === "ECOSYSTEM" || (keepSemver && type === "SEMVER")) || !Array.isArray(range.events)) continue;
    // OPS-11: dropping event 2,001 onward silently changed which versions the
    // advisory applies to (a later `fixed` bound vanished). Refuse instead.
    if (range.events.length > MAX_EVENTS_PER_RANGE) {
      if (problems && !problems.overLimit) problems.overLimit = `a range has ${range.events.length} events (limit ${MAX_EVENTS_PER_RANGE})`;
      continue;
    }
    const events: MirrorRangeEvent[] = [];
    for (const e of range.events) {
      const ev = asObject(e);
      if (!ev) continue;
      const kept: MirrorRangeEvent = {};
      for (const k of EVENT_KEYS) {
        const v = shortString(ev[k], MAX_FIELD);
        if (v !== null) kept[k] = v;
      }
      if (Object.keys(kept).length > 0) events.push(kept);
    }
    if (events.length > 0) out.push({ type: type as MirrorRange["type"], events });
  }
  return out;
}

/**
 * What one OSV record means for the mirror.
 *
 * EXSIEM-106-003. trimAdvisory used to answer `null` for all of this at once,
 * and server/osvMirrorSync.ts turned every `null` into "delete whatever is held
 * under this id". Three of those reasons are a legitimate removal — the
 * advisory was WITHDRAWN upstream, or it names no package in a mirrored
 * ecosystem — and the rest are a record we could not read. A damaged record
 * therefore DELETED a real advisory from the live mirror and counted as a
 * removal, indistinguishable from a withdrawal. The mirror then answers "no
 * known vulnerability" for that package, which is the worst answer a
 * vulnerability mirror can give, and the only trace was a count.
 *
 * So the reason is carried out of here. `malformed` is never a delete, it is
 * counted, and past a threshold it fails the archive's sync so the mirror does
 * not stamp itself current over data it could not read.
 */
export type AdvisoryVerdict =
  | { kind: "keep"; advisory: TrimmedAdvisory }
  /** Withdrawn upstream: remove it, that is what withdrawal means. */
  | { kind: "withdrawn" }
  /** Names no package in a mirrored ecosystem: remove it, the prefixes decide. */
  | { kind: "out-of-scope" }
  /** Unreadable. NEVER a delete — we do not know what this record said. */
  | { kind: "malformed"; reason: string };

export function classifyAdvisory(rawIn: unknown, prefixes: readonly string[], archive: string): AdvisoryVerdict {
  const raw = asObject(rawIn);
  if (!raw) return { kind: "malformed", reason: "not a JSON object" };
  const id = shortString(raw.id, MAX_ID);
  if (!id) return { kind: "malformed", reason: "no usable id" };
  if (typeof raw.withdrawn === "string" && raw.withdrawn) return { kind: "withdrawn" };
  const advisory = trimAdvisory(rawIn, prefixes, archive);
  if (advisory) return { kind: "keep", advisory };
  // Past the id/withdrawn checks above, trimAdvisory only declines on the
  // `affected` array. An array that is PRESENT and non-empty but yields nothing
  // is out of scope — every entry named an ecosystem the prefixes exclude, or
  // carried no version information at all, which is OSV's own way of saying the
  // record does not apply here. A missing or non-array `affected` is a record
  // we cannot read.
  if (!Array.isArray(raw.affected)) return { kind: "malformed", reason: "no affected[] array" };
  if (raw.affected.length === 0) return { kind: "malformed", reason: "empty affected[]" };
  // OPS-10 / OPS-11: "out of scope" is a DELETE, so it must be earned — every
  // entry readable and either outside the mirrored ecosystems or carrying no
  // version information. `affected: [{}]` used to qualify.
  const problems: TrimProblems = { malformedEntries: 0, unreadableApplicability: 0, overLimit: null };
  trimAdvisoryChecked(rawIn, prefixes, archive, problems);
  if (problems.overLimit) return { kind: "malformed", reason: `over the mirror's limits: ${problems.overLimit}` };
  if (problems.malformedEntries > 0) return { kind: "malformed", reason: `${problems.malformedEntries} unreadable affected[] entr${problems.malformedEntries === 1 ? "y" : "ies"} (no package ecosystem/name)` };
  if (problems.unreadableApplicability > 0) return { kind: "malformed", reason: `${problems.unreadableApplicability} in-scope affected[] entr${problems.unreadableApplicability === 1 ? "y has" : "ies have"} ranges/versions none of which could be read` };
  return { kind: "out-of-scope" };
}

/**
 * Reduce one OSV record to what a scan needs, for the ecosystems in `prefixes`.
 * Returns null when nothing about this record should be stored — it is withdrawn,
 * malformed, or names no package in a mirrored ecosystem.
 *
 * Callers that act on the record must use classifyAdvisory instead: this
 * function cannot tell a withdrawal from a record it could not read, and
 * treating those alike is EXSIEM-106-003.
 */
export function trimAdvisory(rawIn: unknown, prefixes: readonly string[], archive: string): TrimmedAdvisory | null {
  const problems: TrimProblems = { malformedEntries: 0, unreadableApplicability: 0, overLimit: null };
  const out = trimAdvisoryChecked(rawIn, prefixes, archive, problems);
  // An over-limit record is not stored truncated (OPS-11).
  return problems.overLimit ? null : out;
}

function trimAdvisoryChecked(rawIn: unknown, prefixes: readonly string[], archive: string, problems: TrimProblems): TrimmedAdvisory | null {
  const raw = asObject(rawIn);
  if (!raw) return null;
  const id = shortString(raw.id, MAX_ID);
  if (!id) return null;
  if (typeof raw.withdrawn === "string" && raw.withdrawn) return null;

  const affected: TrimmedAffected[] = [];
  for (const a of Array.isArray(raw.affected) ? raw.affected : []) {
    const entry = asObject(a);
    const pkg = asObject(entry?.package);
    const ecosystem = shortString(pkg?.ecosystem, MAX_FIELD);
    const rawName = shortString(pkg?.name, MAX_FIELD);
    if (!entry || !ecosystem || !rawName) {
      // OSV allows an entry with no package when it only lists GIT commit
      // ranges; that names no package anywhere, which is out of scope, not
      // damage. Anything else without a readable package is unreadable.
      const gitOnly = !!entry && entry.package === undefined && Array.isArray(entry.ranges) && entry.ranges.length > 0
        && entry.ranges.every((r) => String(asObject(r)?.type ?? "").toUpperCase() === "GIT");
      if (!gitOnly) problems.malformedEntries++;
      continue;
    }
    if (!matchesAnyPrefix(ecosystem, prefixes)) continue;
    const app = appSchemeForEcosystem(ecosystem) !== null;
    const packageName = app ? canonicalPackageName(ecosystem, rawName) : rawName;
    const ranges = trimRanges(entry.ranges, app, problems);
    let versions: string[] | null = null;
    if ((ranges.length === 0 || app) && Array.isArray(entry.versions)) {
      versions = entry.versions.filter((v): v is string => typeof v === "string" && v.length > 0 && v.length <= MAX_FIELD);
      // OPS-11: keeping the first 20,000 silently dropped the rest from the
      // advisory's applicability. Refuse the record instead.
      if (versions.length > MAX_VERSIONS_PER_ENTRY) {
        if (!problems.overLimit) problems.overLimit = `${packageName} lists ${versions.length} versions (limit ${MAX_VERSIONS_PER_ENTRY})`;
        versions = null;
        continue;
      }
      if (versions.length === 0) versions = null;
    }
    if (ranges.length === 0 && versions === null) {
      // Listed applicability that we could not read is not "no information".
      // Only ranges of a type the mirror reads count: a GIT-only entry has
      // nothing for the mirror and is legitimately skipped.
      const listedRanges = Array.isArray(entry.ranges) && entry.ranges.some((r) => {
        const t = String(asObject(r)?.type ?? "").toUpperCase();
        return t === "ECOSYSTEM" || (app && t === "SEMVER");
      });
      const listedVersions = Array.isArray(entry.versions) && entry.versions.length > 0;
      if (listedRanges || listedVersions) problems.unreadableApplicability++;
      continue;
    }
    affected.push({ ecosystem, packageName, ranges, versions });
  }
  if (affected.length === 0) return null;

  const modifiedMs = Date.parse(String(raw.modified ?? raw.published ?? ""));
  const severity: Array<{ type: string; score: string }> = [];
  for (const s of Array.isArray(raw.severity) ? raw.severity : []) {
    const e = asObject(s);
    const type = shortString(e?.type, 40);
    const score = shortString(e?.score, MAX_FIELD);
    if (type && score && severity.length < MAX_SEVERITY_ENTRIES) severity.push({ type, score });
  }
  return {
    id,
    archive,
    modified: new Date(Number.isFinite(modifiedMs) ? modifiedMs : 0).toISOString(),
    summary: shortString(raw.summary, MAX_SUMMARY),
    details: shortString(raw.details, MAX_DETAILS),
    cveIds: cveIdsOf(raw),
    severity: severity.length > 0 ? severity : null,
    dbSeverity: shortString(asObject(raw.database_specific)?.severity, 40),
    affected,
  };
}

// ── Schema ─────────────────────────────────────────────────────────────────────

let _ready: Promise<void> | null = null;

/**
 * The same DDL as migrations/0038_osv_mirror.sql and shared/schema.ts, with the
 * same column, index AND constraint names, so a worker that restarts onto this
 * code before db:push or the migration has run still has the tables, and a later
 * db:push finds nothing to add or drop. Memoised: one DDL round trip per
 * process, under the startup DDL lock like the case tables.
 */
export function ensureOsvMirrorSchema(): Promise<void> {
  if (!_ready) {
    _ready = withStartupDdlLock(async () => {
      await db.execute(sql`
        CREATE TABLE IF NOT EXISTS osv_mirror_advisories (
          id           text NOT NULL,
          archive      text NOT NULL,
          modified     timestamp NOT NULL,
          summary      text,
          details      text,
          cve_ids      text[] NOT NULL DEFAULT '{}'::text[],
          severity     jsonb,
          db_severity  text,
          CONSTRAINT osv_mirror_advisories_archive_id_pk PRIMARY KEY (archive, id)
        )
      `);
      await db.execute(sql`CREATE INDEX IF NOT EXISTS osv_mirror_advisories_archive_modified_idx ON osv_mirror_advisories (archive, modified)`);
      await db.execute(sql`CREATE INDEX IF NOT EXISTS osv_mirror_advisories_id_idx ON osv_mirror_advisories (id)`);
      await db.execute(sql`
        CREATE TABLE IF NOT EXISTS osv_mirror_affected (
          id            bigserial PRIMARY KEY,
          archive       text NOT NULL,
          advisory_id   text NOT NULL,
          ecosystem     text NOT NULL,
          package_name  text NOT NULL,
          ranges        jsonb NOT NULL,
          versions      jsonb,
          CONSTRAINT osv_mirror_affected_advisory_fk FOREIGN KEY (archive, advisory_id) REFERENCES osv_mirror_advisories(archive, id) ON DELETE CASCADE
        )
      `);
      await db.execute(sql`CREATE INDEX IF NOT EXISTS osv_mirror_affected_pkg_idx ON osv_mirror_affected (package_name, ecosystem)`);
      await db.execute(sql`CREATE INDEX IF NOT EXISTS osv_mirror_affected_advisory_idx ON osv_mirror_affected (archive, advisory_id)`);
      await db.execute(sql`
        CREATE TABLE IF NOT EXISTS osv_mirror_state (
          archive             text PRIMARY KEY,
          synced_at           timestamp,
          attempted_at        timestamp,
          watermark           timestamp,
          mode                text,
          prefixes            text[] NOT NULL DEFAULT '{}'::text[],
          advisory_count      integer NOT NULL DEFAULT 0,
          affected_count      integer NOT NULL DEFAULT 0,
          last_error          text,
          upstream_modified   text,
          trim_revision       integer NOT NULL DEFAULT 0
        )
      `);
      // A table created before the column existed (migrations/0040_osv_mirror_trim_revision.sql).
      await db.execute(sql`ALTER TABLE osv_mirror_state ADD COLUMN IF NOT EXISTS trim_revision integer NOT NULL DEFAULT 0`);
    }).catch((err) => {
      _ready = null; // let the next caller retry rather than caching a failure
      throw err;
    });
  }
  return _ready;
}

// ── Writes ─────────────────────────────────────────────────────────────────────

/** Rows per INSERT statement; the JSON parameter stays in the low megabytes. */
const AFFECTED_ROWS_PER_STATEMENT = 20_000;

export interface BatchResult { advisories: number; affected: number; deleted: number }

/**
 * Replace everything held under these advisory ids. `upserts` are written
 * fresh (their old rows are deleted first, so an entry that disappeared from a
 * record disappears here too); `deleteIds` are removed outright. One transaction:
 * a reader never sees an advisory without its entries.
 */
export async function applyAdvisoryBatch(archive: string, upserts: readonly TrimmedAdvisory[], deleteIds: readonly string[]): Promise<BatchResult> {
  await ensureOsvMirrorSchema();
  const byId = new Map<string, TrimmedAdvisory>();
  for (const a of upserts) {
    if (a.archive !== archive) throw new Error(`advisory ${a.id} belongs to archive ${a.archive}, not ${archive}`);
    byId.set(a.id, a);
  }
  const deletes = new Set(deleteIds);
  for (const id of byId.keys()) deletes.delete(id);
  const touched = [...byId.keys(), ...deletes];
  if (touched.length === 0) return { advisories: 0, affected: 0, deleted: 0 };

  const advisoryRows = [...byId.values()].map((a) => ({
    id: a.id, archive: a.archive, modified: a.modified, summary: a.summary, details: a.details,
    cve_ids: a.cveIds, severity: a.severity, db_severity: a.dbSeverity,
  }));
  const affectedRows: Array<Record<string, unknown>> = [];
  for (const a of byId.values()) {
    for (const e of a.affected) {
      affectedRows.push({ archive: a.archive, advisory_id: a.id, ecosystem: e.ecosystem, package_name: e.packageName, ranges: e.ranges, versions: e.versions });
    }
  }

  await db.transaction(async (tx: typeof db) => {
    // Only THIS archive's copy: another archive may hold the same record under the same
    // id with entries of its own. ON DELETE CASCADE takes the old entries with the advisory.
    await tx.execute(sql`DELETE FROM osv_mirror_advisories WHERE archive = ${archive} AND id = ANY(ARRAY(SELECT jsonb_array_elements_text(${JSON.stringify(touched)}::jsonb)))`);
    if (advisoryRows.length > 0) {
      await tx.execute(sql`
        INSERT INTO osv_mirror_advisories (id, archive, modified, summary, details, cve_ids, severity, db_severity)
        SELECT x.id, x.archive, x.modified::timestamp, x.summary, x.details,
               ARRAY(SELECT jsonb_array_elements_text(x.cve_ids)), x.severity, x.db_severity
        FROM jsonb_to_recordset(${JSON.stringify(advisoryRows)}::jsonb)
          AS x(id text, archive text, modified text, summary text, details text, cve_ids jsonb, severity jsonb, db_severity text)
      `);
    }
    for (let i = 0; i < affectedRows.length; i += AFFECTED_ROWS_PER_STATEMENT) {
      await tx.execute(sql`
        INSERT INTO osv_mirror_affected (archive, advisory_id, ecosystem, package_name, ranges, versions)
        SELECT x.archive, x.advisory_id, x.ecosystem, x.package_name, x.ranges, x.versions
        FROM jsonb_to_recordset(${JSON.stringify(affectedRows.slice(i, i + AFFECTED_ROWS_PER_STATEMENT))}::jsonb)
          AS x(archive text, advisory_id text, ecosystem text, package_name text, ranges jsonb, versions jsonb)
      `);
    }
  });
  return { advisories: advisoryRows.length, affected: affectedRows.length, deleted: deletes.size };
}

/**
 * Drop an archive's rows that no longer belong to the mirrored prefixes — what
 * makes removing an ecosystem from OSV_MIRROR_ECOSYSTEMS give the space back.
 */
export async function pruneArchive(archive: string, prefixes: readonly string[]): Promise<number> {
  await ensureOsvMirrorSchema();
  const keep = JSON.stringify(prefixes);
  await db.execute(sql`
    DELETE FROM osv_mirror_affected a
    WHERE a.archive = ${archive}
      AND NOT EXISTS (
        SELECT 1 FROM jsonb_array_elements_text(${keep}::jsonb) p(v)
        WHERE lower(a.ecosystem) = lower(p.v)
           OR left(lower(a.ecosystem), length(p.v) + 1) = lower(p.v) || ':'
      )
  `);
  const gone: any = await db.execute(sql`
    DELETE FROM osv_mirror_advisories adv
    WHERE adv.archive = ${archive}
      AND NOT EXISTS (SELECT 1 FROM osv_mirror_affected a WHERE a.archive = adv.archive AND a.advisory_id = adv.id)
    RETURNING adv.id
  `);
  return gone.rows?.length ?? 0;
}

export interface MirrorStateRow {
  archive: string;
  syncedAt: Date | null;
  attemptedAt: Date | null;
  watermark: Date | null;
  mode: string | null;
  prefixes: string[];
  advisoryCount: number;
  affectedCount: number;
  lastError: string | null;
  upstreamModified: string | null;
  /** The TRIM_REVISION the stored rows were trimmed under; 0 for rows from before the column. */
  trimRevision: number;
}

function toDate(v: unknown): Date | null {
  if (v === null || v === undefined) return null;
  const d = v instanceof Date ? v : new Date(String(v).endsWith("Z") ? String(v) : `${String(v).replace(" ", "T")}Z`);
  return Number.isFinite(d.getTime()) ? d : null;
}

export async function readMirrorStates(): Promise<MirrorStateRow[]> {
  await ensureOsvMirrorSchema();
  const res: any = await db.execute(sql`SELECT * FROM osv_mirror_state ORDER BY archive`);
  return (res.rows ?? []).map((r: any): MirrorStateRow => ({
    archive: String(r.archive),
    syncedAt: toDate(r.synced_at),
    attemptedAt: toDate(r.attempted_at),
    watermark: toDate(r.watermark),
    mode: r.mode ?? null,
    prefixes: Array.isArray(r.prefixes) ? r.prefixes.map(String) : [],
    advisoryCount: Number(r.advisory_count ?? 0),
    affectedCount: Number(r.affected_count ?? 0),
    lastError: r.last_error ?? null,
    upstreamModified: r.upstream_modified ?? null,
    trimRevision: Number(r.trim_revision ?? 0),
  }));
}

export interface StateUpdate {
  syncedAt?: Date | null;
  attemptedAt?: Date | null;
  watermark?: Date | null;
  mode?: string | null;
  prefixes?: string[];
  advisoryCount?: number;
  affectedCount?: number;
  lastError?: string | null;
  upstreamModified?: string | null;
  trimRevision?: number;
}

/** Insert-or-update; a field left undefined keeps its stored value. */
export async function writeMirrorState(archive: string, u: StateUpdate): Promise<void> {
  await ensureOsvMirrorSchema();
  const has = (k: keyof StateUpdate) => u[k] !== undefined;
  const iso = (d: Date | null | undefined) => (d ? d.toISOString() : null);
  await db.execute(sql`
    INSERT INTO osv_mirror_state (archive, synced_at, attempted_at, watermark, mode, prefixes, advisory_count, affected_count, last_error, upstream_modified, trim_revision)
    VALUES (${archive}, ${iso(u.syncedAt)}, ${iso(u.attemptedAt)}, ${iso(u.watermark)}, ${u.mode ?? null},
            ARRAY(SELECT jsonb_array_elements_text(${JSON.stringify(u.prefixes ?? [])}::jsonb)),
            ${u.advisoryCount ?? 0}, ${u.affectedCount ?? 0}, ${u.lastError ?? null}, ${u.upstreamModified ?? null}, ${u.trimRevision ?? 0})
    ON CONFLICT (archive) DO UPDATE SET
      synced_at         = CASE WHEN ${has("syncedAt")} THEN EXCLUDED.synced_at ELSE osv_mirror_state.synced_at END,
      attempted_at      = CASE WHEN ${has("attemptedAt")} THEN EXCLUDED.attempted_at ELSE osv_mirror_state.attempted_at END,
      watermark         = CASE WHEN ${has("watermark")} THEN EXCLUDED.watermark ELSE osv_mirror_state.watermark END,
      mode              = CASE WHEN ${has("mode")} THEN EXCLUDED.mode ELSE osv_mirror_state.mode END,
      prefixes          = CASE WHEN ${has("prefixes")} THEN EXCLUDED.prefixes ELSE osv_mirror_state.prefixes END,
      advisory_count    = CASE WHEN ${has("advisoryCount")} THEN EXCLUDED.advisory_count ELSE osv_mirror_state.advisory_count END,
      affected_count    = CASE WHEN ${has("affectedCount")} THEN EXCLUDED.affected_count ELSE osv_mirror_state.affected_count END,
      last_error        = CASE WHEN ${has("lastError")} THEN EXCLUDED.last_error ELSE osv_mirror_state.last_error END,
      upstream_modified = CASE WHEN ${has("upstreamModified")} THEN EXCLUDED.upstream_modified ELSE osv_mirror_state.upstream_modified END,
      trim_revision     = CASE WHEN ${has("trimRevision")} THEN EXCLUDED.trim_revision ELSE osv_mirror_state.trim_revision END
  `);
}

/** Recount one archive's rows into its state row (once per sync, not per batch). */
export async function recountArchive(archive: string): Promise<{ advisories: number; affected: number }> {
  await ensureOsvMirrorSchema();
  const res: any = await db.execute(sql`
    SELECT (SELECT count(*) FROM osv_mirror_advisories WHERE archive = ${archive})::int AS advisories,
           (SELECT count(*) FROM osv_mirror_affected WHERE archive = ${archive})::int AS affected
  `);
  const row = res.rows?.[0] ?? {};
  const counts = { advisories: Number(row.advisories ?? 0), affected: Number(row.affected ?? 0) };
  await writeMirrorState(archive, { advisoryCount: counts.advisories, affectedCount: counts.affected });
  return counts;
}

// ── Reads ──────────────────────────────────────────────────────────────────────

export interface AffectedRow { archive: string; advisoryId: string; ecosystem: string; packageName: string; ranges: unknown; versions: unknown }
export interface AdvisoryRow { id: string; summary: string | null; details: string | null; cveIds: string[]; severity: unknown; dbSeverity: string | null }

/**
 * Every stored entry for these package names whose ecosystem is `ecosystem` or
 * extends it past a colon.
 *
 * The names go in as one JSON parameter and are expanded INTO AN ARRAY before the
 * comparison (`= ANY(ARRAY(...))`). The tidier-looking `IN (SELECT ...)` lets the
 * planner hash-join against a scan of the whole table: measured on 1.1 million
 * real entries, 560 ms for one package against 4 ms through the index this way.
 */
export async function readAffected(names: readonly string[], ecosystem: string): Promise<AffectedRow[]> {
  await ensureOsvMirrorSchema();
  const out: AffectedRow[] = [];
  const CHUNK = 1_000;
  for (let i = 0; i < names.length; i += CHUNK) {
    const res: any = await db.execute(sql`
      SELECT archive, advisory_id, ecosystem, package_name, ranges, versions
      FROM osv_mirror_affected
      WHERE package_name = ANY(ARRAY(SELECT jsonb_array_elements_text(${JSON.stringify(names.slice(i, i + CHUNK))}::jsonb)))
        AND (lower(ecosystem) = lower(${ecosystem}) OR left(lower(ecosystem), length(${ecosystem}) + 1) = lower(${ecosystem}) || ':')
    `);
    for (const r of res.rows ?? []) {
      out.push({ archive: String(r.archive), advisoryId: String(r.advisory_id), ecosystem: String(r.ecosystem), packageName: String(r.package_name), ranges: r.ranges, versions: r.versions });
    }
  }
  return out;
}

export async function readAdvisories(ids: readonly string[]): Promise<AdvisoryRow[]> {
  await ensureOsvMirrorSchema();
  const out: AdvisoryRow[] = [];
  const CHUNK = 1_000;
  for (let i = 0; i < ids.length; i += CHUNK) {
    const res: any = await db.execute(sql`
      SELECT DISTINCT ON (id) id, summary, details, cve_ids, severity, db_severity
      FROM osv_mirror_advisories
      WHERE id = ANY(ARRAY(SELECT jsonb_array_elements_text(${JSON.stringify(ids.slice(i, i + CHUNK))}::jsonb)))
    `);
    for (const r of res.rows ?? []) {
      out.push({
        id: String(r.id), summary: r.summary ?? null, details: r.details ?? null,
        cveIds: Array.isArray(r.cve_ids) ? r.cve_ids.map(String) : [], severity: r.severity ?? null, dbSeverity: r.db_severity ?? null,
      });
    }
  }
  return out;
}

export function logMirrorFailure(what: string, err: unknown): void {
  log.warn(`${what}: ${err instanceof Error ? err.message : String(err)}`);
}

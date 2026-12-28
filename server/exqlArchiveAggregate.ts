/**
 * An aggregate over a window that reaches into the archive, counted there too.
 *
 * `stats count by category` runs as SQL over PostgreSQL — the hot and warm
 * tiers. Over a window older than the warm boundary, on an install without
 * ClickHouse (the default), that is not where the events are: the analyst
 * assessment of 2.1406.0 asked for the categories of four February 2019 events
 * and got an empty table, and counted a marker across two archive dates and got
 * 0 where 8 were stored. Both were labelled incomplete, and both were useless.
 *
 * A count adds up across tiers the same way it adds up across days
 * (exqlSlicedAggregate.ts), so the archive's share is worked out and merged:
 *
 *   1. the resident share: the query's mergeable form over PostgreSQL;
 *   2. the archive's rows for the window — read by the ENGINE'S OWN row path in
 *      `archiveOnly` mode, so every filter means what it means in a row search
 *      — a page at a time, newest first, each page ending where the last
 *      stopped (the archive read reports the oldest instant it reached);
 *   3. rows PostgreSQL also still holds are dropped by id, so an event that is
 *      in both during a tier move is counted once;
 *   4. the aggregate runs over the archive rows in memory, the two shares are
 *      merged, and ranking, averaging and the pipes after the aggregate run once.
 *
 * A statistic that does not add up — a distinct count, a percentile, a median,
 * a deviation — is worked out from the table of values behind it, which does;
 * a timechart is a count by bucket (exqlArchiveStatistics.ts).
 *
 * The archive is read a stretch of time at a time and aggregated page by page,
 * so its size sets how long the answer takes, not how much memory it needs.
 *
 * It completes an answer or leaves it alone. Anything that would make the merge
 * a guess keeps the original result and its "incomplete" notice: an aggregate
 * that depends on the order of single events (`first`, `last`, `list`), a
 * failed or partly read archive object, more than ARCHIVE_MAX_MS of work, one
 * instant holding more rows than a page, a grouping on the raw record, or the
 * two shares coming back in different shapes.
 *
 * tests/an-aggregate-counts-the-archive.test.ts
 */
import { sql } from "drizzle-orm";
import type { ExQLResult } from "./exqlEngine";
import type { ExQLExecuteOptions } from "./exqlCountBudget";
import { slicePlan, mergeGroups, finishMerged, ROW_LOCAL, type SliceDeps } from "./exqlSlicedAggregate";
import { tablePlan, rowsFromTable, chartPlan, addToChart, addBuckets, finishChart, TIMECHART_MAX_BUCKETS } from "./exqlArchiveStatistics";
import { splitPipesSafe } from "./exqlTextHelpers";
import { withoutTimeTokens } from "./exqlTimeWindow";

/** Archive rows asked for per page — the most one archive read returns. */
export let ARCHIVE_PAGE = 50_000;
/** Longest the archive share may take on a search someone is waiting for. */
export const ARCHIVE_MAX_MS = 60_000;

/** What an archive read tells the caller about itself (the engine spreads this into `fanout`). */
export function archiveReadFacts(cold: { rows: Array<{ timestamp?: unknown }>; truncated?: boolean }): { coldRead: number; coldTruncated: boolean; coldOldest: string | null } {
  let oldest = Infinity;
  for (const r of cold.rows) { const t = new Date(r.timestamp as any).getTime(); if (Number.isFinite(t) && t < oldest) oldest = t; }
  return { coldRead: cold.rows.length, coldTruncated: !!cold.truncated, coldOldest: Number.isFinite(oldest) ? new Date(oldest).toISOString() : null };
}

export interface ArchiveDeps extends SliceDeps {
  /** True when another historical tier (ClickHouse) is answering instead. */
  archiveOff: () => boolean;
  /** The window the query states, from the engine's parser. */
  range: (query: string) => { start?: Date; end?: Date } | undefined;
  /** The archive objects overlapping a window: their time range and row count. Injected in tests. */
  archiveObjects?: (tenantId: string, start: Date, end: Date) => Promise<Array<{ min: Date; max: Date; rows: number }>>;
  /** Of these ids, the ones PostgreSQL holds for the tenant. Injected in tests. */
  residentIds?: (tenantId: string, ids: string[]) => Promise<Set<string>>;
}

async function residentIdsLive(tenantId: string, ids: string[]): Promise<Set<string>> {
  const { db } = await import("./db");
  const have = new Set<string>();
  for (let i = 0; i < ids.length; i += 5_000) {
    const part = ids.slice(i, i + 5_000);
    const res: any = await db.execute(sql`SELECT id FROM security_logs WHERE tenant_id = ${tenantId} AND id IN (${sql.join(part.map((id) => sql`${id}`), sql`, `)})`);
    for (const r of (res?.rows ?? res ?? [])) have.add(String(r.id));
  }
  return have;
}

/** True for the result shape `aggregateReceipt` gives an aggregate that read PostgreSQL only. */
export function isResidentOnlyAggregate(res: ExQLResult): boolean {
  const plan: any = (res as any).plan;
  return !!res.success && !!plan && plan.incomplete === true && Array.isArray(plan.tiers) && plan.tiers.join() === "hot_warm"
    && !plan.degraded && typeof plan.reason === "string" && (res.warnings ?? []).includes(plan.reason);
}

/** A stretch of time some archive object covers; stretches do not overlap. */
export interface ArchiveStretch { start: Date; end: Date; rows: number; /** every object of the stretch lies inside the window: `rows` is the number of events in it */ whole: boolean }

/**
 * The stretches of the window that archive objects cover, newest first.
 * Objects whose times overlap are one stretch, so no event is in two.
 */
export function archiveStretches(objects: ReadonlyArray<{ min: Date; max: Date; rows: number }>, window: { start: Date; end: Date }): ArchiveStretch[] {
  const sorted = objects.filter((o) => o.max >= window.start && o.min <= window.end).sort((x, y) => x.min.getTime() - y.min.getTime());
  const out: ArchiveStretch[] = [];
  for (const o of sorted) {
    const last = out[out.length - 1];
    if (last && o.min.getTime() <= last.end.getTime()) { if (o.max > last.end) last.end = o.max; last.rows += o.rows; }
    else out.push({ start: o.min, end: o.max, rows: o.rows, whole: true });
  }
  return out.map((x) => {
    const whole = x.start >= window.start && x.end <= window.end;
    return { start: whole || x.start >= window.start ? x.start : window.start, end: whole || x.end <= window.end ? x.end : window.end, rows: x.rows, whole };
  }).reverse();
}

async function archiveObjectsLive(tenantId: string, start: Date, end: Date): Promise<Array<{ min: Date; max: Date; rows: number }>> {
  const { db } = await import("./db");
  const res: any = await db.execute(sql`SELECT min_timestamp AS lo, max_timestamp AS hi, COALESCE(row_count, 0)::bigint AS n FROM log_object_references WHERE tenant_id = ${tenantId} AND max_timestamp >= ${start} AND min_timestamp <= ${end}`);
  return (res?.rows ?? res ?? []).map((r: any) => ({ min: new Date(r.lo), max: new Date(r.hi), rows: Number(r.n) }));
}

interface ArchiveShare { kept: number; held: number; files: number; bytes: number }

/**
 * Every archived event the row query matches in the window, handed to `use` a
 * page at a time — never all at once, so the size of the archive decides how
 * long this takes and not how much memory it needs.
 *
 * The window is read one stretch at a time (a page over the whole window opens
 * every object in it, each time), newest page first within a stretch, each page
 * ending where the last stopped. An event PostgreSQL still holds is dropped: it
 * was counted there. Returns null when the read cannot be trusted or did not
 * finish in time — the caller keeps its labelled answer.
 */
async function eachArchivePage(
  rowQuery: string, tenantId: string, opts: ExQLExecuteOptions | undefined, bounds: { start: Date; end: Date },
  deps: ArchiveDeps, until: number, use: (rows: any[]) => void, only?: ArchiveStretch[],
  /** Set when the read ran out of time after at least one page: everything newer than `resumeBefore` has been handed to `use`. */
  progress?: { resumeBefore?: Date },
): Promise<ArchiveShare | null> {
  const objects = only ? [] : await (deps.archiveObjects ?? archiveObjectsLive)(tenantId, bounds.start, bounds.end);
  // No object recorded for the window: one read over all of it still asks the tier itself.
  const stretches = only ?? (objects.length ? archiveStretches(objects, bounds) : [{ start: bounds.start, end: bounds.end, rows: 0, whole: false }]);
  const share: ArchiveShare = { kept: 0, held: 0, files: 0, bytes: 0 };
  let pages = 0;
  for (const stretch of stretches) {
    let end = stretch.end;
    for (;;) {
      // Out of time. With a caller that can come back, at least one page is read
      // per call, and where to resume is the end the next page would have had.
      if (Date.now() > until && !(progress && pages === 0)) { if (progress && pages > 0) progress.resumeBefore = end; return null; }
      pages++;
      const page = await deps.core(rowQuery, tenantId, 0, { ...opts, window: { start: stretch.start, end, archiveOnly: true } });
      const p: any = (page as any).plan, f: any = (page as any).fanout;
      if (!page.success) return null;
      if (!f) { if (p?.incomplete || p?.degraded) return null; break; } // no archive leg ran: nothing there for this stretch
      // A predicate the archive rows could not be evaluated against (`where createdAt
      // is null`): the page says so, and a count over it is not a count. This used
      // to be read past, and the merged answer called complete (EXSIEM-121-03).
      if (p?.refusedRows) return null;
      if (p?.degraded || (p?.perTier ?? []).some((t: any) => t.filesFailed || t.remoteFilesFailed || t.filesTruncated)) return null;
      // The reader went deeper than the page asks for (a filter it cannot apply
      // makes it read at least COLD_RESIDUAL_READ_DEPTH rows): the page then holds
      // only the newest of what matched, and the rest of that read would be skipped.
      if (Number(f.coldRead ?? 0) > ARCHIVE_PAGE) return null;
      share.files += Number(f.coldFilesScanned ?? 0); share.bytes += Number(f.coldBytesRead ?? 0);
      const full = !!f.coldTruncated || Number(f.coldRead ?? 0) >= ARCHIVE_PAGE;
      let rows: any[] = page.rows;
      let cut = NaN;
      if (full) {
        cut = f.coldOldest ? new Date(f.coldOldest).getTime() : NaN;
        if (!Number.isFinite(cut) || cut >= end.getTime()) return null; // one instant holds more than a page
        // Rows AT the cut may continue past the page: leave that instant to the next one.
        rows = rows.filter((r) => new Date((r as any).timestamp).getTime() > cut);
      }
      // An event PostgreSQL still holds was counted there. Events of one instant are
      // always in one page, so a page is the widest a duplicate can be apart.
      const ids = [...new Set(rows.map((r) => r?.id).filter((v) => v != null).map(String))];
      const held = ids.length ? await (deps.residentIds ?? residentIdsLive)(tenantId, ids) : new Set<string>();
      const seen = new Set<string>();
      const only = rows.filter((r) => {
        const id = r?.id == null ? null : String(r.id);
        if (id == null) return true;
        if (held.has(id) || seen.has(id)) return false;
        seen.add(id); return true;
      });
      share.kept += only.length; share.held += held.size;
      if (only.length) use(only);
      if (!full) break;
      end = new Date(cut);
    }
  }
  return share;
}

/** Most groups PostgreSQL hands back for one aggregate (exqlExactAggregate.ts GROUP_READ_LIMIT). */
const OVER_READ = /^More than [\d,]+ groups matched/;
/** Most distinct (group, value) rows a statistic's table may hold. */
export const TABLE_MAX_ROWS = 2_000_000;

/**
 * The resident tier's histogram, whole. PostgreSQL returns at most 10,000
 * groups per aggregate; a table with more is asked for over halves of the
 * window — a histogram adds up over time as well — until every piece fits.
 */
async function residentTable(
  sub: string, tenantId: string, opts: ExQLExecuteOptions | undefined, bounds: { start: Date; end: Date },
  deps: ArchiveDeps, until: number, into: Map<string, any>, width: number,
): Promise<boolean> {
  const take = async (window: ExQLExecuteOptions["window"] | undefined, from: number, to: number): Promise<boolean> => {
    if (Date.now() > until) return false;
    const r = await deps.core(sub, tenantId, 0, window ? { ...opts, window } : opts);
    if (!r.success || r.sampled || (r as any).plan?.refusedRows) return false;
    if (!(r.warnings ?? []).some((w) => OVER_READ.test(w))) {
      if (r.rows.length && Object.keys(r.rows[0]).length !== width + 1) return false;
      mergeGroups(into, r.rows, "sum");
      return into.size <= TABLE_MAX_ROWS;
    }
    const mid = Math.floor((from + to) / 2);
    if (mid <= from) return false; // one millisecond holds more groups than a read returns
    return (await take({ start: new Date(from), end: new Date(mid), endExclusive: true }, from, mid))
      && (await take({ start: new Date(mid), end: new Date(to), endExclusive: true }, mid, to));
  };
  return take(undefined, bounds.start.getTime(), bounds.end.getTime() + 1);
}

export async function completeFromArchive(
  first: ExQLResult, query: string, tenantId: string | null, opts: ExQLExecuteOptions | undefined, deps: ArchiveDeps,
  limits: { maxMs?: number } = {},
): Promise<ExQLResult> {
  if (!tenantId || opts?.window || !isResidentOnlyAggregate(first) || deps.archiveOff()) return first;
  let pipes: any[];
  try { pipes = deps.pipes(query); } catch { return first; }
  // A grouping or statistic on the raw record would need the widest column of every archive row.
  if (/\brp\.|\brawPayload\b/.test(query)) return first;
  const range = deps.range(query);
  if (!range?.start) return first;
  const bounds = { start: range.start, end: range.end ?? new Date() };
  const t0 = Date.now(), until = t0 + (limits.maxMs ?? ARCHIVE_MAX_MS);
  const reason: string = (first as any).plan.reason;
  const complete = (done: ExQLResult, share: ArchiveShare, residentRows: number): ExQLResult => {
    const warnings = (done.warnings ?? []).filter((w) => w !== reason);
    return {
      ...done,
      warnings: warnings.length ? warnings : undefined,
      plan: {
        tiers: ["hot_warm", "cold_parquet"],
        reason: `the window reaches past the warm tier; the archive's share was read and merged (${share.kept.toLocaleString("en-US")} archived event(s)${share.held ? `, ${share.held.toLocaleString("en-US")} also still resident and counted once` : ""})`,
        perTier: [{ tier: "hot_warm", rows: residentRows }, { tier: "cold_parquet", rows: share.kept, filesScanned: share.files, bytesRead: share.bytes }],
      } as any,
    };
  };
  const page = (pre: string[]) => [...pre, "sort timestamp desc", `head ${ARCHIVE_PAGE}`].join(" | ");
  const shape = (rows: readonly any[]) => (rows.length ? Object.keys(rows[0]).join("\u0000") : null);

  try {
    // A timechart: the archive's rows go in the same buckets.
    const chart = chartPlan(query, pipes);
    if (chart) {
      const resident = await deps.core(chart.sub, tenantId, 0, opts);
      if (!resident.success || resident.rows.length >= TIMECHART_MAX_BUCKETS) return first; // the resident buckets were themselves cut
      const merged = new Map<string, any>();
      if (!addBuckets(merged, resident.rows, chart)) return first;
      const share = await eachArchivePage(page(chart.pre), tenantId, opts, bounds, deps, until, (rows) => addToChart(merged, rows, chart));
      if (!share) return first;
      const rows = finishChart(merged, chart, deps.run);
      return complete({
        ...first, rows, totalCount: rows.length, executionMs: (first.executionMs ?? 0) + (Date.now() - t0),
        columns: rows.length ? Object.keys(rows[0]) : first.columns, timechart: { buckets: rows },
      } as ExQLResult, share, resident.rows.length);
    }

    // A statistic that does not add up: its table of values does.
    const table = tablePlan(query, pipes);
    if (table) {
      const merged = new Map<string, any>();
      if (!(await residentTable(table.sub, tenantId, opts, bounds, deps, until, merged, table.width))) return first;
      const residentRows = merged.size;
      const tablePipes = deps.pipes(table.sub).slice(table.pre.length - 1, -1);
      let sample: any[] = [], mismatch = false;
      const share = await eachArchivePage(page(table.pre), tenantId, opts, bounds, deps, until, (rows) => {
        if (!sample.length) sample = rows.slice(0, 20);
        const groups = deps.run(rows, tablePipes as any);
        if (groups.length && Object.keys(groups[0]).length !== table.width + 1) mismatch = true;
        mergeGroups(merged, groups, "sum");
        if (merged.size > TABLE_MAX_ROWS) mismatch = true;
      });
      if (!share || mismatch) return first;
      // The result's column names, as the engine gives them for this query.
      const named = first.rows.length ? first.rows : sample.length ? deps.run(sample, [table.agg]) : [];
      const out = named.length ? Object.keys(named[0]) : (first.columns ?? []);
      const rows = rowsFromTable([...merged.values()], table, out);
      if (!rows) return first;
      const fake = { sub: table.sub, pre: table.pre, agg: table.agg, merge: table.fns.length > 1 ? table.fns.map(() => "sum" as const) : ("sum" as const), rank: null };
      const done = finishMerged(first, fake, pipes, new Map(rows.map((r, i) => [String(i), r])), deps, Date.now() - t0);
      return done ? complete(done, share, residentRows) : first;
    }

    const plan = slicePlan(query, pipes);
    if (!plan) return first;
    // 1. The resident share, in the form whose parts add up.
    const resident = await deps.core(plan.sub, tenantId, 0, opts);
    if (!resident.success || resident.sampled || (resident as any).plan?.refusedRows) return first;

    // 2. The archive's rows, a page at a time — plan.pre: the search, the pipes before
    //    the aggregate, and any log-column filter written after it — aggregated as they
    //    are read and merged.
    const aggPipes = deps.pipes(plan.sub).slice(plan.pre.length - 1, -1); // the aggregate's mergeable form, without the trailing head
    const merged = new Map<string, any>();
    const values = plan.avgAs ? 2 : undefined;
    mergeGroups(merged, resident.rows, plan.merge, values);
    const a = shape(resident.rows);
    let differs = false;
    const share = await eachArchivePage(page(plan.pre), tenantId, opts, bounds, deps, until, (rows) => {
      const groups = deps.run(rows, aggPipes as any);
      const b = shape(groups);
      if (a && b && a !== b) differs = true; // the two shares are not the same table
      mergeGroups(merged, groups, plan.merge, values);
    });
    if (!share || differs) return first;
    const done = finishMerged(first, plan, pipes, merged, deps, Date.now() - t0);
    // null: a filter after the aggregate could not be applied to the merged groups
    return done ? complete(done, share, resident.rows.length) : first;
  } catch {
    return first; // completing is optional; the labelled partial answer is always available
  }
}

async function residentRowsInLive(tenantId: string, start: Date, end: Date): Promise<boolean> {
  const { db } = await import("./db");
  const res: any = await db.execute(sql`SELECT 1 FROM security_logs WHERE tenant_id = ${tenantId} AND "timestamp" >= ${start} AND "timestamp" <= ${end} LIMIT 1`);
  return (res?.rows ?? res ?? []).length > 0;
}

/**
 * How many archived events a window holds, for a search with NO filter — from
 * the archive's own records where that is the answer, and by reading where it
 * is not.
 *
 * Counting by reading costs in proportion to the archive: about 65,000 events a
 * second, so a year of a busy tenant is minutes. But each archive object
 * records how many events it holds, and for a search that filters nothing,
 * that number IS its share of the total — provided the whole object lies inside
 * the window, and PostgreSQL holds no event from the same stretch of time (one
 * it still holds was counted there, and only reading can tell which). A
 * stretch that meets both is counted from its record; one that does not is
 * read, as before. Returns the stretches to read and the count of the rest.
 */
export async function countUnfilteredArchive(
  tenantId: string, bounds: { start: Date; end: Date },
  deps: Pick<ArchiveDeps, "archiveObjects"> & { residentRowsIn?: (tenantId: string, start: Date, end: Date) => Promise<boolean> },
): Promise<{ counted: number; fromRecords: number; toRead: ArchiveStretch[] }> {
  const objects = await (deps.archiveObjects ?? archiveObjectsLive)(tenantId, bounds.start, bounds.end);
  const toRead: ArchiveStretch[] = [];
  let counted = 0, fromRecords = 0;
  for (const st of archiveStretches(objects, bounds)) {
    if (st.whole && !(await (deps.residentRowsIn ?? residentRowsInLive)(tenantId, st.start, st.end))) { counted += st.rows; fromRecords++; }
    else toRead.push(st);
  }
  return { counted, fromRecords, toRead };
}

/** True when a search's first segment names a window and nothing else: every event of the tenant in it matches. */
export function searchFiltersNothing(query: string): boolean {
  const first = (splitPipesSafe(query)[0] ?? "").trim();
  const rest = withoutTimeTokens(first).trim().toLowerCase();
  return rest === "" || rest === "logs";
}

/**
 * Most archived events (by the objects' own row counts) a row search's total is
 * completed over while the page waits. Past it the page comes back at once with
 * its labelled floor and `plan.totalPending`, and the screen asks again with
 * `completeTotal` — the count then runs for as long as ROW_TOTAL_PATIENT_MS.
 */
export let ROW_TOTAL_MAX_ARCHIVE_ROWS = 200_000;
/** Gates only: a page and an inline limit small enough to cross with a few thousand seeded events. */
export function __setArchiveLimitsForTests(v: { page?: number; inlineTotalRows?: number; sliceMs?: number }): void {
  if (v.page) ARCHIVE_PAGE = v.page;
  if (v.sliceMs != null) ROW_TOTAL_SLICE_MS = v.sliceMs;
  if (v.inlineTotalRows != null) ROW_TOTAL_MAX_ARCHIVE_ROWS = v.inlineTotalRows;
}
/** Longest a total that was asked for by itself may take when it is counted in one go (an unfiltered search's edge stretches). */
export const ROW_TOTAL_PATIENT_MS = 300_000;
/**
 * How long one request spends counting a filtered search's archive share before
 * it answers with how far it got. The screen asks again from there
 * (`totalCursor`), so no request is held for minutes and there is no size past
 * which the total stays a floor: the count takes as long as the archive is big.
 */
export let ROW_TOTAL_SLICE_MS = 15_000;
/** Where a count stopped: everything newer than `before` is in `counted`; `start` pins the window's far edge between requests. */
export interface TotalCursor { before: string; start: string; counted: number }
/** A cursor from a request body, or null when it is not one. */
export function readTotalCursor(v: unknown): TotalCursor | null {
  const c = v as any;
  if (!c || typeof c !== "object") return null;
  const before = new Date(c.before), start = new Date(c.start), counted = Number(c.counted);
  if (!Number.isFinite(before.getTime()) || !Number.isFinite(start.getTime()) || !Number.isInteger(counted) || counted < 0 || start > before) return null;
  return { before: before.toISOString(), start: start.toISOString(), counted };
}
/** Pipes that shape or cut the page without changing how many events match. */
const PAGE_ONLY = new Set(["sort", "head", "tail", "limit", "table", "fields"]);

async function archiveRowsInWindowLive(tenantId: string, start: Date, end: Date): Promise<number> {
  const { db } = await import("./db");
  const res: any = await db.execute(sql`SELECT COALESCE(sum(row_count), 0)::bigint AS n FROM log_object_references WHERE tenant_id = ${tenantId} AND max_timestamp >= ${start} AND min_timestamp <= ${end}`);
  return Number((res?.rows?.[0] ?? res?.[0])?.n ?? 0);
}

/**
 * The total of a row search whose page was filled before the archive was read.
 *
 * `logs <five years> | head 5` shows the newest five events — all resident — and
 * never opens the archive, so its total counted resident events only: 300 where
 * 1,500 matched, labelled a lower bound. The page was right; the number was not
 * the answer to "how many".
 *
 * The total is a count, and a count is completed across tiers above. So the
 * same filters are counted once more as `… | stats count`, and that number
 * replaces the floor. Bounded, because this runs on an interactive search:
 *
 *   - when no archive object covers the window, the resident total already is
 *     the total — nothing is read;
 *   - when the objects covering it hold more than ROW_TOTAL_MAX_ARCHIVE_ROWS
 *     events, the page is not held up: the floor stands and `plan.totalPending`
 *     says it can be completed. The screen asks again with `completeTotal`,
 *     and that request counts the archive for up to ROW_TOTAL_PATIENT_MS;
 *   - when the count comes back incomplete, the labelled floor stands.
 */
export async function completeRowTotal(
  first: ExQLResult, query: string, tenantId: string | null, opts: ExQLExecuteOptions | undefined,
  deps: ArchiveDeps & { archiveRowsInWindow?: (tenantId: string, start: Date, end: Date) => Promise<number> },
): Promise<ExQLResult> {
  const plan: any = (first as any).plan;
  if (!tenantId || opts?.window || !first.success || !plan || plan.totalCountIsLowerBound !== true || plan.incomplete || deps.archiveOff()) return first;
  if (!Array.isArray(plan.tiers) || /EXQL_CH_TOTAL_CAP/.test(String(plan.reason))) return first; // a count that stopped at its cap is a floor of its own
  // Two floors are completed: the page PostgreSQL filled before the archive was
  // opened, and the page the ARCHIVE filled — a window with nothing resident in
  // it, whose total was the size of the page ("at least 5" for `head 5`).
  const residentFilled = plan.tiers.join() === "hot_warm" && /filled the page/.test(String(plan.reason));
  const archiveFilled = plan.tiers.includes("cold_parquet") && !plan.degraded && /the cold read filled its row limit/.test(String(plan.reason));
  if (!residentFilled && !archiveFilled) return first;
  try {
    const pipes = deps.pipes(query);
    let keep = 0;
    while (keep < pipes.length && ROW_LOCAL.has(pipes[keep].type)) keep++;
    if (pipes.slice(keep).some((p) => !PAGE_ONLY.has(p.type))) return first;
    const range = deps.range(query);
    if (!range?.start) return first;
    const end = range.end ?? new Date();
    const inArchive = await (deps.archiveRowsInWindow ?? archiveRowsInWindowLive)(tenantId, range.start, end);
    const exact = (total: number, reason: string, tiers: string[]): ExQLResult => {
      const { totalCountIsLowerBound: _floor, ...rest } = plan;
      return { ...first, totalCount: total, plan: { ...rest, tiers, reason } as any };
    };
    // The archive answered, yet no archive object is on record for the window: what
    // it returned cannot be counted from here, and the labelled floor stands.
    if (inArchive === 0 && !residentFilled) return first;
    if (inArchive === 0) return exact(first.totalCount ?? 0, "the window reaches past the warm tier, and no archive object covers it — the resident total is the total", ["hot_warm"]);
    const patient = opts?.completeTotal === true;
    const countQuery = [...splitPipesSafe(query).slice(0, keep + 1), "stats count"].map((x) => x.trim()).join(" | ");
    // A search that filters nothing: most of the archive's share is on record, and is not read at all.
    if (keep === 0 && searchFiltersNothing(query)) {
      const bounds = { start: range.start, end };
      const u = await countUnfilteredArchive(tenantId, bounds, deps);
      const reading = u.toRead.reduce((n, st) => n + st.rows, 0);
      if (reading <= ROW_TOTAL_MAX_ARCHIVE_ROWS || patient) {
        let read = 0;
        const share = u.toRead.length
          ? await eachArchivePage([splitPipesSafe(query)[0].trim(), "sort timestamp desc", `head ${ARCHIVE_PAGE}`].join(" | "), tenantId, opts, bounds, deps, Date.now() + (patient ? ROW_TOTAL_PATIENT_MS : ARCHIVE_MAX_MS), (rows) => { read += rows.length; }, u.toRead)
          : { kept: 0, held: 0, files: 0, bytes: 0 };
        // The resident share: the page's own total when PostgreSQL filled it; counted when the archive did.
        const resident = residentFilled ? (first.totalCount ?? 0) : Number(((await deps.core(countQuery, tenantId, 0, opts)).rows?.[0] as any)?.count);
        if (share && Number.isFinite(resident)) return exact(resident + u.counted + read,
          `the page was filled before every tier was read; the total counts the archive as well — ${u.fromRecords} stretch(es) from the archive's own records, ${u.toRead.length} read`, ["hot_warm", "cold_parquet"]);
      } else return { ...first, plan: { ...plan, totalPending: true } as any };
    }
    // Too many to count while the page waits: the floor stands, marked as one that can be completed.
    if (inArchive > ROW_TOTAL_MAX_ARCHIVE_ROWS && !patient) return { ...first, plan: { ...plan, totalPending: true } as any };
    if (patient) {
      // Asked for by itself: counted a slice at a time, each request picking up where the last stopped.
      const cursor = readTotalCursor(opts?.totalCursor);
      const bounds = { start: cursor ? new Date(cursor.start) : range.start, end: cursor ? new Date(cursor.before) : end };
      const rowQuery = [...splitPipesSafe(query).slice(0, keep + 1).map((x) => x.trim()), "sort timestamp desc", `head ${ARCHIVE_PAGE}`].join(" | ");
      const progress: { resumeBefore?: Date } = {};
      let read = 0;
      const share = await eachArchivePage(rowQuery, tenantId, opts, bounds, deps, Date.now() + ROW_TOTAL_SLICE_MS, (rows) => { read += rows.length; }, undefined, progress);
      const sofar = (cursor?.counted ?? 0) + read;
      if (!share) {
        if (!progress.resumeBefore) return first;   // a failed or unreadable archive object: the labelled floor stands
        return { ...first, plan: { ...plan, totalPending: true, totalProgress: { before: progress.resumeBefore.toISOString(), start: bounds.start.toISOString(), counted: sofar } satisfies TotalCursor } as any };
      }
      const resident = Number(((await deps.core(countQuery, tenantId, 0, opts)).rows?.[0] as any)?.count);
      if (!Number.isFinite(resident)) return first;
      return exact(resident + sofar, "the page was filled before every tier was read; the total was counted across the archive as well", ["hot_warm", "cold_parquet"]);
    }
    const counted = await completeFromArchive(await deps.core(countQuery, tenantId, 0, opts), countQuery, tenantId, opts, deps);
    const cp: any = (counted as any).plan;
    const n = Number((counted.rows?.[0] as any)?.count);
    if (!counted.success || cp?.incomplete || !Array.isArray(cp?.tiers) || !cp.tiers.includes("cold_parquet") || !Number.isFinite(n) || n < (first.totalCount ?? 0)) return first;
    return exact(n, "the page was filled before every tier was read; the total was counted across the archive as well", ["hot_warm", "cold_parquet"]);
  } catch {
    return first;
  }
}


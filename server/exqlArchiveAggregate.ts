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
 * It completes an answer or leaves it alone. Anything that would make the merge
 * a guess keeps the original result and its "incomplete" notice: a query whose
 * parts do not add up (distinct counts, percentiles, timecharts), a failed or
 * partly read archive object, more than ARCHIVE_MAX_ROWS archive rows, more than
 * ARCHIVE_MAX_MS of work, one instant holding more rows than a page, a grouping
 * on the raw record, or the two shares coming back in different shapes.
 *
 * tests/an-aggregate-counts-the-archive.test.ts
 */
import { sql } from "drizzle-orm";
import type { ExQLResult } from "./exqlEngine";
import type { ExQLExecuteOptions } from "./exqlCountBudget";
import { slicePlan, mergeGroups, finishMerged, ROW_LOCAL, type SliceDeps } from "./exqlSlicedAggregate";
import { splitPipesSafe } from "./exqlTextHelpers";

/** Archive rows asked for per page — the row path's own ceiling. */
export const ARCHIVE_PAGE = 10_000;
/** Most archive rows an aggregate will read. Past this the partial answer stands. */
export const ARCHIVE_MAX_ROWS = 1_000_000;
/** Longest the archive share may take. */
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

export async function completeFromArchive(
  first: ExQLResult, query: string, tenantId: string | null, opts: ExQLExecuteOptions | undefined, deps: ArchiveDeps,
): Promise<ExQLResult> {
  if (!tenantId || opts?.window || !isResidentOnlyAggregate(first) || deps.archiveOff()) return first;
  let pipes: any[];
  try { pipes = deps.pipes(query); } catch { return first; }
  const plan = slicePlan(query, pipes);
  if (!plan) return first;
  // A grouping or statistic on the raw record would need the widest column of every archive row.
  if (/\brp\.|\brawPayload\b/.test(query)) return first;
  const at = pipes.findIndex((p) => p === plan.agg);
  if (at < 0) return first;

  const t0 = Date.now();
  try {
    // 1. The resident share, in the form whose parts add up.
    const resident = await deps.core(plan.sub, tenantId, 0, opts);
    if (!resident.success || resident.sampled || (resident as any).plan?.refusedRows) return first;
    const range = deps.range(query);
    if (!range?.start) return first;
    const bounds = { start: range.start, end: range.end ?? new Date() };

    // 2. The archive's rows, a page at a time.
    // plan.pre: the search, the pipes before the aggregate, and any log-column filter written after it.
    const rowQuery = [...plan.pre, "sort timestamp desc", `head ${ARCHIVE_PAGE}`].join(" | ");
    const aggPipes = deps.pipes(plan.sub).slice(plan.pre.length - 1, -1); // the aggregate's mergeable form, without the trailing head
    const archiveRows: any[] = [];
    let end = bounds.end, read = 0, files = 0, bytes = 0;
    for (;;) {
      if (Date.now() - t0 > ARCHIVE_MAX_MS || read > ARCHIVE_MAX_ROWS) return first;
      const page = await deps.core(rowQuery, tenantId, 0, { ...opts, window: { start: bounds.start, end, archiveOnly: true } });
      const p: any = (page as any).plan, f: any = (page as any).fanout;
      if (!page.success) return first;
      if (!f) { if (p?.incomplete || p?.degraded) return first; break; } // no archive leg ran: nothing there for this window
      // A predicate the archive rows could not be evaluated against (`where createdAt
      // is null`): the page says so, and a count over it is not a count. This used
      // to be read past, and the merged answer called complete (EXSIEM-121-03).
      if (p?.refusedRows) return first;
      if (p?.degraded || (p?.perTier ?? []).some((t: any) => t.filesFailed || t.remoteFilesFailed || t.filesTruncated)) return first;
      read += Number(f.coldRead ?? 0); files += Number(f.coldFilesScanned ?? 0); bytes += Number(f.coldBytesRead ?? 0);
      const full = !!f.coldTruncated || Number(f.coldRead ?? 0) >= ARCHIVE_PAGE;
      if (!full) { archiveRows.push(...page.rows); break; }
      const cut = f.coldOldest ? new Date(f.coldOldest).getTime() : NaN;
      if (!Number.isFinite(cut) || cut >= end.getTime()) return first; // one instant holds more than a page
      // Rows AT the cut may continue past the page: leave that instant to the next one.
      for (const r of page.rows) if (new Date((r as any).timestamp).getTime() > cut) archiveRows.push(r);
      end = new Date(cut);
    }

    // 3. An event PostgreSQL still holds was counted there.
    const ids = [...new Set(archiveRows.map((r) => r?.id).filter((v) => v != null).map(String))];
    const held = ids.length ? await (deps.residentIds ?? residentIdsLive)(tenantId, ids) : new Set<string>();
    const seen = new Set<string>();
    const onlyArchive = archiveRows.filter((r) => {
      const id = r?.id == null ? null : String(r.id);
      if (id == null) return true;
      if (held.has(id) || seen.has(id)) return false;
      seen.add(id); return true;
    });

    // 4. Aggregate the archive's share and merge.
    const archiveGroups = onlyArchive.length ? deps.run(onlyArchive, aggPipes as any) : [];
    const shape = (rows: any[]) => (rows.length ? Object.keys(rows[0]).join("\u0000") : null);
    const a = shape(resident.rows), b = shape(archiveGroups);
    if (a && b && a !== b) return first; // the two shares are not the same table
    const merged = new Map<string, any>();
    const values = plan.avgAs ? 2 : undefined;
    mergeGroups(merged, resident.rows, plan.merge, values);
    mergeGroups(merged, archiveGroups, plan.merge, values);
    const done = finishMerged(first, plan, pipes, merged, deps, Date.now() - t0);
    if (!done) return first; // a filter after the aggregate could not be applied to the merged groups

    const reason: string = (first as any).plan.reason;
    const warnings = (done.warnings ?? []).filter((w) => w !== reason);
    return {
      ...done,
      warnings: warnings.length ? warnings : undefined,
      plan: {
        tiers: ["hot_warm", "cold_parquet"],
        reason: `the window reaches past the warm tier; the archive's share was read and merged (${onlyArchive.length.toLocaleString("en-US")} archived event(s)${held.size ? `, ${held.size.toLocaleString("en-US")} also still resident and counted once` : ""})`,
        perTier: [{ tier: "hot_warm", rows: resident.rows.length }, { tier: "cold_parquet", rows: onlyArchive.length, filesScanned: files, bytesRead: bytes }],
      } as any,
    };
  } catch {
    return first; // completing is optional; the labelled partial answer is always available
  }
}

/** Most archived events (by the objects' own row counts) a row search's total will be completed over. */
export const ROW_TOTAL_MAX_ARCHIVE_ROWS = 200_000;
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
 *     events, or the count comes back incomplete, the labelled floor stands.
 */
export async function completeRowTotal(
  first: ExQLResult, query: string, tenantId: string | null, opts: ExQLExecuteOptions | undefined,
  deps: ArchiveDeps & { archiveRowsInWindow?: (tenantId: string, start: Date, end: Date) => Promise<number> },
): Promise<ExQLResult> {
  const plan: any = (first as any).plan;
  if (!tenantId || opts?.window || !first.success || !plan || plan.totalCountIsLowerBound !== true || plan.incomplete || deps.archiveOff()) return first;
  if (!Array.isArray(plan.tiers) || plan.tiers.join() !== "hot_warm" || !/filled the page/.test(String(plan.reason)) || /EXQL_CH_TOTAL_CAP/.test(String(plan.reason))) return first; // a count that stopped at its cap is a floor of its own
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
    if (inArchive === 0) return exact(first.totalCount ?? 0, "the window reaches past the warm tier, and no archive object covers it — the resident total is the total", ["hot_warm"]);
    if (inArchive > ROW_TOTAL_MAX_ARCHIVE_ROWS) return first;
    const countQuery = [...splitPipesSafe(query).slice(0, keep + 1), "stats count"].map((x) => x.trim()).join(" | ");
    const counted = await completeFromArchive(await deps.core(countQuery, tenantId, 0, opts), countQuery, tenantId, opts, deps);
    const cp: any = (counted as any).plan;
    const n = Number((counted.rows?.[0] as any)?.count);
    if (!counted.success || cp?.incomplete || !Array.isArray(cp?.tiers) || !cp.tiers.includes("cold_parquet") || !Number.isFinite(n) || n < (first.totalCount ?? 0)) return first;
    return exact(n, "the hot/warm tier filled the page; the total was counted across the archive as well", ["hot_warm", "cold_parquet"]);
  } catch {
    return first;
  }
}


/**
 * Log Management reads the cold tier too.
 *
 * A log older than the warm window (37 days by default: 7 hot, 30 warm) is exported to a
 * compressed object and DELETED from PostgreSQL (server/storageTieringEngine.ts).
 * Log Management asked PostgreSQL and nothing else, so on any server more than
 * a week old "the last 30 days" showed the last seven — and once senders had
 * been quiet for a week, nothing at all. The logs were there; the page could
 * not see them. (The query language already read the cold tier; this page
 * never did.) Found on the owner's own instance.
 *
 * PostgreSQL holds the newest rows and the cold tier the older ones, so a page
 * is PostgreSQL's rows first, then cold rows once PostgreSQL's run out:
 *
 *   coldPlan        which slice of the cold rows a page needs, if any
 *   coldRowMatches  the page's filters, applied to a cold row exactly as the
 *                   SQL applies them to a PostgreSQL row
 *   withColdTier    fetch, filter, order and splice them in
 *
 * KNOWN LIMIT. "PostgreSQL first, then cold" is newest-first only because
 * PostgreSQL's rows are the newer ones. The exception is a row kept in
 * PostgreSQL past its window because it is evidence of an open offense: it is
 * listed with PostgreSQL's rows, ahead of archive rows that are newer than it.
 * Every row is still shown exactly once.
 *
 * A cold read that could not read everything — an object missing or corrupt, a
 * cap reached — says so in the response; the page shows it. It is never
 * returned as if it were the whole answer.
 */
import { findLogType, categoryHasWord } from "@shared/logTypes";
import type { ColdSearchInput, ColdSearchResult } from "./coldTierQuery";

/** The deepest a page may reach into the cold tier: rows read and ordered in memory for one request. */
export const COLD_PAGE_MAX_ROWS = 10_000;
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;

export interface ManagementFilters {
  tenantId: string;
  level?: string;
  search?: string;
  startDate?: Date;
  endDate?: Date;
  component?: string;
  userFilter?: string;
  sourceIp?: string;
  storageTier?: string;
  logType?: string;
}

/**
 * Which cold rows does this page need?
 *   null            none: PostgreSQL filled the page, or the tier filter excludes cold
 *   { skip, need }  `need` rows after skipping `skip` (the cold rows earlier pages showed)
 *   { tooDeep }     the page starts further into the cold tier than is read for one request
 */
export function coldPlan(a: { page: number; limit: number; pgTotal: number; pgRowsOnPage: number; storageTier?: string }): null | { skip: number; need: number } | { tooDeep: true } {
  if (a.storageTier && a.storageTier !== "cold" && a.storageTier !== "all") return null;
  const need = a.limit - a.pgRowsOnPage;
  if (need <= 0) return null;
  const skip = Math.max(0, (a.page - 1) * a.limit - a.pgTotal);
  if (skip + need > COLD_PAGE_MAX_ROWS) return { tooDeep: true };
  return { skip, need };
}

const has = (hay: unknown, needle: string) => typeof hay === "string" && hay.toLowerCase().includes(needle.toLowerCase());

/** The page's filters on one cold row — the same conditions storage.getSecurityLogsPaginated puts in SQL. */
export function coldRowMatches(r: any, f: ManagementFilters): boolean {
  const ts = r.timestamp instanceof Date ? r.timestamp.getTime() : Date.parse(r.timestamp);
  if (f.startDate && !(ts >= f.startDate.getTime())) return false;
  if (f.endDate && !(ts <= f.endDate.getTime())) return false;
  if (f.level && f.level !== "all" && r.level !== f.level) return false;
  const srcIp = r.source_ip ?? r.sourceIp, dstIp = r.destination_ip ?? r.destinationIp;
  if (f.sourceIp && srcIp !== f.sourceIp) return false;
  if (f.component && !has(r.source, f.component)) return false;
  if (f.userFilter && !has(r.user, f.userFilter)) return false;
  if (f.logType !== undefined && f.logType !== null && f.logType !== "" && f.logType !== "all") {
    const t = findLogType(f.logType);
    if (!t) return false;                       // an unknown tab selects nothing, as in SQL
    if (t.level && r.level !== t.level) return false;
    if (t.categoryWord && !categoryHasWord(r.category, t.categoryWord)) return false;
  }
  const raw = (f.search ?? "").trim();
  if (raw) {
    if (IPV4_RE.test(raw)) { if (srcIp !== raw && dstIp !== raw && !has(r.message, raw)) return false; }
    else if (!(has(r.message, raw) || r.source === raw || r.category === raw || r.user === raw || srcIp === raw)) return false;
  }
  return true;
}

/**
 * The cold searches that together cover the page's predicate. A text search is
 * an OR in SQL (message contains it, or a column equals it); the cold reader
 * takes one condition at a time, so each branch is its own read, pruned by the
 * per-file column statistics, and the results are merged.
 */
export function coldSearches(f: ManagementFilters, limit: number): ColdSearchInput[] {
  const base: ColdSearchInput = { tenantId: f.tenantId, startTime: f.startDate ?? null, endTime: f.endDate ?? null, limit, order: "newest" };
  const fixed: NonNullable<ColdSearchInput["filters"]> = {};
  const t = f.logType && f.logType !== "all" ? findLogType(f.logType) : undefined;
  const level = f.level && f.level !== "all" ? f.level : t?.level;
  if (level) fixed.level = level;
  if (f.sourceIp) fixed.source_ip = f.sourceIp;
  const raw = (f.search ?? "").trim();
  if (!raw) return [{ ...base, filters: fixed }];
  const out: ColdSearchInput[] = [{ ...base, filters: fixed, textContains: raw }];
  const branch = (k: "source" | "category" | "user" | "source_ip" | "destination_ip") => {
    if ((fixed as any)[k] !== undefined && (fixed as any)[k] !== raw) return;   // contradicts a fixed filter: no row can match
    out.push({ ...base, filters: { ...fixed, [k]: raw } });
  };
  if (IPV4_RE.test(raw)) { branch("source_ip"); branch("destination_ip"); }
  else { branch("source"); branch("category"); branch("user"); branch("source_ip"); }
  return out;
}

export interface ColdNote {
  searched: boolean;
  /** Cold rows on this page. */
  rows: number;
  filesScanned: number;
  filesEligible: number;
  ms: number;
  /** True when the cold tier holds more matching rows than were read: `total` is then a minimum. */
  more: boolean;
  /** Set when the cold read was incomplete, in words; null when it read everything it was asked to. */
  partial: string | null;
}

const tsOf = (r: any) => (r.timestamp instanceof Date ? r.timestamp.getTime() : Date.parse(r.timestamp)) || 0;

/** What an incomplete cold read should tell the reader, or null. */
export function coldShortfall(results: ColdSearchResult[]): string | null {
  const sum = (k: keyof ColdSearchResult) => results.reduce((n, r) => n + (Number(r[k]) || 0), 0);
  const parts: string[] = [];
  const failed = sum("filesFailed") + sum("remoteFilesFailed");
  if (failed > 0) parts.push(`${failed} archive file${failed === 1 ? "" : "s"} could not be read`);
  if (results.some((r) => (r as any).remoteTruncated)) parts.push("the limit on archive downloads for one search was reached");
  if (results.some((r) => (r as any).filesTruncated)) parts.push("more archive files matched than one search opens");
  return parts.length ? `${parts.join("; ")} — older logs may be missing from this page` : null;
}

export async function withColdTier<T extends { id?: any; timestamp?: any }>(
  f: ManagementFilters,
  pg: { logs: T[]; total: number; page: number; limit: number },
  searchCold?: (i: ColdSearchInput) => Promise<ColdSearchResult>,
): Promise<{ logs: any[]; total: number; totalPages: number; cold: ColdNote | null }> {
  const pages = (n: number) => Math.max(1, Math.ceil(n / pg.limit));
  const plan = coldPlan({ page: pg.page, limit: pg.limit, pgTotal: pg.total, pgRowsOnPage: pg.logs.length, storageTier: f.storageTier });
  if (plan === null) return { logs: pg.logs, total: pg.total, totalPages: pages(pg.total), cold: null };
  if ("tooDeep" in plan) {
    return { logs: pg.logs, total: pg.total, totalPages: pages(pg.total), cold: { searched: false, rows: 0, filesScanned: 0, filesEligible: 0, ms: 0, more: true,
      partial: `this page is more than ${COLD_PAGE_MAX_ROWS.toLocaleString("en-US")} rows into the archive — narrow the time range or add a filter to read further back` } };
  }
  const search = searchCold ?? (await import("./coldTierQuery")).searchColdTier;
  const want = plan.skip + plan.need;
  const t0 = Date.now();
  // One more than needed, so "is there more?" is known without a second read.
  const results = await Promise.all(coldSearches(f, want + 1).map((q) => search(q)));
  const onPage = new Set(pg.logs.map((r) => r.id).filter((v) => v != null));
  const seen = new Set<any>();
  const rows: any[] = [];
  for (const r of results) for (const row of r.rows as any[]) {
    if (row.id != null) { if (seen.has(row.id) || onPage.has(row.id)) continue; seen.add(row.id); }
    if (coldRowMatches(row, f)) rows.push(row);
  }
  rows.sort((a, b) => tsOf(b) - tsOf(a) || String(b.id ?? "").localeCompare(String(a.id ?? "")));
  const slice = rows.slice(plan.skip, plan.skip + plan.need);
  const more = rows.length > want;
  // Every cold row known to match counts; when there are more than were read
  // the total is a minimum and one more page is offered.
  const total = pg.total + Math.min(rows.length, want) + (more ? 1 : 0);
  return {
    logs: pg.logs.concat(slice.map((r) => ({ ...r, storageTier: "cold" })) as any[]),
    total, totalPages: pages(total),
    cold: {
      searched: true, rows: slice.length,
      filesScanned: results.reduce((n, r) => n + (r.filesScanned || 0), 0), filesEligible: Math.max(0, ...results.map((r) => r.filesEligible || 0)),
      ms: Date.now() - t0, more, partial: coldShortfall(results),
    },
  };
}

/** One row as the Log Management page receives it, from either tier. */
export function managementRow(log: any) {
  return {
    id: log.id, timestamp: log.timestamp, level: log.level || "info", message: log.message,
    service: log.source || "application", component: log.source, category: log.category,
    sourceIp: log.sourceIp ?? log.source_ip, destinationIp: log.destinationIp ?? log.destination_ip,
    tenantId: log.tenantId ?? log.tenant_id, threatScore: log.threatScore ?? log.threat_score,
    metadata: log.rawPayload, storageTier: log.storageTier ?? log.storage_tier ?? null,
  };
}

/** One row as the log export writes it, from either tier. */
export function exportRow(log: any) {
  return {
    id: log.id, timestamp: log.timestamp, level: log.level || "info", message: log.message, source: log.source,
    sourceIp: log.sourceIp ?? log.source_ip, destinationIp: log.destinationIp ?? log.destination_ip,
    threatScore: log.threatScore ?? log.threat_score, category: log.category,
  };
}

/**
 * The export, continued into the cold tier: PostgreSQL's rows, then archive
 * rows up to the export's limit. `total` is what the truncation headers are
 * built from, so an archive that holds more than was read — or that could not
 * be read completely — makes the export report itself truncated.
 */
export async function exportWithColdTier(
  f: ManagementFilters,
  pg: { logs: any[]; total: number },
  limit: number,
  searchCold?: (i: ColdSearchInput) => Promise<ColdSearchResult>,
): Promise<{ rows: ReturnType<typeof exportRow>[]; total: number; cold: ColdNote | null }> {
  const r = await withColdTier(f, { logs: pg.logs, total: pg.total, page: 1, limit }, searchCold);
  // An incomplete archive read must never look like a complete export: one
  // more than was returned is enough to set X-Export-Truncated.
  const total = r.cold?.partial ? Math.max(r.total, r.logs.length + 1) : r.total;
  return { rows: r.logs.map(exportRow), total, cold: r.cold };
}

export interface ArchiveInWindow { objects: number; logsAtMost: number; from: string | null; to: string | null }

/**
 * What the archive holds for a tenant in a time window, from the object index
 * alone — no object is opened. `logsAtMost` is an upper bound: an object is
 * counted whole when any part of it falls in the window, and no filter (the
 * page's tab, a level) is applied to it.
 *
 * The analytics cards count PostgreSQL's rows. This is what they add beside
 * that count, so a 90-day chart that is really the last 37 days says so.
 */
export async function archiveInWindow(tenantId: string, start: Date, end: Date): Promise<ArchiveInWindow> {
  const { db } = await import("./db");
  const { sql } = await import("drizzle-orm");
  const r: any = await db.execute(sql`
    SELECT count(*)::int AS objects, COALESCE(sum(row_count), 0)::float8 AS logs, min(min_timestamp) AS first, max(max_timestamp) AS last
      FROM log_object_references
     WHERE tenant_id = ${tenantId} AND max_timestamp >= ${start} AND min_timestamp <= ${end}`);
  const row = (r.rows ?? r)[0] ?? {};
  const iso = (v: any) => (v ? new Date(v).toISOString() : null);
  return { objects: Number(row.objects ?? 0), logsAtMost: Number(row.logs ?? 0), from: iso(row.first), to: iso(row.last) };
}

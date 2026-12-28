/**
 * What a long-range ExQL search re-checks on the rows its historical tiers hand
 * back, and what the query plan says about the rows and tiers it could not.
 *
 * Postgres answers the hot/warm window in SQL. ClickHouse and the cold archive
 * answer the older window with only a few predicates pushed down, and the
 * executor re-applies the rest in memory (exqlEngine's filterTierRows). Every
 * predicate that pass skips is a predicate the older window does not have: the
 * result looks filtered and is not. Every tier that fails without the plan
 * saying so is a window that looks searched and was not. Both have shipped:
 *
 *   • EXSIEM-109-009 — `| where a OR b` was never re-applied to historical
 *     rows, so the older window came back unfiltered. It is now carried in the
 *     residual list as one entry (whereOrResidual) and evaluated per row with
 *     the hot tier's OR-of-ANDs; a leg the row cannot answer is not guessed —
 *     the row is refused, counted, and the plan says so.
 *   • EXSIEM-109-010 — a cold-archive read that THREW was logged and dropped:
 *     the gap-fill plan read complete, and the cold-only plan claimed the range
 *     needed no fan-out at all. The tier is now named as degraded.
 *
 * Kept out of exqlEngine.ts on purpose — that module is at its size cap
 * (tests/module-size-ratchet.test.ts). Everything here is pure: the engine
 * passes in what it alone can evaluate.
 */
import type { ExQLResult } from "./exqlEngine";

type QueryPlan = NonNullable<ExQLResult["plan"]>;

/** The parser's filter, as far as this module reads it. */
export interface TierFilter {
  field: string;
  operator: string;
  value: any;
  /** On a `_where_or` residual: the OR of AND-groups, legs prepared as the hot tier reads them. */
  orGroups?: TierFilter[][];
}

/**
 * What the residual pass refused, by cause. Both counts are rows that MIGHT
 * have matched — which is why neither is silent (noteDocumentRefusals).
 */
export interface TierDocumentStats {
  /** Rows a document predicate refused because the row carried no document. */
  refusedNoDocument: number;
  /** Rows a `where … OR …` refused because a leg it needed is a field the row does not carry. */
  refusedUnevaluated?: number;
  /** …and those fields. */
  unevaluatedFields?: Set<string>;
  /** Rows an AND predicate refused because the row does not carry what it reads (Q01/Q02). */
  refusedAndUnevaluated?: number;
  /** …and those fields. */
  andUnevaluatedFields?: Set<string>;
}

/**
 * The residual filters that read the normalized document: `np.<path>`, the
 * labels map aside (`np.labels.*` reads the custom_fields map, see
 * filterTierRows). Every spelling of a document-backed ExNorm field — the
 * canonical name, the CIM short name, the aliases — resolves to such a path
 * (normalizeField), so this is the whole set.
 */
export function documentTierFilters<F extends TierFilter>(filters: F[]): F[] {
  return filters.filter(f => typeof f.field === "string" && f.field.startsWith("np.") && f.field.length > 3 && !f.field.startsWith("np.labels."));
}

/**
 * Shortcuts that are not `np.` paths and still read the normalized document on
 * a historical-tier row (the engine's TIER_SHORTCUT_SPANS): `hostname:` /
 * `host:` reads host.name, `process:` reads process.name.
 *
 * The document is only fetched from the archive when something asks for it, and
 * these did not count as asking. `hostname:host-2` over February 2019 therefore
 * compared the name with `source` and `message` alone and returned nothing —
 * 0 of 84 archived events — while the same shortcut over the last day, and
 * `where host.name = "host-2"` over 2019, both found them (2026-12-27).
 */
const DOCUMENT_SHORTCUTS = new Set(["_hostname", "_process"]);
export function shortcutsReadDocument(filters: ReadonlyArray<{ field?: unknown }>): boolean {
  return filters.some((f) => typeof f.field === "string" && DOCUMENT_SHORTCUTS.has(f.field));
}

/**
 * The normalized document on a historical-tier row. ClickHouse and Parquet
 * hand it back as JSON text in `normalized_payload` ('' when the row has none —
 * written before the column existed, or by a writer that produces no
 * document); legacy NDJSON rows carry the object. Anything unreadable is no
 * document.
 */
export function tierDocument(r: any): Record<string, unknown> | undefined {
  const v = r?.normalized_payload ?? r?.normalizedPayload;
  if (v == null || v === "") return undefined;
  if (typeof v === "object") return Array.isArray(v) ? undefined : v;
  if (typeof v !== "string") return undefined;
  try {
    const o = JSON.parse(v);
    return o != null && typeof o === "object" && !Array.isArray(o) ? o : undefined;
  } catch { return undefined; }
}

/**
 * Say in the plan what the residual pass could not evaluate. A row with no
 * document is REFUSED rather than passed: passing it is the over-inclusion
 * this replaces (every historical row, presented as filtered); refusing it
 * silently would hide that older rows exist which the predicate never saw. So
 * the count and the fields go in the reason, and the answer is marked
 * incomplete, since a refused row might have matched. The same holds for a
 * row refused by an OR whose deciding leg names a field the row lacks.
 */
export function noteDocumentRefusals(plan: ExQLResult["plan"] | undefined, stats: TierDocumentStats, filters: TierFilter[]): void {
  if (!plan) return;
  const rows = (n: number) => `${n} historical row${n === 1 ? "" : "s"}`;
  if (stats.refusedNoDocument > 0) {
    const fields = [...new Set(filters.map(f => f.field.slice(3)))].join(", ");
    plan.reason += `; ${rows(stats.refusedNoDocument)} carried no normalized document and could not be evaluated against ${fields} — not in the result (rows written before the document reached this tier, or by a writer that produces none)`;
    plan.incomplete = true; (plan as any).refusedRows = true; // a predicate was NOT evaluated on some rows: no count over them is exact
  }
  if ((stats.refusedAndUnevaluated ?? 0) > 0) {
    const fields = [...(stats.andUnevaluatedFields ?? [])].join(", ");
    plan.reason += `; ${rows(stats.refusedAndUnevaluated!)} could not be evaluated against ${fields} (the tier returned no value or document for it) — not in the result`;
    plan.incomplete = true; (plan as any).refusedRows = true; // a predicate was NOT evaluated on some rows: no count over them is exact
  }
  if ((stats.refusedUnevaluated ?? 0) > 0) {
    const fields = [...(stats.unevaluatedFields ?? [])].join(", ");
    plan.reason += `; ${rows(stats.refusedUnevaluated!)} matched no alternative of a \`where … OR …\` this tier can evaluate and could not be evaluated against ${fields} (not carried on historical-tier rows) — not in the result`;
    plan.incomplete = true; (plan as any).refusedRows = true; // a predicate was NOT evaluated on some rows: no count over them is exact
  }
}

// ── `where … OR …` on historical rows (EXSIEM-109-009) ──────────────────────

/** The field a `where … OR …` residual carries, so it rides the residual list without matching any column. */
export const WHERE_OR_RESIDUAL = "_where_or";

/**
 * One `| where … OR …` pipe as a residual filter. `prepareLeg` is the hot
 * tier's reading of a leg — normalized, or null for a leg its SQL leaves out
 * (IOC fields, computed fields: the pipes apply those).
 *
 * Q05: one such leg makes the whole OR the pipes' to decide — no residual
 * condition at all, as the hot SQL now pushes none. Dropping only that leg
 * (and the group it emptied) narrowed the historical rows before the computed
 * value existed: `eval m=1 | where m=1 OR port=22` kept port-22 rows only.
 */
export function whereOrResidual<F extends TierFilter>(orGroups: F[][], prepareLeg: (f: F) => F | null): F {
  const prepared = orGroups.map(g => g.map(prepareLeg));
  const groups = prepared.some(g => g.some(f => f == null)) ? [] : (prepared as F[][]).filter(g => g.length > 0);
  return { field: WHERE_OR_RESIDUAL, operator: "=", value: "", orGroups: groups } as TierFilter as F;
}

/** Every leaf predicate of a residual list — a `where … OR …` entry contributes its legs. */
export function residualLegs<F extends TierFilter>(filters: F[]): F[] {
  return filters.flatMap(f => f.field === WHERE_OR_RESIDUAL ? (f.orGroups ?? []).flat() as F[] : [f]);
}

/**
 * The OR on one row, with three outcomes: true when some group holds, false
 * when every group fails on a leg the row can answer, and null when the answer
 * hangs on a leg it cannot (`leg` returns null) — those legs' fields are added
 * to `undecided`. No group left means no condition: true.
 */
export function whereOrVerdict<F extends TierFilter>(row: any, entry: F, leg: (row: any, f: F) => boolean | null, undecided: string[]): boolean | null {
  const groups = (entry.orGroups ?? []) as F[][];
  if (groups.length === 0) return true;
  let open = false;
  for (const g of groups) {
    let groupOpen = false, failed = false;
    const missing: string[] = [];
    for (const f of g) {
      const v = leg(row, f);
      if (v === false) { failed = true; break; }
      if (v === null) { groupOpen = true; missing.push(f.field); }
    }
    if (failed) continue;
    if (!groupOpen) return true;
    open = true;
    undecided.push(...missing);
  }
  return open ? null : false;
}

/** Count one row an OR refused because it could not be decided (see noteDocumentRefusals). */
export function countUndecidedRow(stats: TierDocumentStats | undefined, row: any, fields: string[]): void {
  if (!stats) return;
  const hasDoc = row?.normalizedPayload != null && typeof row.normalizedPayload === "object";
  if (!hasDoc && fields.length > 0 && fields.every(f => f.startsWith("np.") && !f.startsWith("np.labels."))) {
    stats.refusedNoDocument++;
    return;
  }
  stats.refusedUnevaluated = (stats.refusedUnevaluated ?? 0) + 1;
  stats.unevaluatedFields ??= new Set();
  for (const f of fields) stats.unevaluatedFields.add(f);
}

/**
 * A row an AND residual could not decide — a raw-record or custom-label
 * predicate on a row the tier returned without that document, a column the
 * tier does not store. Counted so the plan says the answer is incomplete;
 * passing such a row (the old behaviour) made the filter silently not filter.
 */
export function countUnevaluatedRow(stats: TierDocumentStats | undefined, fields: string[]): void {
  if (!stats) return;
  stats.refusedAndUnevaluated = (stats.refusedAndUnevaluated ?? 0) + 1;
  stats.andUnevaluatedFields ??= new Set();
  for (const f of fields) stats.andUnevaluatedFields.add(f);
}

// ── A cold-archive read that failed or stopped short (EXSIEM-109-010) ───────

const errorText = (err: unknown): string => String((err as any)?.message ?? err).slice(0, 300);

/**
 * The cold gap-fill (the window past ClickHouse's TTL) threw. The rows already
 * merged stand; the plan names the tier, keeps the error, and is incomplete —
 * exactly what the ClickHouse failure path does for its own tier.
 */
export function noteColdTierFailure(plan: QueryPlan | undefined, err: unknown, window: string): void {
  if (!plan) return;
  plan.degraded = [...(plan.degraded ?? []), { tier: "cold_parquet", error: errorText(err) }];
  plan.incomplete = true;
  plan.reason += `; BUT the cold tier FAILED — ${window} is not in these results`;
}

/** The plan for a cold-only fan-out (ClickHouse off) whose cold read threw. */
export function coldOnlyFailurePlan(boundaryDays: number, hotRows: number, err: unknown): QueryPlan {
  return {
    tiers: ["hot_warm"],
    reason: `time range crosses the ${boundaryDays}d warm-retention boundary; ClickHouse off — BUT the Parquet cold tier FAILED; these results cover only what Postgres still retains`,
    perTier: [{ tier: "hot_warm", rows: hotRows }],
    degraded: [{ tier: "cold_parquet", error: errorText(err) }],
    incomplete: true,
  };
}

/** What a cold read reports about its own shortfalls (coldTierQuery's ColdSearchResult). */
export interface ColdReadOutcome {
  truncated?: boolean;
  filesFailed?: number;
  remoteFilesFailed?: number;
  remoteTruncated?: boolean;
  filesTruncated?: boolean;
}

/**
 * Turn a cold read's shortfalls into the plan's flags; the WARNING text for
 * the unread objects is buildColdWarnings', already on the reason. Objects that
 * failed or were capped away are rows that may be missing: incomplete. A read
 * that filled its row limit stopped before the end of the window, so the rows
 * past it are not counted and the total is a floor — and when the residual
 * pass then DROPPED rows from that read, the limit was spent on non-matches
 * and matches past it are missing from the page as well: incomplete. The cold
 * counterpart of ClickHouse's full-page floor; both used to be silent here.
 */
export function noteColdReadShortfall(plan: QueryPlan | undefined, cold: ColdReadOutcome, residualDropped: boolean): void {
  if (!plan) return;
  if ((cold.filesFailed ?? 0) > 0 || (cold.remoteFilesFailed ?? 0) > 0 || cold.remoteTruncated || cold.filesTruncated) plan.incomplete = true;
  if (!cold.truncated) return;
  plan.totalCountIsLowerBound = true;
  if (residualDropped) plan.incomplete = true;
  plan.reason += `; the cold read filled its row limit${residualDropped ? " and filters it cannot evaluate then dropped rows of it in memory — matching rows past the limit are missing" : ""} — totalCount is a LOWER BOUND, not the number of matches`;
}

// ── Aggregates and timecharts carry the same receipt (Q19) ──────────────────

/**
 * An aggregate or timechart answered by PostgreSQL alone over a range that
 * reaches past the warm boundary, or whose count is a floor, used to return
 * only a text warning and NO plan — so the structured receipt
 * (shared/searchCompleteness.ts) read "nothing to report" beside a total that
 * undercounts. The plan is now built from the same facts the warning states.
 */
export function aggregateReceipt<R extends { plan?: QueryPlan; countIsLowerBound?: boolean; warnings?: string[] }>(res: R, coverageWarning: string | null): R {
  if (res.plan) return res;
  const coverage = coverageWarning && (res.warnings ?? []).includes(coverageWarning) ? coverageWarning : null;
  if (!coverage && !res.countIsLowerBound) return res;
  return {
    ...res,
    plan: {
      tiers: ["hot_warm"],
      reason: coverage ?? "the aggregate count is a lower bound (its read budget or match cap was reached)",
      perTier: [],
      ...(coverage ? { incomplete: true } : {}),
      ...(res.countIsLowerBound ? { totalCountIsLowerBound: true } : {}),
    } as QueryPlan,
  };
}

/** The exact-match filters the cold archive's readers accept (parquetColdReader's ColdQuery.filters). */
export interface ColdPushFilters {
  level?: string; source?: string; source_ip?: string; destination_ip?: string; category?: string;
  user?: string; action?: string; protocol?: string;
}

/**
 * Every exact-match filter the cold archive can apply while it reads.
 *
 * The cold readers have accepted `user`, `action` and `protocol` all along. The
 * engine's two cold call sites each built their own filter object and neither
 * passed them — while the ClickHouse path, a screen above, did. On an install
 * without ClickHouse (the default) a search like `user:root` over more than the
 * warm window therefore read the newest page of the archive UNFILTERED and
 * dropped the non-matches in memory: measured on a 90-day replay, 14 events
 * came back of the 939 that were there, under a note that the total was "a
 * lower bound". One builder for both sites, so they cannot drift apart again.
 *
 * `eq(field)` is the engine's own reading of an `=` predicate on that field —
 * the value as the hot tier's SQL compares it, or undefined when the query has
 * no such predicate. Anything else (!=, contains, in, >) stays residual: the
 * in-memory pass still runs on every row the archive returns.
 */
export function coldPushDown(
  base: { level?: unknown; source?: unknown; source_ip?: unknown; destination_ip?: unknown; category?: unknown },
  eq: (field: string) => string | undefined,
): ColdPushFilters {
  const str = (v: unknown): string | undefined => (v == null || String(v) === "" ? undefined : String(v));
  return {
    level: str(base.level), source: str(base.source), source_ip: str(base.source_ip),
    destination_ip: str(base.destination_ip), category: str(base.category),
    user: eq("user"), action: eq("action"), protocol: eq("protocol"),
  };
}

/** Fields the cold archive's readers filter on themselves (ColdPushFilters, plus the message text push). */
const COLD_READER_FILTERS = new Set(["level", "source", "sourceIp", "destinationIp", "category", "user", "action", "protocol"]);
/** How deep an archive read goes when part of the filter can only be applied to the rows it returns. */
export const COLD_RESIDUAL_READ_DEPTH = 10_000;

/**
 * How many rows to ask the archive for.
 *
 * The archive reader applies a handful of exact-match filters while it reads;
 * every other filter — a subnet, a port, a comparison, a negation, a document
 * field — is applied afterwards to whatever rows came back. Asking for exactly
 * the page (`head 3` → 3 rows) therefore returned the newest 3 archived rows
 * of ANY kind and kept the ones that matched: `net:10.0.2.0/24 … | head 3` over
 * February 2019 returned 1 row where 167 matched (2026-12-27). The result was
 * labelled incomplete; it was also avoidably wrong.
 *
 * When any filter is left for the residual pass, the read goes
 * COLD_RESIDUAL_READ_DEPTH rows deep, so the page is filled from what survives.
 * A read that still fills that depth is reported as before.
 */
export function coldReadDepth(wanted: number, legs: ReadonlyArray<{ field?: unknown; operator?: unknown; anywhere?: unknown }>): number {
  if (wanted <= 0) return wanted;
  const readerApplies = (f: { field?: unknown; operator?: unknown; anywhere?: unknown }) =>
    (f.operator === "=" && typeof f.field === "string" && COLD_READER_FILTERS.has(f.field)) || (f.field === "message" && f.operator === "contains" && !f.anywhere);
  return legs.some((f) => !readerApplies(f)) ? Math.max(wanted, COLD_RESIDUAL_READ_DEPTH) : wanted;
}


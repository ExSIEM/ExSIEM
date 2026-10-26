/**
 * What a long-range ExQL search re-checks on the rows its historical tiers hand
 * back, and what the query plan says about the rows and tiers it could not.
 *
 * Postgres answers the hot/warm window in SQL. ClickHouse and the cold archive
 * answer the older window with only a few predicates pushed down, and the
 * executor re-applies the rest in memory (exqlEngine's filterTierRows). Every
 * tier that fails without the plan saying so is a window that looks searched
 * and was not:
 *
 *   • EXSIEM-109-010 — a cold-archive read that THREW was logged and dropped:
 *     the gap-fill plan read complete, and the cold-only plan claimed the range
 *     needed no fan-out at all. The tier is now named as degraded.
 *
 * Kept out of exqlEngine.ts on purpose — that module is at its size cap
 * (tests/module-size-ratchet.test.ts), so the document-residual helpers moved
 * here with it. Everything here is pure: the engine passes in what it alone
 * can evaluate.
 */
import type { ExQLResult } from "./exqlEngine";

type QueryPlan = NonNullable<ExQLResult["plan"]>;

/** The parser's filter, as far as this module reads it. */
export interface TierFilter {
  field: string;
  operator: string;
  value: any;
}

/** How many historical rows a document predicate refused because the row carried no document. */
export interface TierDocumentStats { refusedNoDocument: number }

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
 * Say in the plan what a document predicate could not evaluate. A row with no
 * document is REFUSED rather than passed: passing it is the over-inclusion
 * this replaces (every historical row, presented as filtered); refusing it
 * silently would hide that older rows exist which the predicate never saw. So
 * the count and the fields go in the reason, and the answer is marked
 * incomplete, since a refused row might have matched.
 */
export function noteDocumentRefusals(plan: ExQLResult["plan"] | undefined, stats: TierDocumentStats, filters: TierFilter[]): void {
  if (!plan || stats.refusedNoDocument === 0) return;
  const fields = [...new Set(filters.map(f => f.field.slice(3)))].join(", ");
  const n = stats.refusedNoDocument;
  plan.reason += `; ${n} historical row${n === 1 ? "" : "s"} carried no normalized document and could not be evaluated against ${fields} — not in the result (rows written before the document reached this tier, or by a writer that produces none)`;
  plan.incomplete = true;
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

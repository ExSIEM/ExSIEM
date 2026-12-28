/**
 * How a search counts its matches: exactly, or up to a budget.
 *
 * Moved out of server/exqlEngine.ts whole (module-size ratchet); the engine
 * imports and re-exports both names, so callers are unchanged.
 */

// Bounded counts on the ClickHouse tier (docs/CLICKHOUSE.md roadmap item 1).
//
// EXQL_CH_COUNT_MAX_ROWS — rows a count's scan may read before it stops and
// reports a lower bound (SETTINGS max_rows_to_read + read_overflow_mode =
// 'break'). 0 = exact counts everywhere (the pre-roadmap behaviour: an
// unbounded scan of the whole filtered range on every search).
// EXQL_CH_TOTAL_CAP — matches after which a search's total reads "N+"
// ("at least 100,000 results"). A pager needs "more pages exist", not a ledger.
//
// Both apply to INTERACTIVE queries. A caller that is load-bearing on
// exactness — an export, a report — passes { exactCounts: true } to
// executeExQL and gets the unbounded scan it needs.
const EXQL_CH_COUNT_MAX_ROWS = Math.max(0, parseInt(process.env.EXQL_CH_COUNT_MAX_ROWS ?? "10000000", 10) || 0);
const EXQL_CH_TOTAL_CAP = Math.max(1, parseInt(process.env.EXQL_CH_TOTAL_CAP ?? "100000", 10) || 100000);

/** Execution options a caller may pass to executeExQL. */
export interface ExQLExecuteOptions {
  /**
   * Compute exact counts on the ClickHouse tier (unbounded scans). Default
   * false: interactive searches get bounded counts labelled as lower bounds.
   * Exports and reports set this — a "10,000+" in a compliance report is not
   * a number anyone can sign.
   */
  exactCounts?: boolean;
  /**
   * Bound the HOT tier's row count too (PostgreSQL), at the same match cap the
   * historical tier uses (EXQL_CH_TOTAL_CAP). Default false — the count is
   * exact, as it always was.
   *
   * An exact `count(*)` reads every matching row, so it costs in proportion to
   * what the query matches: about 100 ms for 720,000 matching rows, and so
   * seconds for a broad search on a large tenant, to print a number nobody
   * pages to. Bounded, it stops at the cap: 15–27 ms on the same table,
   * whatever the size (2026-11-15). The plan then says the total is a lower
   * bound and the screens print "at least N".
   *
   * Only the interactive search routes ask for this, because only they carry
   * the plan to a screen that says "at least". Scheduled searches, hunts and
   * the agent read `totalCount` as a number — a saved search alerts when it
   * reaches a threshold — so they keep the exact count. Ignored when
   * `exactCounts` is set.
   */
  boundedHotCount?: boolean;
  /**
   * Count a row search's total across the archive however many events it
   * holds (exqlArchiveAggregate.ts completeRowTotal). Without it a total over
   * more than ROW_TOTAL_MAX_ARCHIVE_ROWS archived events comes back as a
   * labelled floor with `plan.totalPending`, so the page is not held up; the
   * search screen then asks once more with this set.
   */
  completeTotal?: boolean;
  /** With `completeTotal`: where the previous request's count stopped (exqlArchiveAggregate.ts TotalCursor). Unchecked input — read with readTotalCursor. */
  totalCursor?: unknown;
  /**
   * Run over this window instead of the one the query text names. Used by the
   * sliced aggregate (exqlSlicedAggregate.ts), which runs one query over
   * consecutive pieces of its window; `endExclusive` makes the pieces
   * half-open, so a row on a boundary is in exactly one of them. With `fit`, a
   * window holding more rows than the pool is answered for its newest part
   * only — every row after `sampled.cut` — instead of for a sample of it.
   */
  /**
   * `archiveOnly`: read no resident rows at all — the answer is the archive's
   * rows for the window, with their normalized documents, and `fanout` reports
   * how many rows the archive read returned, whether it filled its limit, and
   * the oldest instant it reached (server/exqlArchiveAggregate.ts).
   */
  window?: { start: Date; end: Date; endExclusive?: boolean; fit?: boolean; archiveOnly?: boolean };
}

/** Result fields that say how much of the match set an in-memory aggregate read. */
export interface ExQLSampleInfo {
  /**
   * Present when an aggregate was worked out in memory over fewer rows than
   * matched: the figures are for the newest `read` of `matched` rows.
   */
  sampled?: { read: number; matched: number; start?: Date; end?: Date; cut?: Date };
}

/** The count budget for this execution, or null when exact counts are wanted. */
export function exqlCountBudget(opts?: ExQLExecuteOptions): { maxRowsToRead: number; matchCap: number } | null {
  if (opts?.exactCounts || EXQL_CH_COUNT_MAX_ROWS <= 0) return null;
  return { maxRowsToRead: EXQL_CH_COUNT_MAX_ROWS, matchCap: EXQL_CH_TOTAL_CAP };
}

/**
 * The multi-tier receipt beside a search count.
 *
 * A long-range search is answered by Postgres, ClickHouse and the cold archive,
 * and the engine knows when that answer is short of the whole: a tier failed
 * or could not be asked, a read stopped at its row limit, rows could not be
 * evaluated. Log Search dropped that knowledge and printed a plain "Total
 * Logs" (EXSIEM-109-011) — a 95-day search that ClickHouse never answered
 * looked exactly like a complete one. This renders the receipt the search API
 * now returns (shared/searchCompleteness.ts), the same way on Log Search and
 * on the ExQL Explorer:
 *
 *   · partial — amber, with the tiers that did not answer named, and on a
 *     sweep the tenants the time budget never reached;
 *   · a count that is a floor — "at least", never a bare number;
 *   · complete across several tiers — one quiet line saying which answered.
 *
 * A hot-only answer that is complete renders nothing: there is nothing to say.
 */
import { AlertTriangle, Layers } from "lucide-react";
import { tierLabel, type SearchCompleteness } from "@shared/searchCompleteness";

export function SearchCompletenessReceipt({ completeness, className = "" }: { completeness?: SearchCompleteness | null; className?: string }) {
  if (!completeness) return null;
  const { partial, totalIsLowerBound, degraded, tiers, reason, notSearched } = completeness;
  if (!partial && !totalIsLowerBound) {
    if (tiers.length < 2) return null;
    return (
      <p className={`flex items-center gap-1.5 text-xs text-muted-foreground ${className}`} data-testid="search-completeness" data-state="complete" title={reason}>
        <Layers className="h-3 w-3" aria-hidden />
        Searched {tiers.map(tierLabel).join(" + ")}
      </p>
    );
  }
  return (
    <div
      role="status"
      className={`flex items-start gap-2 rounded border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm text-amber-800 dark:text-amber-300 ${className}`}
      data-testid="search-completeness"
      data-state={partial ? "partial" : "lower-bound"}
      title={reason}
    >
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
      <div className="space-y-0.5">
        <p className="font-medium">
          {partial ? "Partial result — do not read this as everything in the time range." : "The total is a lower bound."}
        </p>
        {degraded.length > 0 && (
          <p data-testid="search-completeness-degraded" title={degraded.map((d) => `${tierLabel(d.tier)}: ${d.error}`).join("\n")}>
            Not answered: {degraded.map((d) => tierLabel(d.tier)).join(", ")}.
          </p>
        )}
        {notSearched && notSearched.length > 0 && (
          <p data-testid="search-completeness-not-searched" title={notSearched.map((t) => t.tenantName).join("\n")}>
            Not searched: {notSearched.length} tenant{notSearched.length === 1 ? "" : "s"} — {notSearched[0].reason}.
          </p>
        )}
        {totalIsLowerBound && <p>The count is at least this many, not the number of matches.</p>}
        <p className="text-xs opacity-80">{reason}</p>
      </div>
    </div>
  );
}

/** A count as the receipt says it may be read: "at least N" when it is a floor. */
export function countWithBound(n: number, completeness: SearchCompleteness | null | undefined, format: (n: number) => string = String): string {
  return `${completeness?.totalIsLowerBound ? "at least " : ""}${format(n)}`;
}

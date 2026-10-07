/**
 * What the search found, before the two hundred rows.
 *
 * WHY. The answer a search handed back opened with a row count — "Found 12 log
 * entries. 12 error-level events detected." — and then two hundred cards. The
 * shape of the evidence (one account, one address, four minutes) was in the
 * rows and nowhere else, so an analyst tallied it by scrolling. This puts it at
 * the top, and makes every value a filter: clicking `svc_backup` narrows the
 * search to that account instead of asking the analyst to retype it.
 *
 * TWO HONESTY RULES, both visible rather than buried:
 *   · When the result set is larger than the page these counts were read from,
 *     the header SAYS SO. A top talker drawn from the first 200 of 40,000 is a
 *     sample, and presenting it as the whole picture is how a panel lies.
 *   · A facet with nothing behind it is not rendered at all — the server omits
 *     it rather than sending an empty row, because a projection that stripped
 *     `user` means unknown, not none.
 *
 * #StumpIndustriesLLC;)
 */
import { Filter, Clock, Layers } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { formatDateTime } from "@/lib/clock";
import { Badge } from "@/components/ui/badge";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";

export interface FacetValue { value: string; count: number }
export interface SearchFacet { key: string; label: string; values: FacetValue[]; distinct: number }
export interface SearchFacetsData {
  basedOn: number;
  partial: boolean;
  totalCount: number | null;
  timeSpan: { from: string; to: string } | null;
  facets: SearchFacet[];
}

/** The ExQL field each facet narrows on, so a click writes a real filter. */
const FIELD_FOR: Record<string, string> = {
  user: "user",
  sourceIp: "src",
  destinationIp: "dst",
  hostname: "host",
  action: "action",
  category: "category",
  source: "source",
  level: "level",
};

const KIND_CLASS: Record<string, string> = {
  user: "border-teal-500/40 text-teal-700 dark:text-teal-300",
  sourceIp: "border-blue-500/40 text-blue-700 dark:text-blue-300",
  destinationIp: "border-indigo-500/40 text-indigo-700 dark:text-indigo-300",
  hostname: "border-amber-500/40 text-amber-700 dark:text-amber-300",
  action: "border-purple-500/40 text-purple-700 dark:text-purple-300",
};

// A timestamp facet value that does not parse is shown as the server sent it.
const fmt = (iso: string) => formatDateTime(iso, { placeholder: iso });

export function SearchFacetsPanel({
  data,
  onRefine,
  className,
}: {
  data: SearchFacetsData | null | undefined;
  /** Called with an ExQL fragment like `src = "192.0.2.45"` to narrow the search. */
  onRefine?: (fragment: string, label: string) => void;
  className?: string;
}) {
  if (!data || data.facets.length === 0) return null;

  const span = data.timeSpan;
  const minutes = span
    ? Math.round((new Date(span.to).getTime() - new Date(span.from).getTime()) / 60000)
    : null;

  return (
    <Card className={className} data-testid="panel-search-facets">
      <CardHeader className="pb-2">
        <CardTitle className="text-base flex flex-wrap items-center gap-2">
          <Layers className="h-4 w-4 text-blue-500" />
          What matched
          {/* The sample caveat, in the header where it cannot be missed. */}
          <span className="text-xs font-normal text-muted-foreground" data-testid="text-facet-basis">
            {data.partial
              ? `counted from the ${data.basedOn} rows returned of ${data.totalCount ?? "?"} — a sample, not the whole result`
              : `counted from all ${data.basedOn} matching rows`}
          </span>
        </CardTitle>
        {span && (
          <p className="text-xs text-muted-foreground flex items-center gap-1" data-testid="text-facet-span">
            <Clock className="h-3 w-3" />
            {minutes !== null && minutes <= 0
              ? `All within the same minute — ${fmt(span.from)}`
              : `${fmt(span.from)} → ${fmt(span.to)}${minutes !== null ? ` (${minutes < 120 ? `${minutes} min` : `${Math.round(minutes / 60)} h`})` : ""}`}
          </p>
        )}
      </CardHeader>
      <CardContent className="space-y-2">
        {data.facets.map((f) => (
          <div key={f.key} className="flex flex-wrap items-baseline gap-1.5">
            <span className="text-xs font-medium text-muted-foreground w-28 shrink-0">
              {f.label}
              {f.distinct > f.values.length && (
                <span className="ml-1 opacity-70">({f.distinct} distinct)</span>
              )}
            </span>
            {f.values.map((v) => {
              const field = FIELD_FOR[f.key];
              const fragment = field ? `${field} = "${v.value}"` : "";
              const clickable = Boolean(onRefine && fragment);
              return (
                <Tooltip key={v.value}>
                  <TooltipTrigger asChild>
                    <button
                      type="button"
                      disabled={!clickable}
                      data-testid={`facet-${f.key}`}
                      aria-label={clickable ? `Narrow the search to ${f.label} ${v.value}` : `${v.value}, ${v.count} events`}
                      onClick={() => clickable && onRefine!(fragment, `${f.label}: ${v.value}`)}
                      className={cn(
                        "inline-flex items-center gap-1 rounded border bg-background px-1.5 py-0.5",
                        "font-mono text-xs transition-colors",
                        clickable && "hover:bg-muted cursor-pointer",
                        KIND_CLASS[f.key] ?? "border-border text-foreground/80",
                      )}
                    >
                      {clickable && <Filter className="h-2.5 w-2.5 opacity-50" />}
                      {v.value}
                      <Badge variant="secondary" className="ml-0.5 px-1 py-0 text-[10px] font-sans">
                        {v.count}
                      </Badge>
                    </button>
                  </TooltipTrigger>
                  <TooltipContent>
                    {clickable
                      ? `Narrow to ${fragment} — ${v.count} of the ${data.basedOn} rows read`
                      : `${v.count} of the ${data.basedOn} rows read`}
                  </TooltipContent>
                </Tooltip>
              );
            })}
          </div>
        ))}
      </CardContent>
    </Card>
  );
}

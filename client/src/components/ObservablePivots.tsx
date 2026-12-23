/**
 * The observables in a record, each one click away from the logs.
 *
 * WHY. The ⌘K palette used to be the only thing in ExSIEM that could put a
 * value into Log Search — no case, offense or alert page could. So the first
 * question an analyst asks about every case ("what else did this address do?")
 * cost five interactions: select the value, copy it, open the palette, paste,
 * enter. Every case, all day, and every one of those seconds lands in the
 * mean-time-to-acknowledge this product scores them on.
 *
 * Now the record reads its own words (lib/observables.ts) and offers them.
 * Clicking a chip RUNS the search. The small terminal button beside it hands
 * the same value to ExQL instead, for when the answer needs a query rather
 * than a lookup — refine, don't retype.
 *
 * Renders nothing at all when a record has no observables, rather than an empty
 * card explaining that it is empty.
 *
 * #StumpIndustriesLLC;)
 */
import { useLocation } from "wouter";
import { useQuery } from "@tanstack/react-query";
import { apiJson } from "@/lib/queryClient";
import { intelBatchBody, verdictBadge, hasPending, INTEL_BATCH_URL, type IntelVerdictMap } from "@/lib/observableIntel";
import { Search, Terminal, Fingerprint } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { extractObservablesFrom, logSearchHref, exqlHref, type Observable, type EvidenceSpan } from "@/lib/observables";
import { cn } from "@/lib/utils";

/** Colour by kind, so a page of chips is scannable rather than a wall of grey. */
const KIND_CLASS: Record<Observable["kind"], string> = {
  ip: "border-blue-500/40 text-blue-700 dark:text-blue-300",
  hash: "border-purple-500/40 text-purple-700 dark:text-purple-300",
  domain: "border-amber-500/40 text-amber-700 dark:text-amber-300",
  email: "border-teal-500/40 text-teal-700 dark:text-teal-300",
  cve: "border-red-500/40 text-red-700 dark:text-red-300",
};

export function ObservablePivots({
  sources,
  title = "Observables",
  className,
  caseId,
  span,
}: {
  /** Any text the record owns — title, description, evidence, linked offense. */
  sources: Array<string | null | undefined>;
  title?: string;
  className?: string;
  /** When the record is a case, the search it opens can attach results back to it. */
  caseId?: string | null;
  /** When the evidence happened, so the search opens on it instead of on the last 24 hours. */
  span?: EvidenceSpan | null;
}) {
  const [, setLocation] = useLocation();
  const observables = extractObservablesFrom(...sources);
  // Judged once per record through the route the threat-intel feeds answer;
  // asked again while any verdict is still pending. Declared before the
  // early return below — hooks are counted per render.
  const intelBody = intelBatchBody(observables);
  const { data: verdicts } = useQuery<IntelVerdictMap>({
    queryKey: [INTEL_BATCH_URL, intelBody.indicators.join(",")],
    queryFn: () => apiJson<IntelVerdictMap>(INTEL_BATCH_URL, "POST", intelBatchBody(observables)),
    enabled: intelBody.indicators.length > 0,
    staleTime: 60_000,
    refetchInterval: (q) => (hasPending(q.state.data) ? 4000 : false),
  });
  if (observables.length === 0) return null;

  return (
    <Card className={className} data-testid="panel-observables">
      <CardHeader className="pb-2">
        <CardTitle className="text-base flex items-center gap-2">
          <Fingerprint className="h-4 w-4 text-blue-500" />
          {title}
          <span className="text-xs font-normal text-muted-foreground">
            click to search the logs
          </span>
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-wrap gap-1.5">
        {observables.map((o) => {
          const verdict = verdicts?.[o.value] ?? null;
          const badge = verdictBadge(verdict);
          return (
          <span key={`${o.kind}:${o.value}`} className="inline-flex items-stretch">
            <Tooltip>
              <TooltipTrigger asChild>
                <button
                  type="button"
                  data-testid={`observable-${o.kind}`}
                  aria-label={`Search the logs for ${o.label} ${o.value}`}
                  onClick={() => setLocation(logSearchHref(o.value, caseId, span))}
                  className={cn(
                    "inline-flex items-center gap-1 rounded-l border bg-background px-2 py-0.5",
                    "font-mono text-xs hover:bg-muted transition-colors",
                    KIND_CLASS[o.kind],
                  )}
                >
                  <Search className="h-3 w-3 opacity-60" />
                  {o.value}
                  {badge && (
                    <span
                      data-testid={`observable-verdict-${o.kind}`}
                      className={cn(
                        "ml-1 rounded px-1 text-[10px] font-sans leading-4",
                        badge.tone === "bad" ? "bg-red-600 text-white" : "bg-muted text-muted-foreground",
                      )}
                    >
                      {badge.text}
                    </span>
                  )}
                </button>
              </TooltipTrigger>
              <TooltipContent>
                Search the logs for this {o.label}
                {verdict?.malicious && (
                  <span className="block text-red-300">
                    Known bad — {verdict.sources.join(", ")}{verdict.tags?.length ? ` (${verdict.tags.join(", ")})` : ""}
                  </span>
                )}
              </TooltipContent>
            </Tooltip>
            <Tooltip>
              <TooltipTrigger asChild>
                <button
                  type="button"
                  data-testid={`observable-exql-${o.kind}`}
                  aria-label={`Open ExQL with ${o.label} ${o.value}`}
                  onClick={() => setLocation(exqlHref(o.value))}
                  className={cn(
                    "inline-flex items-center rounded-r border border-l-0 bg-background px-1.5",
                    "hover:bg-muted transition-colors text-muted-foreground",
                    KIND_CLASS[o.kind],
                  )}
                >
                  <Terminal className="h-3 w-3" />
                </button>
              </TooltipTrigger>
              <TooltipContent>Open ExQL with this {o.label} — refine rather than retype</TooltipContent>
            </Tooltip>
          </span>
          );
        })}
      </CardContent>
    </Card>
  );
}

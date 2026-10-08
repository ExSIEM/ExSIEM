/**
 * Readiness — is this tenant actually monitoring anything?
 *
 * Renders the server's readiness report (GET /api/setup/readiness): named
 * conditions, each verified by measurement or honestly "unverified", each
 * linking to the page that can make it true. Used in full on the setup
 * wizard's launch step and, while the platform is not ready, as a compact
 * card at the top of the dashboard and a strip in the sidebar.
 */
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Link } from "wouter";
import { CheckCircle2, CircleDashed, AlertTriangle, RefreshCw, ChevronRight } from "lucide-react";
import { Button } from "@/components/ui/button";
import { apiJson } from "@/lib/queryClient";
import { cn } from "@/lib/utils";
import { formatTime } from "@/lib/clock";

export interface ReadinessCondition {
  key: string;
  label: string;
  required: boolean;
  status: "verified" | "unverified" | "attention";
  message: string;
  href: string;
  verifiedAt: string | null;
  detail: Record<string, unknown>;
}

export interface ReadinessReport {
  tenantId: string;
  ready: boolean;
  requiredTotal: number;
  requiredVerified: number;
  conditions: ReadinessCondition[];
  computedAt: string;
}

export function useReadiness(enabled = true) {
  return useQuery<ReadinessReport>({
    queryKey: ["/api/setup/readiness"],
    enabled,
    staleTime: 20_000,
    refetchInterval: 60_000,
  });
}

function StatusIcon({ status }: { status: ReadinessCondition["status"] }) {
  if (status === "verified") return <CheckCircle2 className="h-4 w-4 text-green-600 shrink-0" aria-label="verified" />;
  if (status === "attention") return <AlertTriangle className="h-4 w-4 text-amber-600 shrink-0" aria-label="needs attention" />;
  return <CircleDashed className="h-4 w-4 text-muted-foreground shrink-0" aria-label="unverified" />;
}

/**
 * Full list with messages. `compact` shows only labels and a status per row.
 * `hideWhenReady` renders nothing once every required condition is verified —
 * the dashboard uses that so a running SOC does not carry a setup card forever.
 */
export function ReadinessCard({ compact = false, hideWhenReady = false, className }: { compact?: boolean; hideWhenReady?: boolean; className?: string }) {
  const { data, isLoading, isError } = useReadiness();
  const queryClient = useQueryClient();
  const recheck = useMutation({
    mutationFn: () => apiJson("/api/setup/readiness/recheck", "POST", {}),
    onSuccess: (report) => queryClient.setQueryData(["/api/setup/readiness"], report),
  });

  if (isLoading) return null;
  if (isError || !data) {
    return (
      <div className={cn("rounded-lg border border-border p-4 text-sm text-muted-foreground", className)} data-testid="readiness-card">
        Readiness could not be measured right now.
      </div>
    );
  }
  if (hideWhenReady && data.ready) return null;

  const required = data.conditions.filter((c) => c.required);
  const optional = data.conditions.filter((c) => !c.required);

  return (
    <div
      className={cn("rounded-lg border p-4", data.ready ? "border-green-300 dark:border-green-800 bg-green-50/40 dark:bg-green-900/10" : "border-amber-300 dark:border-amber-800 bg-amber-50/40 dark:bg-amber-900/10", className)}
      data-testid="readiness-card"
      data-ready={data.ready ? "true" : "false"}
    >
      <div className="flex items-start justify-between gap-3 mb-3">
        <div>
          <h3 className="font-semibold text-foreground">
            {data.ready ? "Monitoring is live" : "Not monitoring yet"}
          </h3>
          <p className="text-xs text-muted-foreground">
            {data.requiredVerified} of {data.requiredTotal} required checks verified by measurement
            {" · "}measured {formatTime(data.computedAt)}
          </p>
        </div>
        <Button size="sm" variant="ghost" onClick={() => recheck.mutate()} disabled={recheck.isPending} title="Re-run every check now" data-testid="btn-readiness-recheck">
          <RefreshCw className={cn("h-4 w-4", recheck.isPending && "animate-spin")} />
        </Button>
      </div>
      <ul className="space-y-2">
        {[...required, ...optional].map((c) => (
          <li key={c.key} className="flex items-start gap-2" data-testid={`readiness-${c.key}`} data-status={c.status}>
            <StatusIcon status={c.status} />
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-2 flex-wrap">
                <span className={cn("text-sm", c.status === "verified" ? "text-foreground" : "text-foreground/90 font-medium")}>{c.label}</span>
                {!c.required && <span className="text-[10px] uppercase tracking-wide text-muted-foreground border border-border rounded px-1">optional</span>}
              </div>
              {!compact && <p className="text-xs text-muted-foreground mt-0.5">{c.message}</p>}
            </div>
            {c.status !== "verified" && (
              <Link href={c.href} className="text-xs text-primary hover:underline inline-flex items-center gap-0.5 shrink-0" data-testid={`readiness-link-${c.key}`}>
                Fix <ChevronRight className="h-3 w-3" />
              </Link>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}

/** One line for the sidebar: "3 of 4 setup checks" with the first unmet one linked. */
export function ReadinessStrip() {
  const { data } = useReadiness();
  if (!data || data.ready) return null;
  const next = data.conditions.find((c) => c.required && c.status !== "verified");
  return (
    <Link
      href={next?.href ?? "/dashboard"}
      className="block rounded-md border border-amber-300/60 dark:border-amber-800/60 bg-amber-50/60 dark:bg-amber-900/10 px-3 py-2 text-xs hover:bg-amber-100/60 dark:hover:bg-amber-900/20"
      data-testid="readiness-strip"
      title="Setup is not finished: click for the next unmet check"
    >
      <div className="font-semibold text-amber-900 dark:text-amber-200">Setup · {data.requiredVerified}/{data.requiredTotal} verified</div>
      {next && <div className="text-amber-800/80 dark:text-amber-300/80 truncate">Next: {next.label}</div>}
    </Link>
  );
}

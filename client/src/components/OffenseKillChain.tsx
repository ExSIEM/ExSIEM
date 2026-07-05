import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Loader2, AlertTriangle, Crosshair, Monitor, FileText } from "lucide-react";

interface KcEvent {
  id: string;
  type: "alert" | "log";
  title: string;
  severity: string;
  timestamp: string | null;
  techniqueIds: string[];
  endpoint: string | null;
  sourceIp?: string | null;
}

interface KcPhase {
  tacticId: string;
  name: string;
  order: number;
  observed: boolean;
  count: number;
  maxSeverity: string | null;
  firstSeen: string | null;
  lastSeen: string | null;
  events: KcEvent[];
}

interface KillChainData {
  offenseId: string;
  phases: KcPhase[];
  progression: {
    observedTactics: number;
    totalTactics: number;
    deepestOrder: number;
    deepestTactic: string | null;
    coveragePercent: number;
  };
  endpoints: { name: string; tactics: string[]; count: number; maxSeverity: string | null }[];
  totals: { alerts: number; logs: number; unmappedEvents: number };
}

const sevDot: Record<string, string> = {
  critical: "bg-red-500 border-red-600",
  high: "bg-orange-500 border-orange-600",
  medium: "bg-yellow-500 border-yellow-600",
  low: "bg-blue-500 border-blue-600",
  informational: "bg-gray-400 border-gray-500",
};

const sevText: Record<string, string> = {
  critical: "text-red-600 dark:text-red-400",
  high: "text-orange-600 dark:text-orange-400",
  medium: "text-yellow-600 dark:text-yellow-400",
  low: "text-blue-600 dark:text-blue-400",
};

const sevBadge = (sev: string) => {
  switch (sev) {
    case "critical": return "bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200";
    case "high": return "bg-orange-100 text-orange-800 dark:bg-orange-900 dark:text-orange-200";
    case "medium": return "bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200";
    default: return "bg-gray-100 text-gray-800 dark:bg-gray-800 dark:text-gray-200";
  }
};

export function OffenseKillChain({ offenseId }: { offenseId: string }) {
  const [selectedPhase, setSelectedPhase] = useState<string | null>(null);

  const { data, isLoading, isError } = useQuery<KillChainData>({
    queryKey: ["/api/offenses", offenseId, "kill-chain"],
    queryFn: async () => {
      const res = await fetch(`/api/offenses/${offenseId}/kill-chain`, { credentials: "include" });
      if (!res.ok) throw new Error("Kill chain fetch failed");
      return res.json();
    },
    enabled: !!offenseId,
    refetchInterval: 15000, // live view — refresh every 15s
    retry: 1,
  });

  if (isLoading) {
    return (
      <div className="flex justify-center py-12">
        <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
      </div>
    );
  }

  if (isError || !data) {
    return (
      <div className="text-center py-8 space-y-2">
        <AlertTriangle className="h-6 w-6 text-red-400 mx-auto" />
        <p className="text-sm text-muted-foreground">Failed to load kill chain. Please refresh.</p>
      </div>
    );
  }

  const { phases, progression, endpoints, totals } = data;
  const selected = phases.find(p => p.tacticId === selectedPhase);
  const hasData = totals.alerts > 0 || totals.logs > 0;

  return (
    <div className="space-y-4" data-testid="offense-kill-chain">
      {/* Progression summary */}
      <div className="flex flex-wrap items-center gap-4 text-sm text-muted-foreground border-b pb-3">
        <span className="flex items-center gap-1.5 font-medium text-foreground">
          <Crosshair className="h-4 w-4" />
          {progression.observedTactics}/{progression.totalTactics} kill-chain phases observed
        </span>
        {progression.deepestTactic && (
          <span>
            Deepest stage: <span className="font-medium text-foreground">{progression.deepestTactic}</span>
            {" "}({progression.deepestOrder}/14)
          </span>
        )}
        <span className="ml-auto flex items-center gap-3 text-xs">
          <span className="flex items-center gap-1"><AlertTriangle className="h-3 w-3 text-red-500" />{totals.alerts} alerts</span>
          <span className="flex items-center gap-1"><FileText className="h-3 w-3 text-blue-500" />{totals.logs} logs</span>
        </span>
      </div>

      {!hasData && (
        <p className="text-sm text-muted-foreground text-center py-6">
          No related alerts or logs mapped to this offense yet — the chain fills in live as events arrive.
        </p>
      )}

      {/* The chain */}
      <div className="overflow-x-auto pb-2">
        <div className="flex items-start min-w-[900px]">
          {phases.map((phase, i) => (
            <div key={phase.tacticId} className="flex-1 flex flex-col items-center relative">
              {/* connector line */}
              {i < phases.length - 1 && (
                <div
                  className={`absolute top-[14px] left-1/2 w-full h-0.5 ${
                    phase.observed && phases[i + 1].observed ? "bg-red-400 dark:bg-red-600" : "bg-border"
                  }`}
                />
              )}
              <button
                type="button"
                onClick={() => setSelectedPhase(selectedPhase === phase.tacticId ? null : phase.tacticId)}
                aria-label={`${phase.name}: ${phase.observed ? `${phase.count} events` : "not observed"}`}
                className="relative z-10 flex flex-col items-center gap-1.5 group cursor-pointer bg-transparent border-0 p-0"
                data-testid={`kill-chain-phase-${phase.tacticId}`}
              >
                <div
                  className={`h-7 w-7 rounded-full border-2 flex items-center justify-center text-[10px] font-bold transition-transform group-hover:scale-110 ${
                    phase.observed
                      ? `${sevDot[phase.maxSeverity || "medium"] || sevDot.medium} text-white shadow`
                      : "bg-muted border-border text-muted-foreground"
                  } ${selectedPhase === phase.tacticId ? "ring-2 ring-primary ring-offset-2 ring-offset-background" : ""}`}
                >
                  {phase.observed ? phase.count : ""}
                </div>
                <span
                  className={`text-[10px] leading-tight text-center w-16 ${
                    phase.observed ? `font-semibold ${sevText[phase.maxSeverity || ""] || "text-foreground"}` : "text-muted-foreground"
                  }`}
                >
                  {phase.name}
                </span>
              </button>
            </div>
          ))}
        </div>
      </div>

      {/* Selected phase events */}
      {selected && selected.observed && (
        <Card>
          <CardHeader className="py-3">
            <CardTitle className="text-sm flex items-center gap-2">
              {selected.name}
              <Badge variant="outline" className="text-xs font-normal">{selected.tacticId}</Badge>
              <span className="text-xs text-muted-foreground font-normal">
                {selected.count} event{selected.count === 1 ? "" : "s"}
                {selected.firstSeen && ` · first ${new Date(selected.firstSeen).toLocaleString()}`}
              </span>
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 pt-0">
            {selected.events.map((ev) => (
              <div key={`${ev.type}-${ev.id}`} className="flex items-start gap-2 text-sm border rounded-md px-3 py-2">
                {ev.type === "alert"
                  ? <AlertTriangle className="h-4 w-4 text-red-500 mt-0.5 shrink-0" />
                  : <FileText className="h-4 w-4 text-blue-500 mt-0.5 shrink-0" />}
                <div className="min-w-0 flex-1">
                  <p className="truncate">{ev.title}</p>
                  <p className="text-xs text-muted-foreground">
                    {ev.timestamp ? new Date(ev.timestamp).toLocaleString() : "—"}
                    {ev.endpoint && <> · <Monitor className="h-3 w-3 inline" /> {ev.endpoint}</>}
                    {ev.techniqueIds.length > 0 && <> · {ev.techniqueIds.join(", ")}</>}
                  </p>
                </div>
                <Badge className={`${sevBadge(ev.severity)} text-xs shrink-0`}>{ev.severity}</Badge>
              </div>
            ))}
            {selected.count > selected.events.length && (
              <p className="text-xs text-muted-foreground text-center">
                Showing first {selected.events.length} of {selected.count} events
              </p>
            )}
          </CardContent>
        </Card>
      )}

      {/* Per-endpoint breakdown */}
      {endpoints.length > 0 && (
        <Card>
          <CardHeader className="py-3">
            <CardTitle className="text-sm flex items-center gap-2">
              <Monitor className="h-4 w-4" />
              Endpoint Progression
              <span className="text-xs text-muted-foreground font-normal">{endpoints.length} endpoint{endpoints.length === 1 ? "" : "s"} involved</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 pt-0">
            {endpoints.map((ep) => (
              <div key={ep.name} className="flex items-center gap-3" data-testid={`kill-chain-endpoint-${ep.name}`}>
                <div className="w-40 shrink-0 flex items-center gap-2 min-w-0">
                  <Monitor className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                  <span className="text-sm font-mono truncate" title={ep.name}>{ep.name}</span>
                </div>
                <div className="flex items-center gap-1 flex-1">
                  {phases.map((phase) => {
                    const hit = ep.tactics.includes(phase.tacticId);
                    return (
                      <div
                        key={phase.tacticId}
                        title={`${phase.name}${hit ? " — observed on this endpoint" : ""}`}
                        className={`h-3 flex-1 rounded-sm ${
                          hit ? sevDot[ep.maxSeverity || "medium"]?.split(" ")[0] || "bg-yellow-500" : "bg-muted"
                        }`}
                      />
                    );
                  })}
                </div>
                <Badge className={`${sevBadge(ep.maxSeverity || "medium")} text-xs shrink-0`}>
                  {ep.tactics.length} phase{ep.tactics.length === 1 ? "" : "s"}
                </Badge>
              </div>
            ))}
          </CardContent>
        </Card>
      )}
    </div>
  );
}

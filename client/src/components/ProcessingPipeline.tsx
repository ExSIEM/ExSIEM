import { useQuery } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { AlertTriangle, ArrowDownToLine, Brain, Check, Database, Flame, GitMerge, Minus } from "lucide-react";
import { formatNumber } from "@/lib/clock";

/**
 * Detection-pipeline status, driven by GET /api/system-status.
 *
 * This panel used to be five hardcoded literals: "Data Ingestion — completed —
 * 2 min ago", "BizPlane Agent Analysis — AI preprocessing complete — 5 min ago"
 * (the name of an unrelated product), "Multi-LLM Processing — Running on 3
 * models — In progress", plus two permanently-queued stages. None of it was
 * derived from anything. A brand-new install with zero events ingested showed
 * two green completed stages and a spinner claiming three models were running,
 * on the primary dashboard.
 *
 * The counters below are the real ones: `pipeline` comes from
 * realtimePipeline.getPipelineStats() and `ingestion` from
 * batchLogWriter.getStats().
 */

interface SystemStatus {
  /**
   * Which response this is. `"tenant"` means the server withheld the
   * platform-scope counters because the viewer is not an admin — NOT that they
   * are zero. Rendering them as 0 would state an ingest rate nobody measured.
   */
  telemetryScope?: "platform" | "tenant";
  pipeline?: {
    logsProcessed?: number;
    aiSampled?: number;
    aiAnalyzed?: number;
    aiErrors?: number;
    correlationMatches?: number;
    alertsCreated?: number;
    offensesCreated?: number;
  };
  ingestion?: {
    totalEnqueued?: number;
    totalWritten?: number;
    totalDropped?: number;
    eventsPerSecond?: number;
    queueDepths?: Record<string, number>;
  };
}

type StageState = "active" | "idle" | "degraded";

const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : 0);
const fmt = (n: number) => formatNumber(n);

export default function ProcessingPipeline() {
  const { data, isLoading, isError } = useQuery<SystemStatus>({
    queryKey: ["/api/system-status"],
    refetchInterval: 15_000,
  });

  // A non-admin gets no pipeline/ingestion at all (DEF-81-001). `num()` turns
  // every absent field into 0, so without this check the whole panel would read
  // as a live, totally idle pipeline instead of one the viewer may not see.
  const withheld = data?.telemetryScope === "tenant";

  const p = data?.pipeline ?? {};
  const ing = data?.ingestion ?? {};

  const enqueued = num(ing.totalEnqueued);
  const written = num(ing.totalWritten);
  const dropped = num(ing.totalDropped);
  const eps = num(ing.eventsPerSecond);
  const queueDepth = Object.values(ing.queueDepths ?? {}).reduce<number>((s, n) => s + num(n), 0);

  const analyzed = num(p.aiAnalyzed);
  const aiErrors = num(p.aiErrors);
  const matches = num(p.correlationMatches);
  const alerts = num(p.alertsCreated);
  const offenses = num(p.offensesCreated);

  const state = (throughput: number, bad = 0): StageState =>
    bad > 0 ? "degraded" : throughput > 0 ? "active" : "idle";

  const stages: Array<{
    name: string;
    detail: string;
    value: string;
    status: StageState;
    Icon: typeof Database;
  }> = [
    {
      name: "Ingestion",
      detail: eps > 0 ? `${eps.toFixed(1)} events/sec` : "No events received yet",
      value: fmt(enqueued),
      status: state(enqueued),
      Icon: ArrowDownToLine,
    },
    {
      name: "Storage writes",
      detail:
        dropped > 0
          ? `${fmt(dropped)} dropped — writer is shedding load`
          : queueDepth > 0
            ? `${fmt(queueDepth)} queued`
            : "Queue empty",
      value: fmt(written),
      status: state(written, dropped),
      Icon: Database,
    },
    {
      name: "AI enrichment",
      detail:
        aiErrors > 0
          ? `${fmt(aiErrors)} errors`
          : analyzed > 0
            ? `${fmt(num(p.aiSampled))} sampled`
            : "No events sampled",
      value: fmt(analyzed),
      status: state(analyzed, aiErrors),
      Icon: Brain,
    },
    {
      name: "Correlation",
      detail: matches > 0 ? "Rule matches" : "No rule matches yet",
      value: fmt(matches),
      status: state(matches),
      Icon: GitMerge,
    },
    {
      name: "Alerts",
      detail: alerts > 0 ? "Raised from matches" : "None raised",
      value: fmt(alerts),
      status: state(alerts),
      Icon: Flame,
    },
    {
      name: "Offenses",
      detail: offenses > 0 ? "Escalated from alerts" : "None escalated",
      value: fmt(offenses),
      status: state(offenses),
      Icon: AlertTriangle,
    },
  ];

  const dot = (s: StageState) =>
    s === "degraded" ? "bg-amber-500" : s === "active" ? "bg-green-500" : "bg-gray-300 dark:bg-gray-700";

  const icon = (s: StageState) =>
    s === "degraded" ? (
      <AlertTriangle className="w-4 h-4 text-white" />
    ) : s === "active" ? (
      <Check className="w-4 h-4 text-white" />
    ) : (
      <Minus className="w-4 h-4 text-gray-600 dark:text-gray-400" />
    );

  return (
    <Card>
      <CardHeader>
        <CardTitle>Detection Pipeline</CardTitle>
        <p className="text-xs text-muted-foreground">
          Live counters since the server last started
        </p>
      </CardHeader>
      <CardContent>
        {isError ? (
          <p className="text-sm text-muted-foreground py-6 text-center">
            Pipeline status unavailable.
          </p>
        ) : withheld ? (
          <p
            className="text-sm text-muted-foreground py-6 text-center"
            data-testid="pipeline-platform-scope-required"
          >
            Pipeline counters are platform-wide and require an administrator.
          </p>
        ) : isLoading ? (
          <div className="space-y-4" aria-busy="true">
            {stages.map((s) => (
              <div key={s.name} className="h-8 rounded bg-gray-100 dark:bg-gray-800 animate-pulse" />
            ))}
          </div>
        ) : (
          <div className="space-y-4">
            {stages.map((stage) => (
              <div key={stage.name} className="flex items-center gap-3" data-testid={`pipeline-stage-${stage.name.toLowerCase().replace(/\s+/g, "-")}`}>
                <div className={`w-8 h-8 shrink-0 rounded-full flex items-center justify-center ${dot(stage.status)}`}>
                  {icon(stage.status)}
                </div>
                <stage.Icon className="w-4 h-4 shrink-0 text-muted-foreground" />
                <div className="flex-1 min-w-0">
                  <p className={`text-sm font-medium ${stage.status === "idle" ? "text-gray-500 dark:text-gray-400" : "text-gray-900 dark:text-gray-100"}`}>
                    {stage.name}
                  </p>
                  <p className="text-xs text-gray-600 dark:text-gray-400 truncate">{stage.detail}</p>
                </div>
                <span className="text-sm font-mono tabular-nums text-gray-900 dark:text-gray-100">
                  {stage.value}
                </span>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

import React, { useEffect, useState } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Progress } from "@/components/ui/progress";
import { Checkbox } from "@/components/ui/checkbox";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import SIEMNavigation from "@/components/SIEMNavigation";
import {
  Shield, Target, Play, CheckCircle, XCircle, AlertTriangle,
  RefreshCw, Loader2, ChevronRight, Swords, Activity,
  BarChart3, Lock, Globe, Server, Eye, Zap,
} from "lucide-react";

// ── Types ─────────────────────────────────────────────────────────────────────

interface PurpleTeamScenario {
  id: string;
  name: string;
  description: string;
  mitreId: string;
  tacticId: string;
  tacticName: string;
  category: string;
  difficulty: "low" | "medium" | "high" | "critical";
  expectedRulePatterns: string[];
}

interface ScenarioResult {
  scenarioId: string;
  scenarioName: string;
  mitreId: string;
  detected: boolean;
  partial: boolean;
  alertsFired: number;
  matchedRuleIds: string[];
  missedPatterns: string[];
  coverageScore: number;
  recommendation: string;
}

interface SimulationRun {
  id: string;
  tenantId: string;
  scenarioIds: string[];
  status: "running" | "complete" | "failed";
  startedAt: string;
  completedAt?: string;
  results: ScenarioResult[];
  overallCoverageScore: number;
  totalScenariosRun: number;
  detectedCount: number;
  missedCount: number;
  partialCount: number;
}

interface TacticCoverageSummary {
  tacticId: string;
  tacticName: string;
  totalScenarios: number;
  coveragePercent: number;
  detectedCount: number;
  partialCount: number;
  missedCount: number;
}
interface CoverageData {
  // Matches the /api/purple-team/coverage response (was byTactic/overall, which the
  // server never returned → the KPI and matrix rendered empty).
  overallCoverage: number;
  tacticSummary: TacticCoverageSummary[];
}

// ── Helpers ───────────────────────────────────────────────────────────────────

const DIFFICULTY_COLORS: Record<string, string> = {
  low: "bg-green-100 text-green-700 border-green-200",
  medium: "bg-yellow-100 text-yellow-700 border-yellow-200",
  high: "bg-orange-100 text-orange-700 border-orange-200",
  critical: "bg-red-100 text-red-700 border-red-200",
};

const TACTIC_ICONS: Record<string, any> = {
  TA0043: Globe, TA0001: Lock, TA0002: Zap, TA0003: Server,
  TA0004: Shield, TA0005: Eye, TA0006: Lock, TA0007: Eye,
  TA0008: Globe, TA0009: Activity, TA0011: Globe, TA0010: Activity, TA0040: AlertTriangle,
};

function coverageColor(pct: number): string {
  if (pct >= 80) return "text-green-600";
  if (pct >= 50) return "text-yellow-600";
  if (pct >= 20) return "text-orange-600";
  return "text-red-600";
}

function coverageBarColor(pct: number): string {
  if (pct >= 80) return "bg-green-500";
  if (pct >= 50) return "bg-yellow-500";
  if (pct >= 20) return "bg-orange-500";
  return "bg-red-500";
}

// ── Error Boundary ────────────────────────────────────────────────────────────

class PurpleTeamBoundary extends React.Component<{children: React.ReactNode}, {error: boolean}> {
  state = { error: false };
  static getDerivedStateFromError() { return { error: true }; }
  render() {
    if (this.state.error) return (
      <div className="flex items-center justify-center h-screen">
        <div className="text-center space-y-3">
          <p className="text-gray-500 dark:text-gray-400">An error occurred in the Purple Team module.</p>
          <button className="text-sky-500 underline text-sm" onClick={() => this.setState({ error: false })}>
            Reload module
          </button>
        </div>
      </div>
    );
    return this.props.children;
  }
}

// ── Component ─────────────────────────────────────────────────────────────────

function PurpleTeamInner() {
  const { toast } = useToast();
  const qc = useQueryClient();
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [activeRun, setActiveRun] = useState<SimulationRun | null>(null);
  const [filterTactic, setFilterTactic] = useState<string>("all");

  const { data: scenariosData, isLoading: scenariosLoading, isError: scenariosError } = useQuery({
    queryKey: ["/api/purple-team/scenarios"],
    queryFn: () => apiJson("/api/purple-team/scenarios") as Promise<{ scenarios: PurpleTeamScenario[] }>,
  });

  const { data: runsData } = useQuery({
    queryKey: ["/api/purple-team/runs"],
    queryFn: () => apiJson("/api/purple-team/runs") as Promise<{ runs: SimulationRun[] }>,
    // Poll while the newest run (or an explicit activeRun) is still running. A "Run All"
    // returns 202 with no run object, so activeRun stays null; without watching runs[0]
    // the list would never auto-transition off "running".
    refetchInterval: (query) => {
      const latest = (query.state.data as { runs?: SimulationRun[] } | undefined)?.runs?.[0];
      return latest?.status === "running" || activeRun?.status === "running" ? 5000 : false;
    },
  });

  const { data: coverageData } = useQuery({
    queryKey: ["/api/purple-team/coverage"],
    queryFn: () => apiJson("/api/purple-team/coverage") as Promise<CoverageData>,
  });

  // Continuous detection-validation coverage time series (durable, survives restarts).
  const { data: validationData } = useQuery({
    queryKey: ["/api/detection-validation/history"],
    queryFn: () => apiJson("/api/detection-validation/history") as Promise<{
      snapshots: Array<{ at: string; overallCoverage: number; detectedCount: number; missedCount: number; regressions: string[] }>;
      latest: { at: string; overallCoverage: number; regressions: string[]; perScenario: Array<{ scenarioId: string; name: string; mitreId: string; detected: boolean }> } | null;
      stats: { enabled: boolean; snapshots: number };
    }>,
  });

  const runMutation = useMutation({
    mutationFn: (body: { scenarioIds: string[] | "all" }) =>
      // The server returns { run } (200, finished fast) OR 202 { runId, status,
      // pollUrl, scenarioCount } (async). The old code only read `run`, so on
      // the 202 path activeRun stayed null and the UI depended entirely on the
      // runs list — which, on a load-balanced worker that hadn't seen the run,
      // was empty (B48-UI-P1-04). Seed a synthetic running run from the 202's
      // runId so the detail poller targets the canonical id immediately.
      apiJson("/api/purple-team/run", "POST", body) as Promise<{
        run?: SimulationRun;
        runId?: string;
        status?: SimulationRun["status"];
        scenarioCount?: number;
        pollUrl?: string;
      }>,
    onSuccess: (resp) => {
      const run: SimulationRun | null =
        resp?.run ??
        (resp?.runId
          ? {
              id: resp.runId,
              tenantId: "",
              scenarioIds: [],
              status: resp.status ?? "running",
              startedAt: new Date().toISOString(),
              results: [],
              overallCoverageScore: 0,
              totalScenariosRun: resp.scenarioCount ?? 0,
              detectedCount: 0,
              missedCount: 0,
              partialCount: 0,
            }
          : null);
      setActiveRun(run);
      qc.invalidateQueries({ queryKey: ["/api/purple-team/runs"] });
      qc.invalidateQueries({ queryKey: ["/api/purple-team/coverage"] });
      toast({
        title: run?.status === "complete" ? "Simulation complete" : "Simulation started",
        description: resp?.run
          ? `Coverage: ${resp.run.overallCoverageScore?.toFixed(0) ?? "—"}%`
          : "Running — results will appear shortly.",
      });
    },
    onError: (e: any) => toast({ title: "Simulation failed", description: e.message, variant: "destructive" }),
  });

  const scenarios = scenariosData?.scenarios ?? [];
  const runs = runsData?.runs ?? [];
  const latestRun = activeRun ?? runs[0] ?? null;

  // The /runs list endpoint returns run SUMMARIES without per-scenario `results`, so the
  // per-scenario grid (getResult) had nothing to render — results only ever appeared on
  // the transient fast-path 200. Fetch the full run (with results) for the displayed run
  // from /runs/:id, polling while it's still running so an async run fills in on completion.
  const { data: runDetailData } = useQuery({
    queryKey: ["/api/purple-team/runs", latestRun?.id],
    queryFn: () => apiJson(`/api/purple-team/runs/${latestRun!.id}`) as Promise<{ run: SimulationRun }>,
    enabled: !!latestRun?.id,
    // Gate the poll on the FETCHED run's status when available: the synthetic
    // activeRun seeded from a 202 stays "running" locally, so keying off
    // latestRun alone would poll forever after the run finished elsewhere.
    refetchInterval: (query) => {
      const fetched = (query.state.data as { run?: SimulationRun } | undefined)?.run;
      return (fetched?.status ?? latestRun?.status) === "running" ? 5000 : false;
    },
  });
  const runDetail = runDetailData?.run ?? null;

  // Once the polled detail reaches a terminal state, promote it over the
  // synthetic 202 placeholder so list polling stops and coverage refreshes.
  useEffect(() => {
    if (runDetail && activeRun && runDetail.id === activeRun.id &&
        runDetail.status !== "running" && activeRun.status === "running") {
      setActiveRun(runDetail);
      qc.invalidateQueries({ queryKey: ["/api/purple-team/runs"] });
      qc.invalidateQueries({ queryKey: ["/api/purple-team/coverage"] });
    }
  }, [runDetail, activeRun, qc]);

  const tactics = [...new Set(scenarios.map(s => s.tacticId))];
  const filteredScenarios = filterTactic === "all" ? scenarios : scenarios.filter(s => s.tacticId === filterTactic);

  const toggleSelect = (id: string) => {
    const next = new Set(selectedIds);
    if (next.has(id)) next.delete(id); else next.add(id);
    setSelectedIds(next);
  };

  const selectAll = () => setSelectedIds(new Set(filteredScenarios.map(s => s.id)));
  const clearAll = () => setSelectedIds(new Set());

  const runSelected = () => {
    if (selectedIds.size === 0) return;
    runMutation.mutate({ scenarioIds: [...selectedIds] });
  };

  const runAll = () => runMutation.mutate({ scenarioIds: "all" });

  const getResult = (scenarioId: string): ScenarioResult | undefined =>
    (runDetail?.results ?? latestRun?.results ?? []).find(r => r.scenarioId === scenarioId);

  return (
    <div className="flex h-screen bg-gray-50 dark:bg-gray-900 overflow-hidden">
      <SIEMNavigation title="Purple Team Simulator" />
      <div className="flex-1 flex flex-col overflow-hidden">
        {/* Header */}
        <div className="bg-white dark:bg-gray-800 border-b px-6 py-4 flex items-center justify-between flex-shrink-0">
          <div className="flex items-center gap-3">
            <div className="p-2 bg-purple-100 dark:bg-purple-900 rounded-lg">
              <Swords className="h-5 w-5 text-purple-600 dark:text-purple-400" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-gray-900 dark:text-white">Purple Team Simulator</h1>
              <p className="text-sm text-gray-500 dark:text-gray-400">Inject MITRE ATT&CK attack telemetry and score your detection coverage</p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <Button variant="outline" size="sm" onClick={() => qc.invalidateQueries({ queryKey: ["/api/purple-team/scenarios"] })}>
              <RefreshCw className="h-4 w-4 mr-1" /> Refresh
            </Button>
            <Button size="sm" variant="outline" onClick={runSelected} disabled={selectedIds.size === 0 || runMutation.isPending}>
              {runMutation.isPending ? <Loader2 className="h-4 w-4 mr-1 animate-spin" /> : <Play className="h-4 w-4 mr-1" />}
              Run Selected ({selectedIds.size})
            </Button>
            <Button size="sm" className="bg-purple-600 hover:bg-purple-700 text-white" onClick={runAll} disabled={runMutation.isPending}>
              {runMutation.isPending ? <Loader2 className="h-4 w-4 mr-1 animate-spin" /> : <Swords className="h-4 w-4 mr-1" />}
              Run All Scenarios
            </Button>
          </div>
        </div>

        <div className="flex-1 overflow-auto p-6 space-y-6">
          {/* Coverage summary */}
          <div className="grid grid-cols-4 gap-4">
            <Card>
              <CardContent className="pt-4">
                <div className="text-3xl font-bold text-purple-600">{coverageData?.overallCoverage?.toFixed(0) ?? "—"}%</div>
                <div className="text-sm text-gray-500 dark:text-gray-400 mt-1">Overall Coverage</div>
                <Progress value={coverageData?.overallCoverage ?? 0} className="mt-2 h-2" />
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-4">
                <div className="text-3xl font-bold text-green-600">{latestRun?.detectedCount ?? "—"}</div>
                <div className="text-sm text-gray-500 dark:text-gray-400 mt-1">Detected</div>
                <div className="text-xs text-gray-600 dark:text-gray-400 mt-1">of {latestRun?.totalScenariosRun ?? scenarios.length} scenarios</div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-4">
                <div className="text-3xl font-bold text-red-600">{latestRun?.missedCount ?? "—"}</div>
                <div className="text-sm text-gray-500 dark:text-gray-400 mt-1">Missed</div>
                <div className="text-xs text-gray-600 dark:text-gray-400 mt-1">gaps to close</div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-4">
                <div className="text-3xl font-bold text-yellow-600">{latestRun?.partialCount ?? "—"}</div>
                <div className="text-sm text-gray-500 dark:text-gray-400 mt-1">Partial</div>
                <div className="text-xs text-gray-600 dark:text-gray-400 mt-1">detected but incomplete</div>
              </CardContent>
            </Card>
          </div>

          {/* Continuous detection validation — durable coverage trend + silent-break watch */}
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-base flex items-center gap-2">
                <RefreshCw className="h-4 w-4 text-purple-500" />
                Continuous Detection Validation
                {validationData?.stats?.enabled
                  ? <Badge className="bg-green-100 text-green-700 dark:bg-green-900 dark:text-green-300">scheduled</Badge>
                  : <Badge variant="outline">on-demand</Badge>}
              </CardTitle>
            </CardHeader>
            <CardContent>
              {(() => {
                const snaps = validationData?.snapshots ?? [];
                const latest = validationData?.latest ?? null;
                if (!snaps.length) {
                  return <p className="text-sm text-gray-500 dark:text-gray-400">
                    No validation history yet. Enable the scheduler (<code>DETECTION_VALIDATION=on</code>) or run a cycle — coverage is tracked over time and a
                    high-severity alert fires the moment a detection that previously worked silently stops firing.
                  </p>;
                }
                const max = 100;
                const openRegressions = latest?.regressions ?? [];
                const regById = new Map((latest?.perScenario ?? []).map(s => [s.scenarioId, s]));
                return (
                  <div className="space-y-4">
                    {/* Sparkline-ish coverage trend */}
                    <div>
                      <div className="text-xs text-gray-500 dark:text-gray-400 mb-1">Coverage over time ({snaps.length} runs, newest right)</div>
                      <div className="flex items-end gap-0.5 h-16">
                        {snaps.map((s, i) => (
                          <div
                            key={i}
                            title={`${new Date(s.at).toLocaleString()}: ${s.overallCoverage}%${s.regressions.length ? ` — ${s.regressions.length} regression(s)` : ""}`}
                            className={`flex-1 min-w-[2px] rounded-t ${s.regressions.length ? "bg-red-500" : s.overallCoverage >= 80 ? "bg-green-500" : s.overallCoverage >= 50 ? "bg-yellow-500" : "bg-orange-500"}`}
                            style={{ height: `${Math.max(4, (s.overallCoverage / max) * 100)}%` }}
                          />
                        ))}
                      </div>
                    </div>
                    {/* Open regressions — the SOC-critical signal */}
                    {openRegressions.length > 0 ? (
                      <div className="rounded-md border border-red-300 dark:border-red-800 bg-red-50 dark:bg-red-950 p-3">
                        <div className="text-sm font-semibold text-red-700 dark:text-red-300 mb-1">
                          {openRegressions.length} detection{openRegressions.length > 1 ? "s" : ""} silently broke
                        </div>
                        <ul className="text-xs text-red-700 dark:text-red-300 space-y-0.5">
                          {openRegressions.map(id => {
                            const s = regById.get(id);
                            return <li key={id}>• {s?.name ?? id} <span className="opacity-70">({s?.mitreId ?? id})</span> — previously fired, now missed</li>;
                          })}
                        </ul>
                      </div>
                    ) : (
                      <div className="text-sm text-green-700 dark:text-green-400">
                        ✓ No coverage regressions — every previously-firing detection still fires.
                        {latest && <span className="text-gray-500 dark:text-gray-400"> Last validated {new Date(latest.at).toLocaleString()}.</span>}
                      </div>
                    )}
                  </div>
                );
              })()}
            </CardContent>
          </Card>

          <Tabs defaultValue="scenarios">
            <TabsList>
              <TabsTrigger value="scenarios">Scenarios ({scenarios.length})</TabsTrigger>
              <TabsTrigger value="coverage">Coverage Matrix</TabsTrigger>
              <TabsTrigger value="history">Run History</TabsTrigger>
            </TabsList>

            {/* Scenarios tab */}
            <TabsContent value="scenarios" className="space-y-4">
              {/* Tactic filter + bulk select */}
              <div className="flex items-center gap-2 flex-wrap">
                <Button size="sm" variant={filterTactic === "all" ? "default" : "outline"} onClick={() => setFilterTactic("all")}>All</Button>
                {tactics.map(tid => {
                  const s = scenarios.find(sc => sc.tacticId === tid);
                  return (
                    <Button key={tid} size="sm" variant={filterTactic === tid ? "default" : "outline"} onClick={() => setFilterTactic(tid)}>
                      {s?.tacticName ?? tid}
                    </Button>
                  );
                })}
                <div className="ml-auto flex gap-2">
                  <Button size="sm" variant="ghost" onClick={selectAll}>Select All</Button>
                  <Button size="sm" variant="ghost" onClick={clearAll}>Clear</Button>
                </div>
              </div>

              {scenariosLoading && (
                <div className="flex items-center gap-2 text-gray-500 dark:text-gray-400 py-8 justify-center">
                  <Loader2 className="h-5 w-5 animate-spin" /> Loading scenarios...
                </div>
              )}

              {scenariosError && (
                <div className="text-center py-8 text-red-500">
                  <p>Failed to load scenarios. Please refresh the page.</p>
                </div>
              )}

              <div className="space-y-2">
                {filteredScenarios.map(scenario => {
                  const result = getResult(scenario.id);
                  const isSelected = selectedIds.has(scenario.id);
                  return (
                    <Card key={scenario.id} className={`transition-colors ${isSelected ? "border-purple-400 bg-purple-50 dark:bg-purple-950" : ""}`}>
                      <CardContent className="py-3 px-4">
                        <div className="flex items-center gap-3">
                          <Checkbox
                            checked={isSelected}
                            onCheckedChange={() => toggleSelect(scenario.id)}
                            aria-label={`Select scenario ${scenario.name}`}
                          />

                          {/* Result indicator */}
                          <div className="w-6 flex-shrink-0">
                            {result ? (
                              result.detected ? (
                                <CheckCircle className="h-5 w-5 text-green-500" />
                              ) : result.partial ? (
                                <AlertTriangle className="h-5 w-5 text-yellow-500" />
                              ) : (
                                <XCircle className="h-5 w-5 text-red-500" />
                              )
                            ) : (
                              <div className="h-5 w-5 rounded-full border-2 border-gray-200" />
                            )}
                          </div>

                          <div className="flex-1 min-w-0">
                            <div className="flex items-center gap-2 flex-wrap">
                              <span className="font-medium text-sm text-gray-900 dark:text-white">{scenario.name}</span>
                              <Badge variant="outline" className="font-mono text-xs">{scenario.mitreId}</Badge>
                              <Badge variant="outline" className="text-xs text-purple-600 dark:text-purple-400">{scenario.tacticName}</Badge>
                              <span className={`text-xs px-2 py-0.5 rounded border font-medium ${DIFFICULTY_COLORS[scenario.difficulty]}`}>
                                {scenario.difficulty}
                              </span>
                            </div>
                            <p className="text-xs text-gray-500 dark:text-gray-400 mt-0.5 truncate">{scenario.description}</p>
                          </div>

                          {result && (
                            <div className="flex-shrink-0 text-right">
                              <div className={`text-lg font-bold ${coverageColor(result.coverageScore)}`}>{result.coverageScore}%</div>
                              <div className="text-xs text-gray-500 dark:text-gray-400">{result.alertsFired} alert{result.alertsFired !== 1 ? "s" : ""}</div>
                            </div>
                          )}
                        </div>

                        {result?.recommendation && !result.detected && (
                          <div className="mt-2 ml-14 p-2 bg-amber-50 dark:bg-amber-950 border border-amber-200 rounded text-xs text-amber-700 dark:text-amber-300">
                            <strong>Recommendation:</strong> {result.recommendation}
                          </div>
                        )}
                      </CardContent>
                    </Card>
                  );
                })}
              </div>
            </TabsContent>

            {/* Coverage Matrix tab */}
            <TabsContent value="coverage" className="space-y-4">
              {!coverageData ? (
                <div className="text-center text-gray-500 dark:text-gray-400 py-12">Run a simulation to see coverage data</div>
              ) : (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {(coverageData.tacticSummary ?? []).map((data) => {
                    const Icon = TACTIC_ICONS[data.tacticId] ?? Shield;
                    const pct = data.coveragePercent ?? 0;
                    return (
                      <Card key={data.tacticId}>
                        <CardContent className="pt-4">
                          <div className="flex items-center gap-3 mb-3">
                            <div className="p-2 bg-purple-100 rounded">
                              <Icon className="h-4 w-4 text-purple-600" />
                            </div>
                            <div className="flex-1">
                              <div className="font-medium text-sm">{data.tacticName ?? data.tacticId}</div>
                              <div className="text-xs text-gray-500 dark:text-gray-400 font-mono">{data.tacticId}</div>
                            </div>
                            <div className={`text-2xl font-bold ${coverageColor(pct)}`}>{pct.toFixed(0)}%</div>
                          </div>
                          <div className="relative h-2 bg-gray-200 rounded-full overflow-hidden">
                            <div
                              className={`h-full rounded-full transition-all ${coverageBarColor(pct)}`}
                              style={{ width: `${pct}%` }}
                            />
                          </div>
                          <div className="text-xs text-gray-500 dark:text-gray-400 mt-1">{data.detectedCount}/{data.totalScenarios} scenarios detected</div>
                        </CardContent>
                      </Card>
                    );
                  })}
                </div>
              )}
            </TabsContent>

            {/* Run History tab */}
            <TabsContent value="history" className="space-y-3">
              {runs.length === 0 && (
                <div className="text-center text-gray-500 dark:text-gray-400 py-12">No simulation runs yet. Click "Run All Scenarios" to start.</div>
              )}
              {runs.map(run => (
                <Card key={run.id} className="cursor-pointer hover:border-purple-400 transition-colors" onClick={() => setActiveRun(run)}>
                  <CardContent className="py-3 px-4">
                    <div className="flex items-center gap-4">
                      <div className={`px-3 py-1 rounded text-xs font-bold ${run.status === "complete" ? "bg-green-100 text-green-700" : run.status === "running" ? "bg-blue-100 text-blue-700" : "bg-red-100 text-red-700"}`}>
                        {(run.status ?? "unknown").toUpperCase()}
                      </div>
                      <div className="flex-1">
                        <div className="text-sm font-medium">{run.totalScenariosRun} scenarios</div>
                        <div className="text-xs text-gray-500 dark:text-gray-400">{run.startedAt && !isNaN(new Date(run.startedAt).getTime()) ? new Date(run.startedAt).toLocaleString() : "—"}</div>
                      </div>
                      <div className="text-right">
                        <div className={`text-2xl font-bold ${coverageColor(run.overallCoverageScore)}`}>{run.overallCoverageScore?.toFixed(0)}%</div>
                        <div className="text-xs text-gray-500 dark:text-gray-400">{run.detectedCount}✓ {run.partialCount}~ {run.missedCount}✗</div>
                      </div>
                      <ChevronRight className="h-4 w-4 text-gray-500 dark:text-gray-400" />
                    </div>
                  </CardContent>
                </Card>
              ))}
            </TabsContent>
          </Tabs>
        </div>
      </div>
    </div>
  );
}

export default function PurpleTeam() {
  return (
    <RoleGuard minimum="analyst" fallback="page">
      <PurpleTeamBoundary>
        <PurpleTeamInner />
      </PurpleTeamBoundary>
    </RoleGuard>
  );
}

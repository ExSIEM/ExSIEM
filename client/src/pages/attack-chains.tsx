import { useState, useEffect, useRef } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Progress } from "@/components/ui/progress";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useToast } from "@/hooks/use-toast";
import { useLocation, useSearch } from "wouter";
import { apiJson } from "@/lib/queryClient";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";
import {
  Shield,
  AlertTriangle,
  TrendingUp,
  Activity,
  ChevronDown,
  ChevronRight,
  RefreshCw,
  Eye,
  Link2,
  XCircle,
  Loader2,
  Target,
  Globe,
  Server,
  Clock,
  Brain,
  Zap,
  Search,
} from "lucide-react";

// ── Types ─────────────────────────────────────────────────────────────────────

interface ObservedTechnique {
  tacticId: string;
  techniqueId: string;
  techniqueName: string;
  firstSeen: string;
  lastSeen: string;
  evidence: string[];
}

interface PredictedMove {
  tacticId: string;
  tacticName: string;
  probability: number;
  reasoning: string;
  defenseRecommendations: string[];
}

interface AttackChain {
  id: string;
  chainName: string;
  status: "active" | "resolved" | "monitoring";
  confidence: number;
  observedTactics: string[];
  observedTechniques: ObservedTechnique[];
  predictedNextTactics: PredictedMove[];
  sourceIps: string[];
  targetAssets: string[];
  firstObservedAt: string;
  lastActivityAt: string;
  resolvedAt?: string;
  alertIds: string[];
  offenseId?: string;
  attackerProfile: string;
  killChainProgress: number;
  createdAt: string;
  updatedAt: string;
}

// ── MITRE Kill Chain Layout ───────────────────────────────────────────────────

const KILL_CHAIN_TACTICS = [
  { id: "TA0043", name: "Recon",     shortName: "RC" },
  { id: "TA0042", name: "Resource Dev", shortName: "RD" },
  { id: "TA0001", name: "Init Access",  shortName: "IA" },
  { id: "TA0002", name: "Execution",    shortName: "EX" },
  { id: "TA0003", name: "Persistence",  shortName: "PS" },
  { id: "TA0004", name: "Priv Esc",     shortName: "PE" },
  { id: "TA0005", name: "Def Evasion",  shortName: "DE" },
  { id: "TA0006", name: "Cred Access",  shortName: "CA" },
  { id: "TA0007", name: "Discovery",    shortName: "DI" },
  { id: "TA0008", name: "Lateral Mv",   shortName: "LM" },
  { id: "TA0009", name: "Collection",   shortName: "CO" },
  { id: "TA0011", name: "C2",           shortName: "C2" },
  { id: "TA0010", name: "Exfiltration", shortName: "XF" },
  { id: "TA0040", name: "Impact",       shortName: "IM" },
];

// ── Helpers ───────────────────────────────────────────────────────────────────

const statusColors: Record<string, string> = {
  active:     "bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200",
  monitoring: "bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200",
  resolved:   "bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200",
};

const profileColors: Record<string, string> = {
  nation_state:     "bg-red-600 text-zinc-50",
  organized_crime:  "bg-orange-600 text-zinc-50",
  hacktivism:       "bg-purple-600 text-zinc-50",
  insider:          "bg-yellow-600 text-black",
  opportunistic:    "bg-blue-600 text-zinc-50",
  unknown:          "bg-muted text-foreground",
};

const profileLabels: Record<string, string> = {
  nation_state:    "Nation State",
  organized_crime: "Organized Crime",
  hacktivism:      "Hacktivism",
  insider:         "Insider Threat",
  opportunistic:   "Opportunistic",
  unknown:         "Unknown",
};

function timeAgo(dateStr: string): string {
  const diff = Date.now() - new Date(dateStr).getTime();
  const mins = Math.floor(diff / 60000);
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

// ── Kill Chain Progress Bar ───────────────────────────────────────────────────

function KillChainBar({ observedTactics, predictedTactics }: {
  observedTactics: string[];
  predictedTactics: PredictedMove[];
}) {
  const observedSet = new Set(observedTactics);
  const predictedSet = new Set(predictedTactics.map((p) => p.tacticId));

  return (
    <div className="flex gap-0.5 mt-2">
      {KILL_CHAIN_TACTICS.map((tactic) => {
        const isObserved  = observedSet.has(tactic.id);
        const isPredicted = !isObserved && predictedSet.has(tactic.id);

        let cellClass = "flex-1 h-6 rounded-sm flex items-center justify-center text-[9px] font-bold transition-colors ";
        if (isObserved)  cellClass += "bg-red-600 text-zinc-50";
        else if (isPredicted) cellClass += "bg-orange-400 text-orange-950 animate-pulse";
        else cellClass += "bg-muted text-muted-foreground";

        return (
          <div key={tactic.id} className={cellClass} title={tactic.name}>
            {tactic.shortName}
          </div>
        );
      })}
    </div>
  );
}

// ── Chain Card ────────────────────────────────────────────────────────────────

function ChainCard({ chain, onViewDetails }: { chain: AttackChain; onViewDetails: (c: AttackChain) => void }) {
  const topPredictions = (chain.predictedNextTactics ?? [])
    .filter((p): p is PredictedMove => !!p && typeof p === "object")
    .slice(0, 3);
  const observedTacticNames = (chain.observedTactics ?? [])
    .map((id) => KILL_CHAIN_TACTICS.find((t) => t.id === id)?.name)
    .filter(Boolean) as string[];

  return (
    <Card className="border-l-4 border-l-red-500 hover:shadow-md transition-shadow">
      <CardHeader className="pb-2">
        <div className="flex items-start justify-between gap-2">
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <h3 className="font-semibold text-sm truncate">{chain.chainName}</h3>
              <Badge className={`text-xs ${statusColors[chain.status] ?? statusColors.active}`}>
                {chain.status}
              </Badge>
              <Badge className={`text-xs ${profileColors[chain.attackerProfile] ?? profileColors.unknown}`}>
                {profileLabels[chain.attackerProfile] ?? chain.attackerProfile}
              </Badge>
            </div>
            <div className="flex items-center gap-3 mt-1 text-xs text-muted-foreground">
              <span className="flex items-center gap-1">
                <Clock className="h-3 w-3" />
                Last: {timeAgo(chain.lastActivityAt)}
              </span>
              <span>{chain.alertIds?.length ?? 0} alerts</span>
            </div>
          </div>
          <div className="text-right shrink-0">
            <div className="text-xs text-muted-foreground mb-1">Confidence</div>
            <div className="font-bold text-sm">{Math.round(chain.confidence)}%</div>
          </div>
        </div>
        <Progress value={chain.confidence} className="h-1.5 mt-1" />
      </CardHeader>

      <CardContent className="space-y-3 pt-0">
        {/* Kill chain bar */}
        <div>
          <div className="flex items-center justify-between text-xs text-muted-foreground mb-1">
            <span>Kill Chain Progress</span>
            <span className="font-medium">{chain.killChainProgress}%</span>
          </div>
          <KillChainBar
            observedTactics={chain.observedTactics ?? []}
            predictedTactics={chain.predictedNextTactics ?? []}
          />
          <div className="flex gap-3 mt-1 text-[10px] text-muted-foreground">
            <span className="flex items-center gap-1"><span className="w-2 h-2 bg-red-600 rounded-sm inline-block" /> Observed</span>
            <span className="flex items-center gap-1"><span className="w-2 h-2 bg-orange-400 rounded-sm inline-block" /> Predicted</span>
            <span className="flex items-center gap-1"><span className="w-2 h-2 bg-muted-foreground/40 rounded-sm inline-block" /> Not seen</span>
          </div>
        </div>

        {/* Observed tactics */}
        {observedTacticNames.length > 0 && (
          <div>
            <div className="text-xs font-medium text-muted-foreground mb-1">OBSERVED TACTICS</div>
            <div className="flex flex-wrap gap-1">
              {observedTacticNames.map((name) => (
                <Badge key={name} variant="secondary" className="text-[10px] bg-red-50 dark:bg-red-950 text-red-700 dark:text-red-300 border border-red-200 dark:border-red-800">
                  {name}
                </Badge>
              ))}
            </div>
          </div>
        )}

        {/* Predicted next moves */}
        {topPredictions.length > 0 && (
          <div className="bg-orange-50 dark:bg-orange-950/30 rounded-md p-2 border border-orange-200 dark:border-orange-800">
            <div className="text-xs font-semibold text-orange-700 dark:text-orange-300 mb-2 flex items-center gap-1">
              <Zap className="h-3 w-3" />
              PREDICTED NEXT
            </div>
            <div className="space-y-1.5">
              {topPredictions.map((pred) => (
                <div key={pred.tacticId} className="text-xs">
                  <div className="flex items-center gap-2">
                    <span className="font-bold text-orange-600 dark:text-orange-400 min-w-[30px]">
                      {pred.probability}%
                    </span>
                    <span className="font-medium">{pred.tacticName}</span>
                  </div>
                  {pred.defenseRecommendations?.[0] && (
                    <div className="text-muted-foreground pl-[38px] text-[10px] truncate">
                      Defense: {pred.defenseRecommendations[0]}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        {/* IPs + Assets */}
        <div className="flex gap-4 text-xs">
          {chain.sourceIps && chain.sourceIps.length > 0 && (
            <div>
              <div className="text-muted-foreground mb-0.5 flex items-center gap-1">
                <Globe className="h-3 w-3" /> Source IPs
              </div>
              <div className="flex flex-wrap gap-1">
                {chain.sourceIps.slice(0, 3).map((ip) => (
                  <code key={ip} className="bg-muted rounded px-1 py-0.5 text-[10px]">{ip}</code>
                ))}
                {chain.sourceIps.length > 3 && (
                  <span className="text-muted-foreground text-[10px]">+{chain.sourceIps.length - 3}</span>
                )}
              </div>
            </div>
          )}
          {chain.targetAssets && chain.targetAssets.length > 0 && (
            <div>
              <div className="text-muted-foreground mb-0.5 flex items-center gap-1">
                <Server className="h-3 w-3" /> Targets
              </div>
              <div className="flex flex-wrap gap-1">
                {chain.targetAssets.slice(0, 3).map((asset) => (
                  <code key={asset} className="bg-muted rounded px-1 py-0.5 text-[10px]">{asset}</code>
                ))}
                {chain.targetAssets.length > 3 && (
                  <span className="text-muted-foreground text-[10px]">+{chain.targetAssets.length - 3}</span>
                )}
              </div>
            </div>
          )}
        </div>

        <Button size="sm" variant="outline" className="w-full" onClick={() => onViewDetails(chain)}>
          <Eye className="h-3 w-3 mr-1" />
          View Details
        </Button>
      </CardContent>
    </Card>
  );
}

// ── Chain Detail Dialog ───────────────────────────────────────────────────────

function ChainDetailDialog({ chain, open, onClose }: {
  chain: AttackChain | null;
  open: boolean;
  onClose: () => void;
}) {
  const { toast } = useToast();
  const [, setLocation] = useLocation();
  const queryClient = useQueryClient();

  const dismissMutation = useMutation({
    mutationFn: (id: string) =>
      apiJson(`/api/attack-chains/${id}/status`, "PATCH", { status: "resolved" }),
    onSuccess: () => {
      toast({ title: "Chain dismissed", description: "Attack chain marked as resolved." });
      queryClient.invalidateQueries({ queryKey: ["/api/attack-chains"] });
      onClose();
    },
    onError: (e: any) => {
      toast({ title: "Dismiss failed", description: e?.message || "Could not dismiss attack chain.", variant: "destructive" });
    },
  });

  if (!chain) return null;

  const sortedTechniques = [...(chain.observedTechniques ?? [])]
    .filter((t): t is ObservedTechnique => !!t && typeof t === "object")
    .sort((a, b) => new Date(a.firstSeen).getTime() - new Date(b.firstSeen).getTime());
  const predictedMoves = (chain.predictedNextTactics ?? [])
    .filter((p): p is PredictedMove => !!p && typeof p === "object");

  return (
    <Dialog open={open} onOpenChange={onClose}>
      <DialogContent className="max-w-3xl max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Shield className="h-5 w-5 text-red-500" />
            {chain.chainName}
          </DialogTitle>
        </DialogHeader>

        <Tabs defaultValue="timeline">
          <TabsList className="grid grid-cols-3">
            <TabsTrigger value="timeline">Timeline</TabsTrigger>
            <TabsTrigger value="predictions">Predictions</TabsTrigger>
            <TabsTrigger value="intel">Intel</TabsTrigger>
          </TabsList>

          <TabsContent value="timeline" className="space-y-3 mt-3">
            <div className="text-sm text-muted-foreground">
              Observed techniques in chronological order
            </div>
            {sortedTechniques.length === 0 ? (
              <div className="text-center text-muted-foreground py-6 text-sm">No technique details recorded yet.</div>
            ) : (
              <div className="space-y-2">
                {sortedTechniques.map((tech, idx) => (
                  <div key={`${tech.techniqueId}-${idx}`} className="flex gap-3 items-start">
                    <div className="shrink-0 w-16 text-[10px] text-muted-foreground text-right pt-1">
                      {tech.firstSeen && !isNaN(new Date(tech.firstSeen).getTime()) ? new Date(tech.firstSeen).toLocaleTimeString() : "—"}
                    </div>
                    <div className="flex-1 border-l-2 border-red-300 pl-3 pb-3">
                      <div className="flex items-center gap-2">
                        <code className="text-xs bg-muted rounded px-1">{tech.techniqueId}</code>
                        <span className="text-sm font-medium">{tech.techniqueName}</span>
                        <Badge variant="outline" className="text-[10px]">
                          {KILL_CHAIN_TACTICS.find((t) => t.id === tech.tacticId)?.name ?? tech.tacticId}
                        </Badge>
                      </div>
                      {(tech.evidence?.length ?? 0) > 0 && (
                        <div className="text-[10px] text-muted-foreground mt-1">
                          {tech.evidence.length} evidence item(s)
                        </div>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </TabsContent>

          <TabsContent value="predictions" className="space-y-3 mt-3">
            {predictedMoves.length === 0 ? (
              <div className="text-center text-muted-foreground py-6 text-sm">No predictions available.</div>
            ) : (
              <div className="space-y-4">
                {predictedMoves.map((pred) => (
                  <Card key={pred.tacticId} className="border-orange-200 dark:border-orange-800">
                    <CardContent className="pt-3 pb-3">
                      <div className="flex items-center justify-between mb-2">
                        <h4 className="font-semibold text-sm">{pred.tacticName}</h4>
                        <span className="text-lg font-bold text-orange-500">{pred.probability}%</span>
                      </div>
                      <p className="text-xs text-muted-foreground mb-2">{pred.reasoning}</p>
                      <div>
                        <div className="text-xs font-medium mb-1">Defense Recommendations:</div>
                        <ul className="space-y-1">
                          {(pred.defenseRecommendations ?? []).map((rec, i) => (
                            <li key={`${rec.slice(0, 20)}-${i}`} className="text-xs text-muted-foreground flex items-start gap-1">
                              <Shield className="h-3 w-3 shrink-0 mt-0.5 text-blue-500" />
                              {rec}
                            </li>
                          ))}
                        </ul>
                      </div>
                    </CardContent>
                  </Card>
                ))}
              </div>
            )}
          </TabsContent>

          <TabsContent value="intel" className="space-y-4 mt-3">
            <div className="grid grid-cols-2 gap-4 text-sm">
              <div>
                <div className="font-medium mb-1 flex items-center gap-1"><Globe className="h-3.5 w-3.5" /> Source IPs</div>
                {(chain.sourceIps ?? []).length === 0 ? (
                  <span className="text-muted-foreground text-xs">None detected</span>
                ) : (
                  <div className="space-y-1">
                    {chain.sourceIps.map((ip) => (
                      <div key={ip} className="flex items-center justify-between gap-2">
                        <code className="text-xs bg-muted rounded px-1 py-0.5">{ip}</code>
                        <Badge variant="outline" className="text-[10px]">TI: pending</Badge>
                      </div>
                    ))}
                  </div>
                )}
              </div>
              <div>
                <div className="font-medium mb-1 flex items-center gap-1"><Server className="h-3.5 w-3.5" /> Target Assets</div>
                {(chain.targetAssets ?? []).length === 0 ? (
                  <span className="text-muted-foreground text-xs">None identified</span>
                ) : (
                  <div className="space-y-1">
                    {chain.targetAssets.map((asset) => (
                      <code key={asset} className="block text-xs bg-muted rounded px-1 py-0.5">{asset}</code>
                    ))}
                  </div>
                )}
              </div>
            </div>

            <div>
              <div className="font-medium mb-1 text-sm">Contributing Alerts</div>
              <div className="text-xs text-muted-foreground">
                {chain.alertIds?.length ?? 0} alert(s) contributed to this chain
              </div>
              <div className="flex flex-wrap gap-1 mt-1">
                {(chain.alertIds ?? []).slice(0, 10).map((id) => (
                  <code key={id} className="text-[10px] bg-muted rounded px-1">{id.slice(0, 8)}…</code>
                ))}
                {(chain.alertIds?.length ?? 0) > 10 && (
                  <span className="text-[10px] text-muted-foreground">
                    +{(chain.alertIds?.length ?? 0) - 10} more
                  </span>
                )}
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2 text-xs">
              <div className="bg-muted rounded p-2">
                <div className="text-muted-foreground">First Observed</div>
                <div className="font-medium">{chain.firstObservedAt && !isNaN(new Date(chain.firstObservedAt).getTime()) ? new Date(chain.firstObservedAt).toLocaleString() : "—"}</div>
              </div>
              <div className="bg-muted rounded p-2">
                <div className="text-muted-foreground">Last Activity</div>
                <div className="font-medium">{chain.lastActivityAt && !isNaN(new Date(chain.lastActivityAt).getTime()) ? new Date(chain.lastActivityAt).toLocaleString() : "—"}</div>
              </div>
            </div>

            <div className="flex gap-2 mt-2">
              {chain.offenseId ? (
                <Button
                  size="sm"
                  variant="outline"
                  className="gap-1"
                  onClick={() => {
                    onClose();
                    setLocation(`/offenses/${chain.offenseId}`);
                  }}
                >
                  <Link2 className="h-3.5 w-3.5" />
                  View Offense
                </Button>
              ) : (
                <Button
                  size="sm"
                  variant="outline"
                  className="gap-1"
                  onClick={() => {
                    onClose();
                    setLocation("/offenses");
                  }}
                  title="Opens the offense queue. Linking this chain to an existing offense from here is not available yet."
                >
                  <Link2 className="h-3.5 w-3.5" />
                  Browse Offenses
                </Button>
              )}
              <Button
                size="sm"
                variant="outline"
                className="gap-1 text-red-600 border-red-200 hover:bg-red-50"
                onClick={() => dismissMutation.mutate(chain.id)}
                disabled={dismissMutation.isPending}
              >
                {dismissMutation.isPending ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <XCircle className="h-3.5 w-3.5" />
                )}
                Dismiss Chain
              </Button>
            </div>
          </TabsContent>
        </Tabs>
      </DialogContent>
    </Dialog>
  );
}

// ── Main Page ─────────────────────────────────────────────────────────────────

/** SQL-counted chain totals from GET /api/attack-chains (`stats`). */
interface ChainStats {
  total: number; active: number; monitoring: number; resolved: number;
  critical: number; avgProgress: number; totalPredictions: number;
}

export default function AttackChains() {
  const [selectedChain, setSelectedChain] = useState<AttackChain | null>(null);
  const [showResolved, setShowResolved] = useState(false);
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: chains = [], isLoading, isError: chainsError, refetch } = useQuery<any, Error, AttackChain[]>({
    // status=all — the server defaults to active-only, so the monitoring and
    // resolved buckets were always empty (the "Resolved Chains" section could
    // never render, and dismissing a chain made it vanish instead of moving).
    queryKey: ["/api/attack-chains", "all"],
    queryFn: () => apiJson("/api/attack-chains?status=all"),
    select: (data: any) => Array.isArray(data) ? data : (data?.chains ?? []),
    refetchInterval: 60_000,
  });

  // Same queryKey as above, so React Query serves both from one cached response
  // — no second network request. The headline cards read these SQL-counted
  // totals rather than folding over `chains`, which the server caps at 200
  // (lastActivityAt DESC): past that cap "Active Chains" counted only the
  // active chains among the 200 most recently touched, and the average and the
  // prediction sum covered that same arbitrary window.
  const { data: chainStats } = useQuery<any, Error, ChainStats | undefined>({
    queryKey: ["/api/attack-chains", "all"],
    queryFn: () => apiJson("/api/attack-chains?status=all"),
    select: (data: any) => data?.stats,
    refetchInterval: 60_000,
  });

  const analyzeMutation = useMutation({
    mutationFn: () => apiJson("/api/attack-chains/analyze", "POST", {}),
    onSuccess: (data: any) => {
      // The route awaits the analysis and answers with the active chain count —
      // it has finished by the time this runs, so refresh now (no 3-second guess).
      void queryClient.invalidateQueries({ queryKey: ["/api/attack-chains"] });
      toast({ title: "Analysis complete", description: `${data?.activeChains ?? 0} active chain${data?.activeChains === 1 ? "" : "s"} after this run.` });
    },
    onError: (err: any) => {
      toast({ title: "Analysis failed", description: err?.message || 'Operation failed', variant: "destructive" });
    },
  });

  // Deep link: /attack-chains?chain=<id> — the SOC Command Center's "View" on a
  // chain used to land here on the unopened list. Open that chain's details once
  // the list has loaded, once per id (closing the dialog must not reopen it).
  const search = useSearch();
  const wantedChain = new URLSearchParams(search).get("chain");
  const openedFromLink = useRef<string | null>(null);
  useEffect(() => {
    if (!wantedChain || openedFromLink.current === wantedChain) return;
    const hit = chains.find((c) => c.id === wantedChain);
    if (hit) { openedFromLink.current = wantedChain; setSelectedChain(hit); }
  }, [wantedChain, chains]);

  const activeChains   = chains.filter((c) => c.status === "active");
  const monitoringChains = chains.filter((c) => c.status === "monitoring");
  const resolvedChains = chains.filter((c) => c.status === "resolved");
  // criticalChains / avgProgress / totalPredictions used to live here, folded over
  // the capped `chains` array. They are counted in SQL now and arrive as
  // `chainStats`; deliberately not recreated locally so the capped fold cannot
  // creep back in. activeChains/monitoringChains/resolvedChains below remain —
  // they drive the visible LISTS, where showing a page is correct.

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="flex h-screen overflow-hidden">
        <SIEMNavigation title="Attack Chain Predictor" />

        <div className="flex-1 flex flex-col overflow-hidden">
          {/* Header */}
          <div className="border-b px-6 py-4 flex items-center justify-between shrink-0">
            <div>
              <h1 className="text-xl font-bold flex items-center gap-2">
                <Brain className="h-6 w-6 text-red-500" />
                Attack Chain Predictor
              </h1>
              <p className="text-sm text-muted-foreground">
                MITRE ATT&amp;CK kill chain analysis with predictive next-move modeling
              </p>
            </div>
            <div className="flex gap-2">
              <Button
                size="sm"
                variant="outline"
                onClick={() => refetch()}
                className="gap-1"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Refresh
              </Button>
              <Button
                size="sm"
                onClick={() => analyzeMutation.mutate()}
                disabled={analyzeMutation.isPending}
                className="gap-1 bg-red-600 hover:bg-red-700"
              >
                {analyzeMutation.isPending ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Search className="h-3.5 w-3.5" />
                )}
                Run Analysis
              </Button>
            </div>
          </div>

          {/* Stats Bar */}
          <div className="grid grid-cols-4 gap-4 px-6 py-4 border-b shrink-0">
            <Card>
              <CardContent className="pt-4 pb-4">
                <div className="flex items-center justify-between">
                  <div>
                    <div className="text-2xl font-bold text-red-600">{chainStats?.active ?? "—"}</div>
                    <div className="text-xs text-muted-foreground">Active Chains</div>
                  </div>
                  <Activity className="h-8 w-8 text-red-400 opacity-60" />
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardContent className="pt-4 pb-4">
                <div className="flex items-center justify-between">
                  <div>
                    <div className="text-2xl font-bold text-orange-600">{chainStats?.critical ?? "—"}</div>
                    <div className="text-xs text-muted-foreground">Critical Chains (&ge;50%)</div>
                  </div>
                  <AlertTriangle className="h-8 w-8 text-orange-400 opacity-60" />
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardContent className="pt-4 pb-4">
                <div className="flex items-center justify-between">
                  <div>
                    <div className="text-2xl font-bold">{chainStats ? `${chainStats.avgProgress}%` : "—"}</div>
                    <div className="text-xs text-muted-foreground">Avg Kill Chain Progress</div>
                  </div>
                  <TrendingUp className="h-8 w-8 text-blue-400 opacity-60" />
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardContent className="pt-4 pb-4">
                <div className="flex items-center justify-between">
                  <div>
                    <div className="text-2xl font-bold text-yellow-600">{chainStats?.totalPredictions ?? "—"}</div>
                    <div className="text-xs text-muted-foreground">Predicted Next Actions</div>
                  </div>
                  <Zap className="h-8 w-8 text-yellow-400 opacity-60" />
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Chains Content */}
          <div className="flex-1 overflow-auto">
          <PageContainer wide className="py-4">
            {isLoading ? (
              <div className="flex items-center justify-center py-20">
                <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" />
              </div>
            ) : chainsError ? (
              <div className="flex items-center justify-center py-20 text-red-500">
                <p>Failed to load attack chains. Please refresh the page.</p>
              </div>
            ) : (
              <>
                {/* Active Chains */}
                <div>
                  <h2 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide mb-3">
                    Active & Monitoring ({activeChains.length + monitoringChains.length})
                  </h2>
                  {activeChains.length + monitoringChains.length === 0 ? (
                    <Card>
                      <CardContent className="py-12 text-center text-muted-foreground">
                        <Shield className="h-10 w-10 mx-auto mb-3 opacity-30" />
                        <div className="font-medium">No active attack chains detected</div>
                        <div className="text-sm mt-1">Run an analysis to discover attack patterns from recent alerts.</div>
                        <Button
                          size="sm"
                          className="mt-4 bg-red-600 hover:bg-red-700"
                          onClick={() => analyzeMutation.mutate()}
                          disabled={analyzeMutation.isPending}
                        >
                          Run Analysis Now
                        </Button>
                      </CardContent>
                    </Card>
                  ) : (
                    <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-3 gap-4">
                      {[...activeChains, ...monitoringChains].map((chain) => (
                        <ChainCard
                          key={chain.id}
                          chain={chain}
                          onViewDetails={setSelectedChain}
                        />
                      ))}
                    </div>
                  )}
                </div>

                {/* Resolved Chains (collapsible) */}
                {resolvedChains.length > 0 && (
                  <div>
                    <button
                      className="flex items-center gap-2 text-sm font-semibold text-muted-foreground uppercase tracking-wide mb-3 hover:text-foreground transition-colors"
                      onClick={() => setShowResolved(!showResolved)}
                    >
                      {showResolved ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                      Resolved Chains ({resolvedChains.length})
                    </button>
                    {showResolved && (
                      <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-3 gap-4 opacity-60">
                        {resolvedChains.map((chain) => (
                          <ChainCard
                            key={chain.id}
                            chain={chain}
                            onViewDetails={setSelectedChain}
                          />
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </>
            )}
          </PageContainer>
          </div>
        </div>

        {/* Detail Dialog */}
        <ChainDetailDialog
          chain={selectedChain}
          open={!!selectedChain}
          onClose={() => setSelectedChain(null)}
        />
      </div>
    </RoleGuard>
  );
}

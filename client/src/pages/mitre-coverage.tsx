// INTEGRATION: import MitreCoverage from "@/pages/mitre-coverage";
import { RoleGuard } from "@/components/RoleGuard";
// <Route path="/mitre-coverage" component={MitreCoverage} />

import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import SIEMNavigation from "@/components/SIEMNavigation";
import {
  Shield,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Download,
  TrendingUp,
  Plus,
  Target,
  Loader2,
  RefreshCw,
} from "lucide-react";
import { useLocation } from "wouter";

// ─── Types ────────────────────────────────────────────────────────────────────

interface TechniqueData {
  id: string;
  name: string;
  covered: boolean;
  alertCount: number;
  ruleCount: number;
  lastDetected: string | null;
}

interface TacticData {
  id: string;
  name: string;
  techniques: TechniqueData[];
}

interface CoverageSummary {
  totalTechniques: number;
  coveredTechniques: number;
  coveragePercent: number;
  criticalGaps: string[];
  strongCoverage: string[];
}

interface CoverageResponse {
  tactics: TacticData[];
  summary: CoverageSummary;
}

interface GapData {
  id: string;
  name: string;
  tacticId: string;
  tacticName: string;
  kevPriority: number;
  recommendedRuleType: string;
}

interface GapsResponse {
  gaps: GapData[];
}

// ─── Colour helpers ───────────────────────────────────────────────────────────

function techniqueColor(tech: TechniqueData): string {
  if (!tech.covered) return "#dc2626";                      // red   — gap
  if (tech.ruleCount > 0 && tech.alertCount === 0) return "#2563eb"; // blue  — rule, no recent hits
  if (tech.alertCount >= 6) return "#16a34a";              // green — strong
  if (tech.alertCount >= 1) return "#ca8a04";              // yellow — light coverage
  return "#2563eb";
}

// Pick black or white text for best contrast on a given cell background,
// so light cells (amber/green) get dark text instead of low-contrast white.
function textColorFor(hex: string): string {
  const c = hex.replace("#", "");
  const toLin = (v: number) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  };
  const r = parseInt(c.slice(0, 2), 16);
  const g = parseInt(c.slice(2, 4), 16);
  const b = parseInt(c.slice(4, 6), 16);
  const L = 0.2126 * toLin(r) + 0.7152 * toLin(g) + 0.0722 * toLin(b);
  return L > 0.179 ? "#0a0f1a" : "#ffffff";
}

function coverageLabel(tech: TechniqueData): string {
  if (!tech.covered) return "Not covered";
  if (tech.alertCount >= 6) return "Strong";
  if (tech.alertCount >= 1) return "Partial";
  return "Rule only";
}

function formatDate(iso: string | null): string {
  if (!iso) return "Never";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return "—";
  return d.toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" });
}

// ─── Technique Cell ───────────────────────────────────────────────────────────

function TechniqueCell({ tech }: { tech: TechniqueData }) {
  const bg = techniqueColor(tech);
  const shortName = tech.name.length > 18 ? tech.name.slice(0, 16) + "…" : tech.name;
  const [, navigate] = useLocation();

  return (
    <TooltipProvider delayDuration={150}>
      <Tooltip>
        <TooltipTrigger asChild>
          <div
            className="flex flex-col justify-center px-1.5 rounded cursor-pointer hover:opacity-80 transition-opacity select-none"
            style={{
              backgroundColor: bg,
              height: "28px",
              minWidth: "80px",
              fontSize: "10px",
              lineHeight: "12px",
              color: textColorFor(bg),
            }}
          >
            <span className="font-mono font-bold truncate">{tech.id}</span>
            <span className="truncate opacity-90">{shortName}</span>
          </div>
        </TooltipTrigger>
        <TooltipContent side="right" className="max-w-xs z-50 bg-card border border-border shadow-xl">
          <div className="space-y-1.5 text-sm">
            <p className="font-semibold text-foreground">{tech.id} — {tech.name}</p>
            <p className="text-muted-foreground">
              Status: <span style={{ color: bg }}>{coverageLabel(tech)}</span>
            </p>
            <p className="text-muted-foreground">Alerts (30d): <span className="text-foreground font-medium">{tech.alertCount}</span></p>
            <p className="text-muted-foreground">Active rules: <span className="text-foreground font-medium">{tech.ruleCount}</span></p>
            <p className="text-muted-foreground">Last detected: <span className="text-foreground font-medium">{formatDate(tech.lastDetected)}</span></p>
            {!tech.covered && (
              <Button
                size="sm"
                variant="outline"
                className="mt-1 w-full text-xs h-6"
                onClick={() => navigate(`/correlation-rules?mitre=${tech.id}`)}
              >
                <Plus className="h-3 w-3 mr-1" /> Add Detection Rule
              </Button>
            )}
          </div>
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
}

// ─── Summary Card ─────────────────────────────────────────────────────────────

function SummaryCard({
  title,
  value,
  subtitle,
  icon: Icon,
  color,
}: {
  title: string;
  value: string | number;
  subtitle?: string;
  icon: React.ComponentType<{ className?: string }>;
  color: string;
}) {
  return (
    <Card className="bg-card border-border">
      <CardContent className="pt-4 pb-4">
        <div className="flex items-start justify-between">
          <div>
            <p className="text-xs text-muted-foreground uppercase tracking-wider mb-1">{title}</p>
            <p className={`text-3xl font-bold ${color}`}>{value}</p>
            {subtitle && <p className="text-xs text-muted-foreground mt-1">{subtitle}</p>}
          </div>
          <div className="p-2 rounded-lg bg-muted">
            <Icon className={`h-5 w-5 ${color}`} />
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

// ─── Colour legend ────────────────────────────────────────────────────────────

function ColorLegend() {
  const items = [
    { color: "#16a34a", label: "Strong (6+ alerts/30d)" },
    { color: "#ca8a04", label: "Partial (1-5 alerts/30d)" },
    { color: "#2563eb", label: "Rule only (no recent hits)" },
    { color: "#dc2626", label: "Not covered (gap)" },
  ];

  return (
    <div className="flex flex-wrap gap-3 text-xs text-muted-foreground">
      {items.map((item) => (
        <div key={item.color} className="flex items-center gap-1.5">
          <div className="w-4 h-3 rounded-sm" style={{ backgroundColor: item.color }} />
          <span>{item.label}</span>
        </div>
      ))}
    </div>
  );
}

// ─── Heatmap ──────────────────────────────────────────────────────────────────

function MitreHeatmap({ tactics }: { tactics: TacticData[] }) {
  const maxTechCount = Math.max(...tactics.map((t) => t.techniques.length));

  return (
    <div className="overflow-x-auto">
      <div
        className="grid gap-1.5 min-w-max"
        style={{
          gridTemplateColumns: `repeat(${tactics.length}, 90px)`,
        }}
      >
        {/* Tactic headers */}
        {tactics.map((tactic) => {
          const covered = tactic.techniques.filter((t) => t.covered).length;
          const pct = tactic.techniques.length > 0 ? Math.round((covered / tactic.techniques.length) * 100) : 0;
          return (
            <div key={tactic.id} className="flex flex-col gap-0.5">
              <div className="text-center">
                <p className="text-[10px] font-bold text-cyan-600 dark:text-cyan-400 truncate" title={tactic.name}>{tactic.name}</p>
                <p className="text-[9px] text-muted-foreground">{tactic.id}</p>
                <div className="h-1 mt-1 bg-muted rounded-full overflow-hidden">
                  <div
                    className="h-full rounded-full bg-cyan-500"
                    style={{ width: `${pct}%` }}
                  />
                </div>
                <p className="text-[9px] text-muted-foreground mt-0.5">{pct}%</p>
              </div>
            </div>
          );
        })}

        {/* Technique cells */}
        {Array.from({ length: maxTechCount }).map((_, rowIdx) => (
          tactics.map((tactic) => {
            const tech = tactic.techniques[rowIdx];
            if (!tech) {
              return (
                <div key={`${tactic.id}-empty-${rowIdx}`} style={{ height: "28px" }} />
              );
            }
            return (
              <TechniqueCell key={`${tactic.id}-${tech.id}`} tech={tech} />
            );
          })
        ))}
      </div>
    </div>
  );
}

// ─── Gaps table ───────────────────────────────────────────────────────────────

function GapsTable({ gaps }: { gaps: GapData[] }) {
  const [, navigate] = useLocation();

  if (gaps.length === 0) {
    return (
      <div className="text-center py-12 text-muted-foreground">
        <CheckCircle2 className="h-12 w-12 mx-auto mb-3 text-green-500 opacity-60" />
        <p className="text-lg font-medium">No gaps detected</p>
        <p className="text-sm">All techniques have at least one rule or recent detection</p>
      </div>
    );
  }

  const priority = (kev: number) => {
    if (kev >= 8) return { label: "Critical", class: "bg-red-500/20 text-red-400 border-red-500/30" };
    if (kev >= 6) return { label: "High",     class: "bg-orange-500/20 text-orange-400 border-orange-500/30" };
    if (kev >= 4) return { label: "Medium",   class: "bg-yellow-500/20 text-yellow-400 border-yellow-500/30" };
    return { label: "Low", class: "bg-gray-500/20 text-muted-foreground border-gray-500/30" };
  };

  return (
    <div className="overflow-x-auto">
      <Table>
        <TableHeader>
          <TableRow className="border-border">
            <TableHead className="text-muted-foreground">Technique</TableHead>
            <TableHead className="text-muted-foreground">Tactic</TableHead>
            <TableHead className="text-muted-foreground">CISA Priority</TableHead>
            <TableHead className="text-muted-foreground">Recommended Rule</TableHead>
            <TableHead className="text-muted-foreground text-right">Action</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {gaps.slice(0, 50).map((gap) => {
            const p = priority(gap.kevPriority);
            return (
              <TableRow key={gap.id} className="border-border hover:bg-muted/40">
                <TableCell>
                  <div>
                    <p className="font-mono text-sm text-cyan-600 dark:text-cyan-400">{gap.id}</p>
                    <p className="text-xs text-muted-foreground">{gap.name}</p>
                  </div>
                </TableCell>
                <TableCell>
                  <div>
                    <p className="text-sm text-muted-foreground">{gap.tacticName}</p>
                    <p className="text-xs text-muted-foreground">{gap.tacticId}</p>
                  </div>
                </TableCell>
                <TableCell>
                  {gap.kevPriority > 0 ? (
                    <Badge className={`border text-xs ${p.class}`}>{p.label} ({gap.kevPriority}/10)</Badge>
                  ) : (
                    <span className="text-xs text-muted-foreground">—</span>
                  )}
                </TableCell>
                <TableCell>
                  <p className="text-xs text-muted-foreground">{gap.recommendedRuleType}</p>
                </TableCell>
                <TableCell className="text-right">
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 text-xs border-border hover:border-cyan-500 hover:text-cyan-400"
                    onClick={() => navigate(`/correlation-rules?mitre=${gap.id}`)}
                  >
                    <Plus className="h-3 w-3 mr-1" /> Create Rule
                  </Button>
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </div>
  );
}

// ─── Strong coverage table ────────────────────────────────────────────────────

function StrongTechRows({ techs }: { techs: (TechniqueData & { tacticName: string })[] }) {
  const maxAlerts = techs.reduce((m, t) => Math.max(m, t.alertCount), 0);
  return (
    <>
      {techs.map((tech) => {
        const pct = maxAlerts > 0 ? Math.round((tech.alertCount / maxAlerts) * 100) : 0;
        const color = techniqueColor(tech);
        return (
          <TableRow key={tech.id} className="border-border hover:bg-muted/40">
            <TableCell>
              <div>
                <p className="font-mono text-sm text-cyan-600 dark:text-cyan-400">{tech.id}</p>
                <p className="text-xs text-muted-foreground">{tech.name}</p>
              </div>
            </TableCell>
            <TableCell>
              <p className="text-sm text-muted-foreground">{tech.tacticName}</p>
            </TableCell>
            <TableCell>
              <div className="flex items-center gap-2">
                <div className="h-2 w-24 bg-muted rounded-full overflow-hidden">
                  <div className="h-full rounded-full" style={{ width: `${pct}%`, backgroundColor: color }} />
                </div>
                <span className="text-sm font-medium" style={{ color }}>{tech.alertCount}</span>
              </div>
            </TableCell>
            <TableCell>
              <Badge className="text-xs border" style={{ backgroundColor: `${color}20`, color, borderColor: `${color}50` }}>
                {coverageLabel(tech)}
              </Badge>
            </TableCell>
            <TableCell>
              <span className="text-sm text-muted-foreground">{formatDate(tech.lastDetected)}</span>
            </TableCell>
          </TableRow>
        );
      })}
    </>
  );
}

function StrongCoverageTable({ tactics }: { tactics: TacticData[] }) {
  const strongTechs = tactics
    .flatMap((tactic) =>
      tactic.techniques
        .filter((t) => t.alertCount >= 1)
        .map((t) => ({ ...t, tacticName: tactic.name }))
    )
    .sort((a, b) => b.alertCount - a.alertCount)
    .slice(0, 40);

  if (strongTechs.length === 0) {
    return (
      <div className="text-center py-12 text-muted-foreground">
        <Target className="h-12 w-12 mx-auto mb-3 opacity-40" />
        <p className="text-lg font-medium">No alert data yet</p>
        <p className="text-sm">Detections will appear here once alerts are generated</p>
      </div>
    );
  }

  return (
    <div className="overflow-x-auto">
      <Table>
        <TableHeader>
          <TableRow className="border-border">
            <TableHead className="text-muted-foreground">Technique</TableHead>
            <TableHead className="text-muted-foreground">Tactic</TableHead>
            <TableHead className="text-muted-foreground">Alerts (30d)</TableHead>
            <TableHead className="text-muted-foreground">Coverage</TableHead>
            <TableHead className="text-muted-foreground">Last Detected</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          <StrongTechRows techs={strongTechs} />
        </TableBody>
      </Table>
    </div>
  );
}

// ─── Main Page ────────────────────────────────────────────────────────────────

export default function MitreCoverage() {
  const [activeTab, setActiveTab] = useState<"heatmap" | "gaps" | "strong">("heatmap");

  const {
    data: coverage,
    isLoading,
    error,
    refetch,
  } = useQuery<CoverageResponse>({
    queryKey: ["/api/mitre-coverage"],
    staleTime: 5 * 60 * 1000,
  });

  const { data: gapsData, isError: gapsError } = useQuery<GapsResponse>({
    queryKey: ["/api/mitre-coverage/gaps"],
    staleTime: 5 * 60 * 1000,
  });

  const handleExport = () => {
    window.location.href = "/api/mitre-coverage/export";
  };

  const summary = coverage?.summary;

  // Derived stats
  const gapCount = summary ? summary.totalTechniques - summary.coveredTechniques : 0;
  const criticalGapCount = gapsData?.gaps?.filter((g) => g.kevPriority >= 8).length ?? 0;

  if (isLoading) {
    return (
      <div className="min-h-screen bg-background text-foreground flex items-center justify-center">
        <div className="text-center">
          <Loader2 className="h-10 w-10 animate-spin text-cyan-500 mx-auto mb-3" />
          <p className="text-muted-foreground">Building MITRE ATT&CK coverage map…</p>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="min-h-screen bg-background text-foreground flex items-center justify-center">
        <div className="text-center">
          <XCircle className="h-10 w-10 text-red-500 mx-auto mb-3" />
          <p className="text-muted-foreground">Failed to load coverage data</p>
          <Button onClick={() => refetch()} variant="outline" className="mt-4 border-border">
            <RefreshCw className="h-4 w-4 mr-2" /> Retry
          </Button>
        </div>
      </div>
    );
  }

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="min-h-screen bg-background text-foreground">
        <SIEMNavigation
          title="MITRE ATT&CK Coverage"
          icon={Shield}
          showRefresh={true}
        >
          <div className="flex items-center gap-3">
            <div className="text-right">
              <p className="text-xs text-muted-foreground">Coverage Score</p>
              <p className="text-lg font-bold text-cyan-600 dark:text-cyan-400">
                {summary?.coveragePercent ?? 0}%{" "}
                <span className="text-sm text-muted-foreground font-normal">
                  ({summary?.coveredTechniques ?? 0}/{summary?.totalTechniques ?? 0} techniques)
                </span>
              </p>
            </div>
            <Button
              onClick={handleExport}
              variant="outline"
              className="border-border hover:border-cyan-500 hover:text-cyan-600 dark:hover:text-cyan-400"
            >
              <Download className="h-4 w-4 mr-2" />
              Export CSV
            </Button>
          </div>
        </SIEMNavigation>

        <div className="px-6 py-6 space-y-6">
          {/* Summary cards */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <SummaryCard
              title="Total Techniques"
              value={summary?.totalTechniques ?? 0}
              subtitle="Across 14 MITRE tactics"
              icon={Target}
              color="text-muted-foreground"
            />
            <SummaryCard
              title="Covered"
              value={summary?.coveredTechniques ?? 0}
              subtitle="Rules + recent detections"
              icon={CheckCircle2}
              color="text-green-400"
            />
            <SummaryCard
              title="Coverage Gaps"
              value={gapCount}
              subtitle="No rule or detection"
              icon={XCircle}
              color="text-red-400"
            />
            <SummaryCard
              title="Critical Gaps"
              value={criticalGapCount}
              subtitle="High CISA KEV priority"
              icon={AlertTriangle}
              color="text-orange-400"
            />
          </div>

          {/* Coverage progress bar */}
          <Card className="bg-card border-border">
            <CardContent className="pt-4 pb-4">
              <div className="flex items-center justify-between mb-2">
                <span className="text-sm text-muted-foreground">Overall ATT&CK Coverage</span>
                <span className="text-sm font-bold text-cyan-600 dark:text-cyan-400">{summary?.coveragePercent ?? 0}%</span>
              </div>
              <div className="h-3 bg-muted rounded-full overflow-hidden">
                <div
                  className="h-full rounded-full bg-gradient-to-r from-red-500 via-yellow-500 to-green-500 transition-all duration-500"
                  style={{ width: `${summary?.coveragePercent ?? 0}%` }}
                />
              </div>
              <div className="flex justify-between mt-1.5">
                <span className="text-[10px] text-muted-foreground">0% (No coverage)</span>
                <span className="text-[10px] text-muted-foreground">50% (Partial)</span>
                <span className="text-[10px] text-muted-foreground">100% (Full)</span>
              </div>
            </CardContent>
          </Card>

          {/* Main content tabs */}
          <Tabs
            value={activeTab}
            onValueChange={(v) => setActiveTab(v as typeof activeTab)}
          >
            <div className="flex items-center justify-between">
              <TabsList className="bg-muted border-border">
                <TabsTrigger value="heatmap" className="data-[state=active]:bg-cyan-500/20 data-[state=active]:text-cyan-400">
                  <Shield className="h-4 w-4 mr-2" />
                  Coverage Heatmap
                </TabsTrigger>
                <TabsTrigger value="gaps" className="data-[state=active]:bg-red-500/20 data-[state=active]:text-red-400">
                  <AlertTriangle className="h-4 w-4 mr-2" />
                  Critical Gaps
                  {criticalGapCount > 0 && (
                    <span className="ml-1.5 bg-red-500 text-white text-[10px] rounded-full px-1.5 py-0.5 font-bold">
                      {criticalGapCount}
                    </span>
                  )}
                </TabsTrigger>
                <TabsTrigger value="strong" className="data-[state=active]:bg-green-500/20 data-[state=active]:text-green-400">
                  <TrendingUp className="h-4 w-4 mr-2" />
                  Strong Coverage
                </TabsTrigger>
              </TabsList>

              {activeTab === "heatmap" && <ColorLegend />}
            </div>

            <TabsContent value="heatmap" className="mt-4">
              <Card className="bg-card border-border">
                <CardHeader className="pb-3">
                  <CardTitle className="text-base text-foreground">
                    MITRE ATT&CK Matrix — All Tactics & Techniques
                  </CardTitle>
                  <p className="text-xs text-muted-foreground">
                    Hover over any cell to see alert counts, last detection date, and quick-add rule link.
                    Scroll horizontally to see all 14 tactics.
                  </p>
                </CardHeader>
                <CardContent>
                  <div className="overflow-y-auto max-h-[70vh]">
                    {coverage?.tactics && <MitreHeatmap tactics={coverage.tactics} />}
                  </div>
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="gaps" className="mt-4">
              {gapsError ? (
                <div className="p-6">
                  <div className="bg-red-900/20 border border-red-500/30 rounded-lg p-4 text-red-400">
                    Failed to load gaps data. Please refresh the page.
                  </div>
                </div>
              ) : (
              <Card className="bg-card border-border">
                <CardHeader className="pb-3">
                  <CardTitle className="text-base text-foreground flex items-center gap-2">
                    <AlertTriangle className="h-4 w-4 text-red-500 dark:text-red-400" />
                    Uncovered Techniques — Sorted by CISA KEV Exploitation Frequency
                  </CardTitle>
                  <p className="text-xs text-muted-foreground">
                    These techniques have no active detection rules and no alerts in the last 30 days.
                    Prioritised by how frequently each is exploited in real-world attacks (CISA KEV).
                  </p>
                </CardHeader>
                <CardContent>
                  <GapsTable gaps={gapsData?.gaps ?? []} />
                </CardContent>
              </Card>
              )}
            </TabsContent>

            <TabsContent value="strong" className="mt-4">
              <Card className="bg-card border-border">
                <CardHeader className="pb-3">
                  <CardTitle className="text-base text-foreground flex items-center gap-2">
                    <TrendingUp className="h-4 w-4 text-green-600 dark:text-green-400" />
                    Well-Covered Techniques — Most Active Detections
                  </CardTitle>
                  <p className="text-xs text-muted-foreground">
                    Techniques with the highest detection activity in the last 30 days.
                    These represent your strongest detection capabilities.
                  </p>
                </CardHeader>
                <CardContent>
                  <StrongCoverageTable tactics={coverage?.tactics ?? []} />
                </CardContent>
              </Card>
            </TabsContent>
          </Tabs>
        </div>
      </div>
    </RoleGuard>
  );
}

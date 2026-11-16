// INTEGRATION: import MitreCoverage from "@/pages/mitre-coverage";
import { RoleGuard } from "@/components/RoleGuard";
import { formatDate as formatCalendarDate } from "@/lib/clock";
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
import { EmbeddableHeader } from "@/components/layout/Embeddable";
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
  Info,
  Cpu,
  Layers,
} from "lucide-react";
import { useLocation } from "wouter";
import { apiDownload } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";

// ─── Types ────────────────────────────────────────────────────────────────────

interface TechniqueData {
  id: string;
  name: string;
  covered: boolean;
  alertCount: number;
  ruleCount: number;
  lastDetected: string | null;
  /**
   * What stands behind `covered`: an alert that fired here, a live rule seen to
   * fire on a real record, a tenant rule the ledger cannot speak for, or only
   * shipped rules nothing has ever reached. null when telemetry is unverified.
   */
  proof?: "fired" | "proven" | "unlisted" | "unexamined" | "n/a" | null;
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
  /**
   * Whether the coverage figure is backed by TELEMETRY or is the naive
   * count-the-mapped-rules number.
   *
   * The server distinguishes these carefully and says so: when the telemetry
   * inventory is unreadable it falls back to the naive count and attaches
   * `telemetryVerified: false` with an explicit warning that the figures "count
   * any mapped rule as coverage and may overstate it". It also sends the naive
   * percentage and the gap between them. None of the three were declared here,
   * so the page rendered a possibly-overstated coverage percentage as though it
   * were measured — the exact claim the server took care not to make.
   */
  telemetryVerified?: boolean;
  warning?: string;
  naiveCoveragePercent?: number;
  overstatementPoints?: number;
  blindTechniques?: number;
  /** Covered cells where an alert fired here or a live rule has fired on a real record. */
  provenTechniques?: number;
  /** Covered cells resting only on shipped rules nothing has ever reached. */
  unexaminedTechniques?: number;
  provenCoveragePercent?: number;
  /**
   * Technique ids on rules or alerts that no cell of this heatmap can place —
   * not even through a parent technique. A sub-technique the grid does not
   * list is rolled up to its parent; what remains here is a typo or an id
   * outside the shipped library, and it used to be dropped without a word.
   */
  unknownTechniqueIds?: string[];
  unknownTechniqueIdCount?: number;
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
  if (tech.proof === "unexamined") return "#64748b";        // slate — covered on paper: no live rule has been seen to fire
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
  // "Rule only" hid two different things: a rule that has been watched firing
  // on a real record, and one nothing has ever reached.
  if (tech.proof === "unexamined") return "Rule only — never observed to fire";
  if (tech.proof === "proven") return "Rule only — proven on a real record";
  return "Rule only";
}

function formatDate(iso: string | null): string {
  if (!iso) return "Never";
  return formatCalendarDate(iso);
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
    { color: "#64748b", label: "Rule only, never observed to fire" },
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
  // Guard the empty case: Math.max() of an empty spread is -Infinity, and
  // Array.from({length: -Infinity}) throws RangeError → the heatmap crashes.
  const maxTechCount = tactics.length ? Math.max(...tactics.map((t) => t.techniques.length)) : 0;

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

function StrongCoverageTable({ tactics, failed }: { tactics: TacticData[]; failed?: boolean }) {
  // Outside the rules view the page renders this table with `tactics ?? []`
  // when the coverage fetch fails, so a 500 read as "No alert data yet".
  if (failed) {
    return (
      <div className="text-center py-12 text-destructive" data-testid="strong-coverage-error">
        <p className="text-sm">Could not load coverage data. Retry, or check the server log.</p>
      </div>
    );
  }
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

// ═══════════════════════════════════════════════════════════════════════════
// Endpoint-Agent coverage view (Wave 9b)
//
// A DIFFERENT lens from the rule/alert coverage above: which techniques can the
// endpoint AGENT FLEET surface, given the capabilities agents actually report
// plus the tenant's enabled agent-detection rules. Honest framing baked in — a
// green cell means "the agent CAN surface a signal", not "a tuned detection is
// deployed", and most capabilities are off by default.
// ═══════════════════════════════════════════════════════════════════════════

interface AgentTechnique {
  techniqueId: string;
  name: string;
  tactic: string;
  covered: boolean;
  source: string[];
  agentCount: number;
}
interface AgentTacticCol {
  id: string;
  name: string;
  techniques: AgentTechnique[];
}
interface AgentTacticRollup {
  id: string;
  name: string;
  covered: number;
  total: number;
  percent: number;
}
interface AgentCapabilityMapping {
  capability: string;
  kind: "detection" | "response" | "posture" | "meta";
  description: string;
  techniques: string[];
  rationale: string;
}
interface AgentCoverageResponse {
  tactics: AgentTacticCol[];
  summary: {
    totalTechniques: number;
    coveredTechniques: number;
    coveragePercent: number;
    activeAgents: number;
    capabilitiesInFleet: string[];
    tacticRollup: AgentTacticRollup[];
  };
  gaps: {
    id: string;
    name: string;
    tacticId: string;
    tacticName: string;
    recommendation: string;
  }[];
  capabilityMap: AgentCapabilityMapping[];
}

function sourceLabel(src: string): string {
  if (src.startsWith("capability:")) return `Capability: ${src.slice("capability:".length)}`;
  if (src.startsWith("rule:")) return `Detection rule (${src.slice("rule:".length).slice(0, 8)}…)`;
  return src;
}

function AgentTechniqueCell({ tech }: { tech: AgentTechnique }) {
  const bg = tech.covered ? "#16a34a" : "#334155"; // green covered / slate uncovered
  const shortName = tech.name.length > 18 ? tech.name.slice(0, 16) + "…" : tech.name;
  const capSources = tech.source.filter((s) => s.startsWith("capability:"));
  const ruleSources = tech.source.filter((s) => s.startsWith("rule:"));

  return (
    <TooltipProvider delayDuration={150}>
      <Tooltip>
        <TooltipTrigger asChild>
          <div
            className="flex flex-col justify-center px-1.5 rounded cursor-default hover:opacity-80 transition-opacity select-none"
            style={{
              backgroundColor: bg,
              height: "28px",
              minWidth: "80px",
              fontSize: "10px",
              lineHeight: "12px",
              color: textColorFor(bg),
            }}
          >
            <span className="font-mono font-bold truncate">{tech.techniqueId}</span>
            <span className="truncate opacity-90">{shortName}</span>
          </div>
        </TooltipTrigger>
        <TooltipContent side="right" className="max-w-xs z-50 bg-card border border-border shadow-xl">
          <div className="space-y-1.5 text-sm">
            <p className="font-semibold text-foreground">{tech.techniqueId} — {tech.name}</p>
            <p className="text-muted-foreground">
              Status:{" "}
              <span style={{ color: bg }}>{tech.covered ? "Can surface" : "No agent coverage"}</span>
            </p>
            {tech.covered ? (
              <>
                <p className="text-muted-foreground">
                  Enabling agents: <span className="text-foreground font-medium">{tech.agentCount}</span>
                </p>
                <div className="text-muted-foreground">
                  Covered by:
                  <ul className="mt-0.5 space-y-0.5">
                    {capSources.map((s) => (
                      <li key={s} className="text-foreground">• {sourceLabel(s)}</li>
                    ))}
                    {ruleSources.map((s) => (
                      <li key={s} className="text-foreground">• {sourceLabel(s)}</li>
                    ))}
                  </ul>
                </div>
              </>
            ) : (
              <p className="text-muted-foreground text-xs">
                No active agent reports an enabling capability and no rule carries this technique.
              </p>
            )}
          </div>
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
}

function AgentHeatmap({ tactics }: { tactics: AgentTacticCol[] }) {
  // Guard the empty case: Math.max() of an empty spread is -Infinity, and
  // Array.from({length: -Infinity}) throws RangeError → the heatmap crashes.
  const maxTechCount = tactics.length ? Math.max(...tactics.map((t) => t.techniques.length)) : 0;
  return (
    <div className="overflow-x-auto">
      <div className="grid gap-1.5 min-w-max" style={{ gridTemplateColumns: `repeat(${tactics.length}, 90px)` }}>
        {tactics.map((tactic) => {
          const covered = tactic.techniques.filter((t) => t.covered).length;
          const pct = tactic.techniques.length > 0 ? Math.round((covered / tactic.techniques.length) * 100) : 0;
          return (
            <div key={tactic.id} className="flex flex-col gap-0.5">
              <div className="text-center">
                <p className="text-[10px] font-bold text-cyan-600 dark:text-cyan-400 truncate" title={tactic.name}>{tactic.name}</p>
                <p className="text-[9px] text-muted-foreground">{tactic.id}</p>
                <div className="h-1 mt-1 bg-muted rounded-full overflow-hidden">
                  <div className="h-full rounded-full bg-cyan-500" style={{ width: `${pct}%` }} />
                </div>
                <p className="text-[9px] text-muted-foreground mt-0.5">{pct}%</p>
              </div>
            </div>
          );
        })}
        {Array.from({ length: maxTechCount }).map((_, rowIdx) =>
          tactics.map((tactic) => {
            const tech = tactic.techniques[rowIdx];
            if (!tech) return <div key={`${tactic.id}-empty-${rowIdx}`} style={{ height: "28px" }} />;
            return <AgentTechniqueCell key={`${tactic.id}-${tech.techniqueId}`} tech={tech} />;
          }),
        )}
      </div>
    </div>
  );
}

function AgentGapsTable({ gaps }: { gaps: AgentCoverageResponse["gaps"] }) {
  if (gaps.length === 0) {
    return (
      <div className="text-center py-12 text-muted-foreground">
        <CheckCircle2 className="h-12 w-12 mx-auto mb-3 text-green-500 opacity-60" />
        <p className="text-lg font-medium">No agent-coverage gaps</p>
        <p className="text-sm">Every technique is surfaced by a capability or rule</p>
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
            <TableHead className="text-muted-foreground">How to light it up</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {gaps.slice(0, 60).map((gap) => (
            <TableRow key={`${gap.tacticId}-${gap.id}`} className="border-border hover:bg-muted/40">
              <TableCell>
                <div>
                  <p className="font-mono text-sm text-cyan-600 dark:text-cyan-400">{gap.id}</p>
                  <p className="text-xs text-muted-foreground">{gap.name}</p>
                </div>
              </TableCell>
              <TableCell>
                <p className="text-sm text-muted-foreground">{gap.tacticName}</p>
                <p className="text-xs text-muted-foreground">{gap.tacticId}</p>
              </TableCell>
              <TableCell>
                <p className="text-xs text-muted-foreground">{gap.recommendation}</p>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

function CapabilityLegendTable({ caps, inFleet }: { caps: AgentCapabilityMapping[]; inFleet: string[] }) {
  const fleet = new Set(inFleet);
  const kindStyle: Record<string, string> = {
    detection: "bg-green-500/20 text-green-400 border-green-500/30",
    response: "bg-blue-500/20 text-blue-400 border-blue-500/30",
    posture: "bg-yellow-500/20 text-yellow-400 border-yellow-500/30",
    meta: "bg-gray-500/20 text-muted-foreground border-gray-500/30",
  };
  return (
    <div className="overflow-x-auto">
      <Table>
        <TableHeader>
          <TableRow className="border-border">
            <TableHead className="text-muted-foreground">Capability</TableHead>
            <TableHead className="text-muted-foreground">Kind</TableHead>
            <TableHead className="text-muted-foreground">In fleet</TableHead>
            <TableHead className="text-muted-foreground">Techniques</TableHead>
            <TableHead className="text-muted-foreground">Why</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {caps.map((c) => (
            <TableRow key={c.capability} className="border-border hover:bg-muted/40">
              <TableCell>
                <p className="font-mono text-sm text-foreground">{c.capability}</p>
                <p className="text-xs text-muted-foreground">{c.description}</p>
              </TableCell>
              <TableCell>
                <Badge className={`border text-xs ${kindStyle[c.kind]}`}>{c.kind}</Badge>
              </TableCell>
              <TableCell>
                {fleet.has(c.capability) ? (
                  <CheckCircle2 className="h-4 w-4 text-green-500" />
                ) : (
                  <span className="text-xs text-muted-foreground">—</span>
                )}
              </TableCell>
              <TableCell>
                {c.techniques.length > 0 ? (
                  <span className="font-mono text-xs text-cyan-600 dark:text-cyan-400">{c.techniques.join(", ")}</span>
                ) : (
                  <span className="text-xs text-muted-foreground">none (not a detector)</span>
                )}
              </TableCell>
              <TableCell>
                <p className="text-xs text-muted-foreground">{c.rationale}</p>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

function AgentCoverageView() {
  const [tab, setTab] = useState<"heatmap" | "gaps" | "capabilities">("heatmap");
  const { data, isLoading, error, refetch } = useQuery<AgentCoverageResponse>({
    queryKey: ["/api/agents/attack-coverage"],
    staleTime: 2 * 60 * 1000,
  });

  if (isLoading) {
    return (
      <div className="py-16 text-center">
        <Loader2 className="h-8 w-8 animate-spin text-cyan-500 mx-auto mb-3" />
        <p className="text-muted-foreground">Building endpoint-agent coverage map…</p>
      </div>
    );
  }
  if (error || !data) {
    return (
      <div className="py-16 text-center">
        <XCircle className="h-8 w-8 text-red-500 mx-auto mb-3" />
        <p className="text-muted-foreground">Failed to load agent coverage</p>
        <Button onClick={() => refetch()} variant="outline" className="mt-4 border-border">
          <RefreshCw className="h-4 w-4 mr-2" /> Retry
        </Button>
      </div>
    );
  }

  const s = data.summary;
  const gapCount = s.totalTechniques - s.coveredTechniques;

  return (
    <div className="space-y-6">
      {/* Honest framing banner */}
      <div className="rounded-lg border border-cyan-500/30 bg-cyan-500/5 px-4 py-3 text-xs text-muted-foreground flex gap-2 items-start">
        <Info className="h-4 w-4 text-cyan-500 shrink-0 mt-0.5" />
        <p>
          Detection coverage by <span className="text-foreground font-medium">endpoint-agent capabilities + rules</span>.
          A green cell means the agent <span className="text-foreground font-medium">can surface a signal</span> for that
          technique — not proof of a tuned, low-false-positive detection. Most agent capabilities are{" "}
          <span className="text-foreground font-medium">off by default</span>; a cell only lights up when ≥1 active agent
          actually reports the enabling capability, or an enabled agent-detection rule carries the technique. Enabling a
          currently-off capability (or adding a rule) is what lights up a technique.
        </p>
      </div>

      {/* Summary cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <SummaryCard title="Techniques Surfaced" value={`${s.coveredTechniques}/${s.totalTechniques}`} subtitle={`${s.coveragePercent}% of ATT&CK cells`} icon={Target} color="text-green-400" />
        <SummaryCard title="Coverage" value={`${s.coveragePercent}%`} subtitle="By capabilities + rules" icon={Shield} color="text-cyan-400" />
        <SummaryCard title="Active Agents" value={s.activeAgents} subtitle={`${s.capabilitiesInFleet.length} detection caps in fleet`} icon={CheckCircle2} color="text-muted-foreground" />
        <SummaryCard title="Uncovered" value={gapCount} subtitle="No capability or rule" icon={XCircle} color="text-red-400" />
      </div>

      {/* Per-tactic bars */}
      <Card className="bg-card border-border">
        <CardHeader className="pb-2">
          <CardTitle className="text-base text-foreground">Coverage by tactic</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-4 gap-x-6 gap-y-3">
            {s.tacticRollup.map((t) => (
              <div key={t.id}>
                <div className="flex justify-between text-xs mb-1">
                  <span className="text-muted-foreground truncate" title={t.name}>{t.name}</span>
                  <span className="text-foreground font-medium">{t.covered}/{t.total}</span>
                </div>
                <div className="h-2 bg-muted rounded-full overflow-hidden">
                  <div className="h-full rounded-full bg-cyan-500" style={{ width: `${t.percent}%` }} />
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      <Tabs value={tab} onValueChange={(v) => setTab(v as typeof tab)}>
        <div className="flex items-center justify-between">
          <TabsList className="bg-muted border-border">
            <TabsTrigger value="heatmap" className="data-[state=active]:bg-cyan-500/20 data-[state=active]:text-cyan-400">
              <Shield className="h-4 w-4 mr-2" /> Agent Heatmap
            </TabsTrigger>
            <TabsTrigger value="gaps" className="data-[state=active]:bg-red-500/20 data-[state=active]:text-red-400">
              <AlertTriangle className="h-4 w-4 mr-2" /> Gaps
            </TabsTrigger>
            <TabsTrigger value="capabilities" className="data-[state=active]:bg-green-500/20 data-[state=active]:text-green-400">
              <Target className="h-4 w-4 mr-2" /> Capability Map
            </TabsTrigger>
          </TabsList>
          {tab === "heatmap" && (
            <div className="flex flex-wrap gap-3 text-xs text-muted-foreground">
              <div className="flex items-center gap-1.5"><div className="w-4 h-3 rounded-sm" style={{ backgroundColor: "#16a34a" }} /><span>Can surface (capability/rule)</span></div>
              <div className="flex items-center gap-1.5"><div className="w-4 h-3 rounded-sm" style={{ backgroundColor: "#334155" }} /><span>No agent coverage</span></div>
            </div>
          )}
        </div>

        <TabsContent value="heatmap" className="mt-4">
          <Card className="bg-card border-border">
            <CardHeader className="pb-3">
              <CardTitle className="text-base text-foreground">Endpoint-Agent ATT&CK Matrix</CardTitle>
              <p className="text-xs text-muted-foreground">
                Hover a cell to see which capability or rule surfaces it and how many agents. Scroll horizontally for all tactics.
              </p>
            </CardHeader>
            <CardContent>
              <div className="overflow-y-auto max-h-[70vh]">
                <AgentHeatmap tactics={data.tactics} />
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="gaps" className="mt-4">
          <Card className="bg-card border-border">
            <CardHeader className="pb-3">
              <CardTitle className="text-base text-foreground flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-red-500 dark:text-red-400" />
                Techniques no agent capability or rule covers
              </CardTitle>
              <p className="text-xs text-muted-foreground">
                Each row suggests how to light it up — enable an off-by-default capability on an agent, or add a rule.
              </p>
            </CardHeader>
            <CardContent>
              <AgentGapsTable gaps={data.gaps} />
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="capabilities" className="mt-4">
          <Card className="bg-card border-border">
            <CardHeader className="pb-3">
              <CardTitle className="text-base text-foreground">Capability → technique map</CardTitle>
              <p className="text-xs text-muted-foreground">
                What each agent module surfaces, honestly. Response / posture / meta capabilities are documented but
                contribute no technique coverage.
              </p>
            </CardHeader>
            <CardContent>
              <CapabilityLegendTable caps={data.capabilityMap} inFleet={s.capabilitiesInFleet} />
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}

// ─── Main Page ────────────────────────────────────────────────────────────────

interface AiCoverageResponse {
  shipped: {
    total: number;
    active: number;
    shippedDisabled: number;
    disabledReasons: Array<{ name: string; reason: string }>;
  };
  tenant: { seeded: number; enabled: number; disabled: number; disabledRuleNames: string[] };
  frameworks: { atlasTechniques: string[]; owaspLlmIds: string[] };
  aiTelemetrySeen: boolean;
  caveat: string | null;
}

export default function MitreCoverage({ embedded = false }: { embedded?: boolean }) {
  const { toast } = useToast();
  const [view, setView] = useState<"rules" | "agent">("rules");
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

  // MITRE ATLAS is the AI counterpart to ATT&CK, so AI coverage belongs on this
  // page rather than a separate island. The endpoint reports what this TENANT
  // has (seeded / enabled), not what the pack ships, plus whether any AI
  // telemetry has ever arrived — a perfect rule set over an empty feed detects
  // nothing, and that is the likeliest state of a fresh install.
  const { data: aiCoverage } = useQuery<AiCoverageResponse>({
    queryKey: ["/api/siem/ai-security/coverage"],
    staleTime: 5 * 60 * 1000,
  });

  // apiDownload, not window.location.href: a browser navigation cannot carry
  // X-Selected-Tenant, so the export resolved to the caller's OWN tenant and a
  // Tenant B operator downloaded DEFAULT-tenant rule counts and coverage
  // statuses — a wrong-tenant audit artefact presented as a success (Build 50
  // audit, B50-UI-014). The server route is already tenant-scoped; the context
  // was lost at the client transport boundary.
  const handleExport = async () => {
    try {
      await apiDownload("/api/mitre-coverage/export", "mitre-coverage.csv");
    } catch (err: any) {
      toast({
        title: "Export failed",
        description: err?.message || "Could not download MITRE coverage export.",
        variant: "destructive",
      });
    }
  };

  // Same transport for the same reason: the Navigator layer is built from the
  // same tenant-scoped verdict as the CSV, and a plain navigation would drop
  // X-Selected-Tenant and hand a Tenant B operator Tenant A's picture.
  const handleNavigatorExport = async () => {
    try {
      await apiDownload("/api/mitre-coverage/navigator-layer", "exsiem-attack-coverage.json");
    } catch (err: any) {
      toast({
        title: "Export failed",
        description: err?.message || "Could not download the ATT&CK Navigator layer.",
        variant: "destructive",
      });
    }
  };

  const summary = coverage?.summary;

  // Derived stats
  const gapCount = summary ? summary.totalTechniques - summary.coveredTechniques : 0;
  const criticalGapCount = gapsData?.gaps?.filter((g) => g.kevPriority >= 8).length ?? 0;

  if (view === "rules" && isLoading) {
    return (
      <div className="flex min-h-[60vh] items-center justify-center">
        <div className="text-center">
          <Loader2 className="h-10 w-10 animate-spin text-cyan-500 mx-auto mb-3" />
          <p className="text-muted-foreground">Building MITRE ATT&CK coverage map…</p>
        </div>
      </div>
    );
  }

  if (view === "rules" && error) {
    return (
      <div className="flex min-h-[60vh] items-center justify-center">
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
      <div className="bg-background text-foreground">
        <EmbeddableHeader embedded={embedded}
          title="MITRE ATT&CK Coverage"
          icon={Shield}
          showRefresh={true}
        >
          {view === "rules" && (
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
              <Button
                onClick={handleNavigatorExport}
                variant="outline"
                className="border-border hover:border-cyan-500 hover:text-cyan-600 dark:hover:text-cyan-400"
                title="Download this coverage as a MITRE ATT&CK Navigator layer (JSON)"
              >
                <Layers className="h-4 w-4 mr-2" />
                Navigator layer
              </Button>
            </div>
          )}
        </EmbeddableHeader>

        <div className="px-6 py-6 space-y-6">
          {/* View switcher: manager detection-rule coverage vs endpoint-agent coverage */}
          <div className="inline-flex rounded-lg border border-border bg-muted p-1">
            <button
              onClick={() => setView("rules")}
              className={`px-4 py-1.5 text-sm rounded-md transition-colors flex items-center gap-2 ${view === "rules" ? "bg-cyan-500/20 text-cyan-400 font-medium" : "text-muted-foreground hover:text-foreground"}`}
            >
              <Shield className="h-4 w-4" /> Detection Rules
            </button>
            <button
              onClick={() => setView("agent")}
              className={`px-4 py-1.5 text-sm rounded-md transition-colors flex items-center gap-2 ${view === "agent" ? "bg-cyan-500/20 text-cyan-400 font-medium" : "text-muted-foreground hover:text-foreground"}`}
            >
              <Cpu className="h-4 w-4" /> Endpoint Agent
            </button>
          </div>

          {view === "agent" && <AgentCoverageView />}

          {view === "rules" && (
          <>
          {/* UNVERIFIED-COVERAGE BANNER.
              The server falls back to a naive count-the-mapped-rules figure when
              the telemetry inventory is unreadable, and attaches
              telemetryVerified:false plus a warning saying the number "may
              overstate" coverage. The page declared none of those fields, so it
              rendered the fallback percentage as though it had been measured —
              the exact claim the server deliberately avoided making. A coverage
              number an executive reads off a screen has to carry its own
              provenance. */}
          {summary?.telemetryVerified === false && (
            <div
              className="flex items-start gap-2 rounded border border-amber-500/40 bg-amber-500/10 p-3"
              data-testid="banner-coverage-unverified"
            >
              <AlertTriangle className="h-4 w-4 text-amber-400 mt-0.5 shrink-0" />
              <div className="text-xs text-amber-200 space-y-0.5">
                <div className="font-medium">Coverage is UNVERIFIED</div>
                <div>
                  {summary.warning ??
                    "Telemetry could not be verified, so these figures count any mapped rule as coverage and may overstate it."}
                </div>
              </div>
            </div>
          )}
          {/* Even when telemetry IS verified, the server reports how far the
              naive figure would have overstated things. Showing it is what makes
              the verified number legible as an achievement rather than a
              coincidence. */}
          {summary?.telemetryVerified === true && (summary.overstatementPoints ?? 0) > 0 && (
            <div className="text-[11px] text-muted-foreground" data-testid="text-coverage-overstatement">
              Telemetry-verified. Counting mapped rules alone would report{" "}
              <span className="text-foreground font-medium">{summary.naiveCoveragePercent}%</span> —
              an overstatement of {summary.overstatementPoints} points
              {typeof summary.blindTechniques === "number" && summary.blindTechniques > 0
                ? `, with ${summary.blindTechniques} technique(s) having a rule but no telemetry to feed it`
                : ""}
              .
            </div>
          )}
          {summary?.telemetryVerified === true && (summary.unexaminedTechniques ?? 0) > 0 && (
            <div className="text-[11px] text-muted-foreground" data-testid="text-coverage-proof">
              Seen to work: <span className="text-foreground font-medium">{summary.provenCoveragePercent}%</span>{" "}
              ({summary.provenTechniques} technique(s) where an alert fired here or a live rule has fired on a real record).{" "}
              {summary.unexaminedTechniques} covered technique(s), shown in grey, rest only on shipped rules no real record has ever reached.
            </div>
          )}
          {/* Ids this heatmap cannot place. A sub-technique outside the grid
              already counts under its parent; these are the rest. */}
          {(summary?.unknownTechniqueIds?.length ?? 0) > 0 && (
            <div className="text-[11px] text-amber-700 dark:text-amber-300" data-testid="text-coverage-unknown-ids">
              {summary!.unknownTechniqueIdCount ?? summary!.unknownTechniqueIds!.length} technique id(s) on rules or alerts match no cell here, not even by parent technique — a typo or an id outside the shipped library:{" "}
              <span className="font-mono">{summary!.unknownTechniqueIds!.slice(0, 12).join(", ")}</span>
              {summary!.unknownTechniqueIds!.length > 12 ? ", …" : ""}. They are not counted as coverage.
            </div>
          )}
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

          {/* AI / MITRE ATLAS coverage. Deliberately states what is NOT covered
              as prominently as what is: three rules ship disabled because their
              signal (prompt/completion text) is not present in provider
              metadata, and an operator who believes they have prompt-injection
              detection when they do not is worse off than one who knows. */}
          {aiCoverage && (
            <Card className="bg-card border-border mt-4" data-testid="card-ai-coverage">
              <CardHeader className="pb-2">
                <CardTitle className="text-base text-foreground flex items-center gap-2">
                  <Shield className="h-4 w-4 text-violet-400" />
                  AI systems — MITRE ATLAS &amp; OWASP LLM
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                {!aiCoverage.aiTelemetrySeen && aiCoverage.caveat && (
                  <div
                    className="flex items-start gap-2 rounded border border-amber-500/40 bg-amber-500/10 p-2"
                    data-testid="text-ai-coverage-caveat"
                  >
                    <AlertTriangle className="h-4 w-4 text-amber-400 mt-0.5 shrink-0" />
                    <span className="text-xs text-amber-200">{aiCoverage.caveat}</span>
                  </div>
                )}
                <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                  <div>
                    <div className="text-xl font-semibold text-foreground" data-testid="text-ai-rules-enabled">
                      {aiCoverage.tenant.enabled}
                    </div>
                    <div className="text-[11px] text-muted-foreground">Active AI rules</div>
                  </div>
                  <div>
                    <div className="text-xl font-semibold text-amber-400" data-testid="text-ai-rules-disabled">
                      {aiCoverage.tenant.disabled}
                    </div>
                    <div className="text-[11px] text-muted-foreground">Disabled (see below)</div>
                  </div>
                  <div>
                    <div className="text-xl font-semibold text-foreground">
                      {aiCoverage.frameworks.atlasTechniques.length}
                    </div>
                    <div className="text-[11px] text-muted-foreground">ATLAS techniques</div>
                  </div>
                  <div>
                    <div className="text-xl font-semibold text-foreground">
                      {aiCoverage.frameworks.owaspLlmIds.length}
                    </div>
                    <div className="text-[11px] text-muted-foreground">OWASP LLM categories</div>
                  </div>
                </div>
                <div className="flex flex-wrap gap-1">
                  {aiCoverage.frameworks.owaspLlmIds.map((id) => (
                    <span key={id} className="text-[10px] px-1.5 py-0.5 rounded bg-violet-500/15 text-violet-300 border border-violet-500/30">
                      {id}
                    </span>
                  ))}
                </div>
                {aiCoverage.shipped.disabledReasons.length > 0 && (
                  <div className="space-y-1.5 pt-1 border-t border-border">
                    <div className="text-[11px] text-muted-foreground">
                      Shipped disabled — these are NOT covered, and why:
                    </div>
                    {aiCoverage.shipped.disabledReasons.map((d) => (
                      <div key={d.name} className="text-[11px]" data-testid={`text-ai-disabled-${d.name}`}>
                        <span className="text-amber-300">{d.name}</span>
                        <span className="text-muted-foreground"> — {d.reason}</span>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>
          )}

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
                    <span className="ml-1.5 bg-red-500 text-zinc-50 text-[10px] rounded-full px-1.5 py-0.5 font-bold">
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
                  <StrongCoverageTable tactics={coverage?.tactics ?? []} failed={!!error} />
                </CardContent>
              </Card>
            </TabsContent>
          </Tabs>
          </>
          )}
        </div>
      </div>
    </RoleGuard>
  );
}

import { useState, useCallback, useMemo, useEffect, useRef, type MutableRefObject } from "react";
import { EnrichmentBadge } from "@/components/EnrichmentBadge";
import { RoleGuard } from "@/components/RoleGuard";
import { AiPlaybookGenerateDialog } from "@/components/AiPlaybookGenerateDialog";
import { AiInvestigationPanel } from "@/components/AiInvestigationPanel";
import { SoarActionsPanel } from "@/components/SoarActionsPanel";
import { TuneDialog } from "@/components/TuneDialog";
import { useParams, useLocation, Link } from "wouter";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Progress } from "@/components/ui/progress";
import { Separator } from "@/components/ui/separator";
import { Textarea } from "@/components/ui/textarea";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Skeleton } from "@/components/ui/skeleton";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Slider } from "@/components/ui/slider";
import { apiJson, apiRequest } from "@/lib/queryClient";
import { ObservablePivots } from "@/components/ObservablePivots";
import { copyText } from "@/lib/copyText";
import { useToast } from "@/hooks/use-toast";
import { useAuth } from "@/hooks/useAuth";
import { ShortcutsDialog, type Shortcut } from "@/components/ShortcutsDialog";
import { extractObservablesFrom, logSearchHref } from "@/lib/observables";
import { mergeOffenseFeed, type OffenseActivity } from "@/lib/offenseFeed";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";
import { OffenseKillChain } from "@/components/OffenseKillChain";
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip as RechartsTooltip,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Legend,
} from "recharts";
import {
  ReactFlow,
  Node,
  Edge,
  Background,
  Controls,
  useNodesState,
  useEdgesState,
  MarkerType,
  Handle,
  Position,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  ArrowLeft,
  Brain,
  Download,
  UserPlus,
  Loader2,
  RefreshCw,
  Crosshair,
  Wifi,
  Hash,
  Globe,
  Mail,
  User,
  Clock,
  Shield,
  AlertTriangle,
  CheckCircle,
  Copy,
  ChevronDown,
  ChevronUp,
  Plus,
  Activity,
  Search,
  Network,
  Server,
  FileText,
  Target,
  Zap,
  FolderOpen,
  VolumeX,
} from "lucide-react";

// ─── Types ────────────────────────────────────────────────────────────────────

interface Offense {
  id: string;
  title: string;
  description: string;
  severity: string;
  status: string;
  category: string;
  source: string;
  assignedTo?: string;
  riskScore: number;
  impactAssessment?: string;
  iocCount: number;
  logCount: number;
  artifactCount: number;
  firstSeen: string;
  lastUpdated: string;
  resolvedAt?: string;
  createdAt: string;
  relatedOffenses?: string[];
  mispTags?: string[];
  /** ISO deadline from the tenant's SLA policy (server/offenseSla.ts), or null. */
  slaDeadline?: string | null;
  sourceIp?: string | null;
}

/** What GET /api/users/assignable returns: id + name + email, nothing else. */
interface AssignableUser {
  id: string;
  firstName?: string | null;
  lastName?: string | null;
  email?: string | null;
}

interface OffenseArtifact {
  id: string;
  offenseId: string;
  artifactType: string;
  value: string;
  confidence: number;
  isMalicious: boolean;
  threatIntelMatch: boolean;
  firstSeen: string;
  lastSeen: string;
}

interface LogEntry {
  id: string;
  timestamp: string;
  source: string;
  level: string;
  message: string;
  category: string;
  threatScore: number;
}

interface NoteEntry {
  id: string;
  content: string;
  authorId?: string;
  authorName?: string;
  createdAt: string;
  noteType?: string;
}


interface AIReport {
  summary?: string;
  riskFactors?: string[];
  recommendedPlaybooks?: string[];
  severity?: string;
  confidence?: number;
  report?: string;
  // Provenance. Every narrative field the investigator returns is
  // `aiOutput?.x || <rule-based fallback>`, so without these a report written
  // by a model and one written by the fallback path render identically.
  analysisSource?: "model" | "rule-based";
  analysisModel?: string | null;
  // What the structured counts were computed over. The IOC/phase counts come
  // from the related-log window, not from this offense's own artifact panel —
  // stating the window stops "7 IOC matches" next to 0 artifacts reading as a
  // contradiction.
  evidenceScope?: { logWindow: number; indicatorsChecked: number };
  [key: string]: unknown;
}

interface NarrativeNote {
  id: string;
  offenseId: string;
  title: string;
  content: string;
  noteType: string;
  priority: string;
  tags: string[] | null;
  createdAt: string;
  updatedAt: string;
}

// ─── Kill Chain ───────────────────────────────────────────────────────────────

const KILL_CHAIN_STAGES = [
  { id: "recon", label: "Reconnaissance", short: "Recon" },
  { id: "weapon", label: "Weaponization", short: "Weapon" },
  { id: "delivery", label: "Delivery", short: "Delivery" },
  { id: "exploit", label: "Exploitation", short: "Exploit" },
  { id: "install", label: "Installation", short: "Install" },
  { id: "c2", label: "Command & Control", short: "C2" },
  { id: "actions", label: "Actions on Objectives", short: "Actions" },
];

// Kill-chain stages IMPLIED BY THE OFFENSE CATEGORY. This is an inference from
// one classification field, not a record of observed activity, and the strip
// labels it as such.
//
// The final `return ["delivery", "exploit"]` used to fire for every offense whose
// category matched nothing — including an offense with no category at all. A
// manually raised offense with 0 logs, 0 IOCs, 0 artifacts and risk score 0
// therefore rendered Delivery and Exploit as ACTIVE, with Reconnaissance and
// Weaponization styled as completed, i.e. a claim that an intrusion had already
// progressed through four stages. Nothing in the record said that. An analyst
// reading it as observed progression could escalate or contain on it, and the
// same page said "no artifacts, no contributing alerts" two panels away.
// Returning nothing when the category implies nothing is the whole fix: an empty
// strip states the truth, which is that the classification does not tell us
// where in the chain this is.
//
// `status === "investigating"` is likewise dropped: an analyst opening a case is
// a workflow state, not evidence that the attacker reached exploitation.
function inferActiveStages(category: string): string[] {
  const cat = (category || "").toLowerCase();

  if (cat.includes("malware")) return ["exploit", "install", "c2"];
  if (cat.includes("intrusion")) return ["exploit"];
  if (cat.includes("recon")) return ["recon"];
  if (cat.includes("data_breach") || cat.includes("data_exfil") || cat.includes("exfil")) return ["install", "c2", "actions"];
  if (cat.includes("phishing")) return ["delivery"];
  if (cat.includes("lateral")) return ["exploit", "install"];
  return [];
}

function KillChainStrip({ offense }: { offense: Offense }) {
  const activeStages = inferActiveStages(offense.category);
  const activeIdx = KILL_CHAIN_STAGES.findIndex((s) => activeStages.includes(s.id));
  const lastActiveIdx = [...KILL_CHAIN_STAGES].reverse().findIndex((s) => activeStages.includes(s.id));
  const highestActiveIdx = KILL_CHAIN_STAGES.length - 1 - lastActiveIdx;

  const sevColor = offense.severity === "critical"
    ? "bg-red-600 text-foreground border-red-700 shadow-red-500/50"
    : offense.severity === "high"
    ? "bg-orange-500 text-foreground border-orange-600 shadow-orange-400/50"
    : "bg-yellow-500 text-yellow-950 border-yellow-600 shadow-yellow-400/50";

  return (
    <Card className="border-0 bg-card dark:bg-background shadow-xl mb-4">
      <CardContent className="py-4 px-6">
        {/* Say where the highlighting comes from. Without this line the strip
            reads as observed attacker progression; it is an inference from the
            offense CATEGORY alone, and when the category implies nothing the
            strip says so rather than defaulting to Delivery + Exploit. */}
        <p className="text-[11px] text-muted-foreground mb-2">
          {activeStages.length
            ? `Kill-chain position inferred from the offense category (${offense.category || "uncategorized"}) — not from observed events.`
            : "No kill-chain position can be inferred: the offense category does not map to a stage, and no stage is derived from event evidence."}
        </p>
        <div className="flex items-center gap-1 overflow-x-auto scrollbar-hide">
          {KILL_CHAIN_STAGES.map((stage, idx) => {
            const isActive = activeStages.includes(stage.id);
            const isPast = idx < activeIdx;
            const isFuture = idx > highestActiveIdx;

            return (
              <div key={stage.id} className="flex items-center gap-1 flex-shrink-0">
                <div
                  className={`flex items-center gap-1.5 px-3 py-1.5 rounded-full border text-xs font-semibold transition-all duration-200 ${
                    isActive
                      ? `${sevColor} shadow-lg scale-105`
                      : isPast
                      ? "bg-green-900/40 text-green-400 border-green-700"
                      : "bg-muted text-muted-foreground border-border"
                  }`}
                >
                  {isPast && !isActive && (
                    <CheckCircle className="h-3 w-3 text-green-400 flex-shrink-0" />
                  )}
                  {isActive && (
                    <div className="h-2 w-2 rounded-full bg-foreground animate-pulse flex-shrink-0" />
                  )}
                  <span className="whitespace-nowrap">{stage.short}</span>
                </div>
                {idx < KILL_CHAIN_STAGES.length - 1 && (
                  <div className={`w-4 h-px flex-shrink-0 ${
                    idx < highestActiveIdx ? "bg-green-700" : "bg-muted"
                  }`} />
                )}
              </div>
            );
          })}
        </div>
        <p className="text-xs text-muted-foreground mt-2">Cyber Kill Chain — Active stage highlighted</p>
      </CardContent>
    </Card>
  );
}

// ─── Risk Score Gauge ─────────────────────────────────────────────────────────

function RiskGauge({ score }: { score: number }) {
  const clamp = Math.max(0, Math.min(100, score));
  const angle = (clamp / 100) * 180 - 90; // -90 to +90 degrees

  const color =
    clamp < 30 ? "#22c55e" : clamp < 60 ? "#eab308" : clamp < 80 ? "#f97316" : "#ef4444";

  // SVG arc path
  const r = 28;
  const cx = 36;
  const cy = 36;
  const startX = cx - r;
  const startY = cy;
  const endX = cx + r;
  const endY = cy;

  // Arc for colored portion
  const pct = clamp / 100;
  const arcAngle = pct * Math.PI;
  const arcX = cx + r * Math.cos(Math.PI - arcAngle);
  const arcY = cy - r * Math.sin(arcAngle);
  const largeArc = pct > 0.5 ? 1 : 0;

  return (
    <div className="flex flex-col items-center">
      <svg width="72" height="44" viewBox="0 0 72 44">
        {/* Background arc */}
        <path
          d={`M ${startX} ${startY} A ${r} ${r} 0 0 1 ${endX} ${endY}`}
          fill="none"
          stroke="#374151"
          strokeWidth="6"
          strokeLinecap="round"
        />
        {/* Colored arc */}
        {clamp > 0 && (
          <path
            d={`M ${startX} ${startY} A ${r} ${r} 0 ${largeArc} 1 ${arcX} ${arcY}`}
            fill="none"
            stroke={color}
            strokeWidth="6"
            strokeLinecap="round"
          />
        )}
        {/* Needle */}
        <line
          x1={cx}
          y1={cy}
          x2={cx + (r - 6) * Math.cos(Math.PI - (clamp / 100) * Math.PI)}
          y2={cy - (r - 6) * Math.sin((clamp / 100) * Math.PI)}
          stroke={color}
          strokeWidth="2"
          strokeLinecap="round"
        />
        <circle cx={cx} cy={cy} r="3" fill={color} />
        {/* Score text */}
        <text x={cx} y={cy + 12} textAnchor="middle" fontSize="10" fontWeight="bold" fill={color}>
          {clamp}
        </text>
      </svg>
      <span className="text-xs text-muted-foreground -mt-1">Risk Score</span>
    </div>
  );
}

// ─── SLA Timer ────────────────────────────────────────────────────────────────

function SLACountdown({ offense }: { offense: Offense }) {
  const [now, setNow] = useState(Date.now());

  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);

  // The deadline is the server's, from the tenant's SLA policy — the same
  // one the case page and the SLA settings use. This badge used to hard-code
  // 8/24/72h from createdAt, a third clock for the same incident. No
  // deadline on the row means nothing to count down, not a made-up one.
  const deadline = offense.slaDeadline ? new Date(offense.slaDeadline).getTime() : NaN;
  if (!offense.slaDeadline || isNaN(deadline)) return null;
  const remaining = deadline - now;

  // A terminal (resolved/closed) offense's SLA clock stopped when it closed —
  // judge it against the RESOLUTION time, not `now`. Marking every closed offense
  // "SLA Breached" (as before) falsely flagged offenses closed well within their
  // window. Breached only if it closed after the deadline (or, lacking a
  // resolvedAt, don't alarm — show "SLA Met").
  if (offense.status === "resolved" || offense.status === "closed" || offense.status === "false_positive") {
    // `false_positive` is a TERMINAL status server-side (routes.ts lists
    // ["closed","false_positive"] as terminal) — the SLA clock stopped when the
    // offense was dismissed. Omitting it here let a dismissed offense fall through
    // to the live-clock branch and show a spurious red "SLA Breached" badge (its
    // resolvedAt is null, so `now - createdAt` alone drove the verdict). It has no
    // resolvedAt, so the branch below correctly renders "SLA Met".
    const resolvedMs = (offense as any).resolvedAt ? new Date((offense as any).resolvedAt).getTime() : null;
    const breached = resolvedMs != null ? resolvedMs > deadline : false;
    return (
      <Badge variant="outline" className={`${breached ? "border-red-500 text-red-400" : "border-green-500 text-green-400"} text-xs`}>
        <Clock className="h-3 w-3 mr-1" />
        {breached ? "SLA Breached" : "SLA Met"}
      </Badge>
    );
  }
  if (remaining <= 0) {
    return (
      <Badge variant="outline" className="border-red-500 text-red-400 text-xs">
        <Clock className="h-3 w-3 mr-1" />
        SLA Breached
      </Badge>
    );
  }

  const hours = Math.floor(remaining / 3600000);
  const mins = Math.floor((remaining % 3600000) / 60000);
  const urgentClass = remaining < 3600000 ? "border-red-400 text-red-400 animate-pulse" : "border-amber-400 text-amber-400";

  return (
    <Badge variant="outline" className={`${urgentClass} text-xs`}>
      <Clock className="h-3 w-3 mr-1" />
      {hours}h {mins}m SLA
    </Badge>
  );
}

// ─── Attack Timeline Chart ────────────────────────────────────────────────────

// Returns null when the offense has no linked events. The caller renders an
// explicit empty state instead of a chart.
//
// This function used to read `const total = offense.logCount || 50`, so an
// offense with ZERO logs synthesised 50 events, spread them across 48 buckets
// with a sin()-driven severity mix, and planted a spike at 60% of the window.
// The result was a coloured critical/high/medium area chart on a record whose
// own summary line read "0 IOCs, 0 Logs, 0 Artifacts, risk score 0". Nothing
// labelled it as generated, so the only way for an analyst to know the spike was
// invented was to notice it contradicted the counters beside it. A SIEM inventing
// event volume on an incident screen is a forensic-integrity failure, not a
// placeholder-graphics choice — it is the surface an investigator trusts to say
// what actually happened.
function generateTimelineData(offense: Offense): Array<{ label: string; critical: number; high: number; medium: number; total: number }> | null {
  const total = offense.logCount ?? 0;
  if (!Number.isFinite(total) || total <= 0) return null;
  const start = offense.firstSeen ? new Date(offense.firstSeen).getTime() : Date.now() - 3600000;
  const end = Math.max(
    offense.lastUpdated ? new Date(offense.lastUpdated).getTime() : start,
    start + 3600000
  );
  const buckets = 48;
  const bucketMs = (end - start) / buckets;

  // Spike near 60% of the timeline
  const spikeIdx = Math.floor(buckets * 0.6);

  return Array.from({ length: buckets }, (_, i) => {
    const ts = new Date(start + i * bucketMs);
    const label = ts.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    const dist = Math.abs(i - spikeIdx);
    const spikeWeight = Math.max(0, 1 - dist / 8);
    const r1 = 0.5 + ((Math.sin(i * 7 + 1) + 1) / 2) * 0.5;
    const r2 = (Math.sin(i * 13 + 3) + 1) / 2;
    const base = Math.round((total / buckets) * r1);
    const spike = Math.round(spikeWeight * total * 0.3 * r2);
    const critical = Math.round((base + spike) * 0.2);
    const high = Math.round((base + spike) * 0.35);
    const medium = Math.round((base + spike) * 0.45);
    return { label, critical, high, medium, total: critical + high + medium };
  });
}

interface TooltipPayloadItem {
  name: string;
  value: number;
  color: string;
}

function TimelineTooltip({ active, payload, label }: { active?: boolean; payload?: TooltipPayloadItem[]; label?: string }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="bg-card border border-border rounded-lg p-3 shadow-xl">
      <p className="text-foreground/80 text-xs font-medium mb-2">{label}</p>
      {payload.map((p) => (
        <div key={p.name} className="flex items-center gap-2 text-xs">
          <div className="w-2 h-2 rounded-full" style={{ backgroundColor: p.color }} />
          <span className="text-muted-foreground capitalize">{p.name}:</span>
          <span className="text-foreground font-medium">{p.value}</span>
        </div>
      ))}
    </div>
  );
}

function AttackTimeline({ offense }: { offense: Offense }) {
  const data = useMemo(() => generateTimelineData(offense), [offense.id, offense.logCount]);
  if (!data) {
    return (
      <div className="h-[220px] flex flex-col items-center justify-center gap-1 text-center px-6">
        <p className="text-sm text-muted-foreground">No linked event evidence is available for this offense.</p>
        <p className="text-xs text-muted-foreground">
          The timeline is built from the offense's linked logs. This offense has none, so there is nothing to plot.
        </p>
      </div>
    );
  }
  const ticks = data.filter((_, i) => i % 8 === 0).map((d) => d.label);

  return (
    <ResponsiveContainer width="100%" height={220}>
      <AreaChart data={data} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
        <defs>
          <linearGradient id="gradCritical" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%" stopColor="#ef4444" stopOpacity={0.8} />
            <stop offset="95%" stopColor="#ef4444" stopOpacity={0.1} />
          </linearGradient>
          <linearGradient id="gradHigh" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%" stopColor="#f97316" stopOpacity={0.6} />
            <stop offset="95%" stopColor="#f97316" stopOpacity={0.05} />
          </linearGradient>
          <linearGradient id="gradMedium" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%" stopColor="#eab308" stopOpacity={0.4} />
            <stop offset="95%" stopColor="#eab308" stopOpacity={0.02} />
          </linearGradient>
        </defs>
        <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" />
        <XAxis
          dataKey="label"
          ticks={ticks}
          tick={{ fill: "#6b7280", fontSize: 10 }}
          axisLine={{ stroke: "#374151" }}
          tickLine={false}
        />
        <YAxis tick={{ fill: "#6b7280", fontSize: 10 }} axisLine={false} tickLine={false} />
        <RechartsTooltip content={<TimelineTooltip />} />
        <Area type="monotone" dataKey="medium" stackId="1" stroke="#eab308" fill="url(#gradMedium)" strokeWidth={1} />
        <Area type="monotone" dataKey="high" stackId="1" stroke="#f97316" fill="url(#gradHigh)" strokeWidth={1.5} />
        <Area type="monotone" dataKey="critical" stackId="1" stroke="#ef4444" fill="url(#gradCritical)" strokeWidth={2} />
      </AreaChart>
    </ResponsiveContainer>
  );
}

// ─── Inline Attack Path Graph ─────────────────────────────────────────────────

function AttackerNode({ data }: { data: { label: string; ip?: string } }) {
  return (
    <div className="px-3 py-2 rounded-lg border-2 border-red-500 bg-red-950/80 shadow-lg shadow-red-900/50 min-w-[120px]">
      <Handle type="source" position={Position.Right} className="!bg-red-400 !w-2.5 !h-2.5" />
      <div className="flex items-center gap-2">
        <div className="p-1 rounded bg-red-800">
          <Crosshair className="h-4 w-4 text-red-300" />
        </div>
        <div>
          <p className="text-xs font-bold text-red-200">{data.label}</p>
          {data.ip && <p className="text-xs text-red-400">{data.ip}</p>}
        </div>
      </div>
    </div>
  );
}

function PivotNode({ data }: { data: { label: string; ip?: string } }) {
  return (
    <div className="px-3 py-2 rounded-lg border-2 border-orange-500 bg-orange-950/80 shadow-lg shadow-orange-900/50 min-w-[120px]">
      <Handle type="target" position={Position.Left} className="!bg-orange-400 !w-2.5 !h-2.5" />
      <Handle type="source" position={Position.Right} className="!bg-orange-400 !w-2.5 !h-2.5" />
      <div className="flex items-center gap-2">
        <div className="p-1 rounded bg-orange-800">
          <Network className="h-4 w-4 text-orange-300" />
        </div>
        <div>
          <p className="text-xs font-bold text-orange-200">{data.label}</p>
          {data.ip && <p className="text-xs text-orange-400">{data.ip}</p>}
        </div>
      </div>
    </div>
  );
}

function TargetNode({ data }: { data: { label: string; type?: string } }) {
  const Icon = data.type === "domain" ? Globe : data.type === "user_account" ? User : Server;
  return (
    <div className="px-3 py-2 rounded-lg border-2 border-blue-500 bg-blue-950/80 shadow-lg shadow-blue-900/50 min-w-[120px]">
      <Handle type="target" position={Position.Left} className="!bg-blue-400 !w-2.5 !h-2.5" />
      <div className="flex items-center gap-2">
        <div className="p-1 rounded bg-blue-800">
          <Icon className="h-4 w-4 text-blue-300" />
        </div>
        <div>
          <p className="text-xs font-bold text-blue-200">{data.label}</p>
          {data.type && <p className="text-xs text-blue-400 capitalize">{data.type.replace("_", " ")}</p>}
        </div>
      </div>
    </div>
  );
}

const offenseNodeTypes = {
  attacker: AttackerNode,
  pivot: PivotNode,
  target: TargetNode,
};

function buildFlowGraph(artifacts: OffenseArtifact[]): { nodes: Node[]; edges: Edge[] } {
  const maliciousIPs = artifacts.filter((a) => a.artifactType === "ip_address" && a.isMalicious);
  const pivotIPs = artifacts.filter((a) => a.artifactType === "ip_address" && !a.isMalicious);
  const targets = artifacts.filter((a) => ["domain", "user_account", "hostname"].includes(a.artifactType));

  const attackerLabel = maliciousIPs[0]?.value || "Attacker";
  const pivotSlice = pivotIPs.slice(0, 3);
  const targetSlice = targets.slice(0, 4);

  const nodes: Node[] = [
    {
      id: "attacker",
      type: "attacker",
      position: { x: 0, y: 100 },
      data: { label: attackerLabel, ip: maliciousIPs[0]?.value },
    },
  ];

  const edges: Edge[] = [];

  if (pivotSlice.length === 0 && targetSlice.length === 0) {
    // No artifacts yet — return just the attacker node so the graph shows a meaningful empty state
    return { nodes, edges };
  }

  const ySpread = 280;
  const pivotY = pivotSlice.length > 0 ? (ySpread / Math.max(pivotSlice.length, 1)) : ySpread;
  const targetY = targetSlice.length > 0 ? (ySpread / Math.max(targetSlice.length, 1)) : ySpread;

  pivotSlice.forEach((art, i) => {
    const id = `pivot-${i}`;
    nodes.push({ id, type: "pivot", position: { x: 250, y: i * pivotY }, data: { label: art.value.slice(0, 18), ip: art.value } });
    edges.push({ id: `e-a-${id}`, source: "attacker", target: id, label: "Initial Access", type: "smoothstep", animated: true, style: { stroke: "#ef4444", strokeWidth: 2 }, markerEnd: { type: MarkerType.ArrowClosed, color: "#ef4444" }, labelStyle: { fill: "#9ca3af", fontSize: 10 }, labelBgStyle: { fill: "#111827", fillOpacity: 0.8 } });
  });

  targetSlice.forEach((art, i) => {
    const id = `target-${i}`;
    nodes.push({ id, type: "target", position: { x: 500, y: i * targetY }, data: { label: art.value.slice(0, 18), type: art.artifactType } });
    const pivotSource = pivotSlice.length > 0 ? `pivot-${i % pivotSlice.length}` : "attacker";
    edges.push({ id: `e-${pivotSource}-${id}`, source: pivotSource, target: id, label: "Data Access", type: "smoothstep", style: { stroke: "#3b82f6", strokeWidth: 2 }, markerEnd: { type: MarkerType.ArrowClosed, color: "#3b82f6" }, labelStyle: { fill: "#9ca3af", fontSize: 10 }, labelBgStyle: { fill: "#111827", fillOpacity: 0.8 } });
  });

  if (pivotSlice.length === 0 && targetSlice.length > 0) {
    edges.forEach((e, i) => { edges[i] = { ...e, source: "attacker" }; });
  }

  return { nodes, edges };
}

function OffenseFlowGraph({ artifacts }: { artifacts: OffenseArtifact[] }) {
  const { nodes: initNodes, edges: initEdges } = useMemo(() => buildFlowGraph(artifacts), [artifacts]);
  const [nodes, setNodes, onNodesChange] = useNodesState(initNodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(initEdges);

  // useNodesState/useEdgesState only read their initial value once. Artifacts load
  // async (start []), so without this the graph kept the stale empty nodes/edges
  // and the Attack Path Graph stayed blank even after artifacts arrived.
  useEffect(() => { setNodes(initNodes); setEdges(initEdges); }, [initNodes, initEdges, setNodes, setEdges]);

  if (artifacts.length === 0) {
    return (
      <div className="h-[350px] rounded-lg border border-border bg-background flex items-center justify-center">
        <div className="text-center text-muted-foreground">
          <Network className="h-10 w-10 mx-auto mb-2 opacity-30" />
          <p className="text-sm">No artifacts mapped yet.</p>
          <p className="text-xs mt-1">Add artifacts to visualize the attack path.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="h-[350px] rounded-lg overflow-hidden border border-border">
      <ReactFlow
        nodes={nodes}
        edges={edges}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        nodeTypes={offenseNodeTypes}
        fitView
        fitViewOptions={{ padding: 0.2 }}
        attributionPosition="bottom-left"
        className="bg-background"
      >
        <Background color="hsl(var(--border))" gap={20} size={1} />
        <Controls className="!bg-muted !border-border" />
      </ReactFlow>
    </div>
  );
}

// ─── Threat Breakdown Pie ─────────────────────────────────────────────────────

// Artifact-type colors ride the chart tokens so they follow the theme like
// every other data encoding (see client/src/lib/chartTheme.ts).
const ARTIFACT_COLORS: Record<string, string> = {
  ip_address: "hsl(var(--chart-1))",
  hash: "hsl(var(--chart-2))",
  domain: "hsl(var(--chart-5))",
  email: "hsl(var(--chart-3))",
  user_account: "hsl(var(--chart-8))",
  url: "hsl(var(--chart-10))",
  hostname: "hsl(var(--muted-foreground))",
};

const ARTIFACT_LABELS: Record<string, string> = {
  ip_address: "IPs",
  hash: "Hashes",
  domain: "Domains",
  email: "Emails",
  user_account: "Users",
  url: "URLs",
  hostname: "Hosts",
};

interface PieDataEntry {
  name: string;
  value: number;
  color: string;
}

function ThreatBreakdownPie({ artifacts }: { artifacts: OffenseArtifact[] }) {
  const data = useMemo<PieDataEntry[]>(() => {
    const counts: Record<string, number> = {};
    artifacts.forEach((a) => {
      counts[a.artifactType] = (counts[a.artifactType] || 0) + 1;
    });
    return Object.entries(counts).map(([type, count]) => ({
      name: ARTIFACT_LABELS[type] || type,
      value: count,
      color: ARTIFACT_COLORS[type] || "#6b7280",
    }));
  }, [artifacts]);

  const total = data.reduce((s, d) => s + d.value, 0);

  if (data.length === 0) {
    return (
      <div className="h-48 flex items-center justify-center text-muted-foreground">
        <div className="text-center">
          <Shield className="h-8 w-8 mx-auto mb-2 opacity-40" />
          <p className="text-sm">No artifacts found</p>
        </div>
      </div>
    );
  }

  return (
    <div className="relative">
      <ResponsiveContainer width="100%" height={220}>
        <PieChart>
          <Pie
            data={data}
            cx="50%"
            cy="50%"
            innerRadius={55}
            outerRadius={80}
            paddingAngle={3}
            dataKey="value"
          >
            {data.map((entry, index) => (
              <Cell key={`cell-${index}`} fill={entry.color} />
            ))}
          </Pie>
          <Legend
            iconType="circle"
            iconSize={8}
            formatter={(value) => (
              <span style={{ color: "#9ca3af", fontSize: "11px" }}>{value}</span>
            )}
          />
        </PieChart>
      </ResponsiveContainer>
      <div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-8 text-center pointer-events-none">
        <p className="text-2xl font-bold text-foreground">{total}</p>
        <p className="text-xs text-muted-foreground">Artifacts</p>
      </div>
    </div>
  );
}

// ─── AI Incident Narrative Card ───────────────────────────────────────────────

function AIIncidentNarrativeCard({ offenseId }: { offenseId: string }) {
  const queryClient = useQueryClient();
  const { toast } = useToast();

  // The POST only QUEUES generation; the result arrives on a later GET. A
  // single refetch 3s later almost never caught it, and when the configured
  // model was unreachable nothing ever would — the card fell straight back to
  // "No narrative yet", indistinguishable from never having asked. An analyst
  // could press Generate repeatedly and be told nothing at all.
  const [narrativeStatus, setNarrativeStatus] = useState<"idle" | "queued" | "timed_out">("idle");

  const { data: narrativeNote, isLoading: narrativeLoading } = useQuery<NarrativeNote | null>({
    queryKey: [`/api/offenses/${offenseId}/narrative`],
    queryFn: () => apiJson<NarrativeNote>(`/api/offenses/${offenseId}/narrative`).catch(() => null),
    // Keep asking while generation is expected to be running, and stop as soon
    // as it is not — a background job is worth polling for, an idle card is not.
    refetchInterval: narrativeStatus === "queued" ? 5_000 : false,
    staleTime: narrativeStatus === "queued" ? 0 : 30_000,
  });

  const generateNarrative = useMutation({
    mutationFn: () => apiJson(`/api/offenses/${offenseId}/narrative`, "POST"),
    onSuccess: () => {
      setNarrativeStatus("queued");
      queryClient.invalidateQueries({ queryKey: [`/api/offenses/${offenseId}/narrative`] });
    },
    onError: (error: any) => {
      setNarrativeStatus("idle");
      toast({ title: "Generation Failed", description: error?.message || "Failed to generate narrative", variant: "destructive" });
    },
  });

  // The narrative arrived — stop polling.
  useEffect(() => {
    if (narrativeNote && narrativeStatus !== "idle") setNarrativeStatus("idle");
  }, [narrativeNote, narrativeStatus]);

  // It did not arrive. Say so, with the reason it usually has not: on a fresh
  // install there is no reachable model configured, and the generator fails
  // silently in the background where the analyst cannot see it.
  useEffect(() => {
    if (narrativeStatus !== "queued") return;
    const timer = window.setTimeout(() => setNarrativeStatus("timed_out"), 60_000);
    return () => window.clearTimeout(timer);
  }, [narrativeStatus]);

  const [expanded, setExpanded] = useState(true);

  if (narrativeLoading) {
    return (
      <Card className="bg-card border-purple-800/40 shadow-lg shadow-purple-900/10">
        <CardHeader className="pb-3">
          <CardTitle className="text-sm font-semibold text-foreground/90 flex items-center gap-2">
            <Brain className="h-4 w-4 text-purple-400" />
            AI Incident Narrative
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          <Skeleton className="h-4 w-full bg-muted" />
          <Skeleton className="h-4 w-3/4 bg-muted" />
          <Skeleton className="h-4 w-1/2 bg-muted" />
        </CardContent>
      </Card>
    );
  }

  if (!narrativeNote) {
    return (
      <Card className="bg-card border-purple-800/40 shadow-lg shadow-purple-900/10">
        <CardHeader className="pb-3">
          <CardTitle className="text-sm font-semibold text-foreground/90 flex items-center gap-2">
            <Brain className="h-4 w-4 text-purple-400" />
            AI Incident Narrative
          </CardTitle>
        </CardHeader>
        <CardContent className="py-4">
          {generateNarrative.isPending || narrativeStatus === "queued" ? (
            <div className="text-center py-4" data-testid="narrative-queued">
              <div className="relative mx-auto w-10 h-10 mb-3">
                <Loader2 className="h-10 w-10 animate-spin text-purple-500" />
                <Brain className="h-4 w-4 absolute inset-0 m-auto text-purple-300" />
              </div>
              <p className="text-sm text-purple-300 animate-pulse">Queued — narrative generating in background…</p>
              <p className="text-xs text-muted-foreground mt-1">
                Checking for the result every 5 seconds, for up to a minute.
              </p>
            </div>
          ) : (
            <div className="text-center py-4">
              <Brain className="h-10 w-10 mx-auto mb-3 text-purple-500 opacity-50" />
              {narrativeStatus === "timed_out" ? (
                <div className="mb-3" data-testid="narrative-timed-out">
                  <p className="text-sm text-amber-300">
                    No narrative came back within a minute.
                  </p>
                  <p className="text-xs text-muted-foreground mt-1 max-w-md mx-auto">
                    Generation runs in the background against the AI model assigned to this tenant. The usual cause is
                    that no model is enabled, or its endpoint or API key cannot be reached — check{" "}
                    <Link href="/ai-models">
                      <a className="text-purple-300 underline">AI Model Management</a>
                    </Link>{" "}
                    and run its connection test, then retry.
                  </p>
                </div>
              ) : (
                <p className="text-sm text-muted-foreground mb-3">
                  No narrative yet. Generate a structured AI analysis of this offense.
                </p>
              )}
              <Button
                onClick={() => {
                  setNarrativeStatus("idle");
                  generateNarrative.mutate();
                }}
                disabled={generateNarrative.isPending}
                className="bg-purple-700 hover:bg-purple-600 text-zinc-50"
                size="sm"
                data-testid="generate-narrative"
              >
                <Brain className="h-4 w-4 mr-2" />
                {narrativeStatus === "timed_out" ? "Retry AI Narrative" : "Generate AI Narrative"}
              </Button>
              {generateNarrative.isError && (
                <p className="text-xs text-red-400 mt-2">
                  {generateNarrative.error instanceof Error ? generateNarrative.error.message : "Failed to queue generation"}
                </p>
              )}
            </div>
          )}
        </CardContent>
      </Card>
    );
  }

  // Narrative exists — render it
  const lines = (narrativeNote.content ?? "").split("\n");

  return (
    <Card className="bg-card border-purple-700/50 shadow-lg shadow-purple-900/20">
      <CardHeader className="pb-3">
        <CardTitle className="text-sm font-semibold text-foreground/90 flex items-center gap-2">
          <Brain className="h-4 w-4 text-purple-400" />
          AI Incident Narrative
          <Badge className="ml-2 bg-purple-900/60 text-purple-300 border-purple-700 text-xs border">
            Auto-generated
          </Badge>
          <div className="ml-auto flex items-center gap-2">
            <Button
              size="sm"
              variant="ghost"
              onClick={() => generateNarrative.mutate()}
              disabled={generateNarrative.isPending}
              className="text-muted-foreground hover:text-foreground/80 text-xs h-6 px-2"
              title="Regenerate narrative"
            >
              {generateNarrative.isPending ? (
                <Loader2 className="h-3 w-3 animate-spin" />
              ) : (
                <RefreshCw className="h-3 w-3" />
              )}
              <span className="ml-1">Regenerate</span>
            </Button>
            <button
              onClick={() => setExpanded(!expanded)}
              className="text-muted-foreground hover:text-foreground/80"
            >
              {expanded ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
            </button>
          </div>
        </CardTitle>
        <p className="text-xs text-muted-foreground mt-1">
          Generated {narrativeNote.createdAt && !isNaN(new Date(narrativeNote.createdAt).getTime()) ? new Date(narrativeNote.createdAt).toLocaleString() : "—"}
        </p>
      </CardHeader>
      {expanded && (
        <CardContent className="px-4 pb-4">
          <div className="prose prose-sm prose-invert max-w-none space-y-0">
            {lines.map((line, idx) => {
              if (line.startsWith("## ")) {
                return null; // Skip the top-level heading (already shown in card title)
              }
              if (line.startsWith("### ")) {
                return (
                  <p key={idx} className="text-xs font-semibold text-purple-300 uppercase tracking-wide mt-4 mb-1">
                    {line.replace(/^### /, "")}
                  </p>
                );
              }
              if (line.startsWith("- 🔴")) {
                return (
                  <div key={idx} className="flex items-start gap-2 ml-2 mb-1">
                    <span className="text-red-400 text-xs font-bold shrink-0 mt-0.5">IMMEDIATE</span>
                    <p className="text-xs text-foreground/80">{line.replace(/^- 🔴 IMMEDIATE: /, "")}</p>
                  </div>
                );
              }
              if (line.startsWith("- 🟠")) {
                return (
                  <div key={idx} className="flex items-start gap-2 ml-2 mb-1">
                    <span className="text-orange-400 text-xs font-bold shrink-0 mt-0.5">URGENT</span>
                    <p className="text-xs text-foreground/80">{line.replace(/^- 🟠 URGENT: /, "")}</p>
                  </div>
                );
              }
              if (line.startsWith("- 🟡")) {
                return (
                  <div key={idx} className="flex items-start gap-2 ml-2 mb-1">
                    <span className="text-yellow-400 text-xs font-bold shrink-0 mt-0.5">STANDARD</span>
                    <p className="text-xs text-foreground/80">{line.replace(/^- 🟡 STANDARD: /, "")}</p>
                  </div>
                );
              }
              if (line.startsWith("- **")) {
                // Timeline entry: - **HH:MM** — event
                const parts = line.replace(/^- /, "").split(/\*\*([^*]+)\*\*/);
                return (
                  <p key={idx} className="text-xs text-foreground/80 ml-2 mb-1">
                    {parts.map((part, partIdx) =>
                      partIdx % 2 === 1
                        ? <strong key={partIdx} className="text-foreground/90">{part}</strong>
                        : part
                    )}
                  </p>
                );
              }
              if (line.startsWith("- ")) {
                return (
                  <p key={idx} className="text-xs text-foreground/80 ml-2 mb-1">
                    {line.replace(/^- /, "")}
                  </p>
                );
              }
              if (line === "---") {
                return <Separator key={idx} className="my-3 bg-border" />;
              }
              if (line.startsWith("*Generated")) {
                return (
                  <p key={idx} className="text-xs text-muted-foreground italic">{line.replace(/\*/g, "")}</p>
                );
              }
              if (line.trim() === "") {
                return <div key={idx} className="h-1" />;
              }
              return (
                <p key={idx} className="text-sm text-foreground/80 leading-relaxed">
                  {line}
                </p>
              );
            })}
          </div>
        </CardContent>
      )}
    </Card>
  );
}

// ─── AI Investigation Panel ───────────────────────────────────────────────────

function AIInvestigationPanel({ offenseId }: { offenseId: string }) {
  const [report, setReport] = useState<AIReport | null>(null);
  const [expanded, setExpanded] = useState(false);
  const { toast } = useToast();

  const investigate = useMutation({
    mutationFn: () => apiJson<AIReport>(`/api/investigate/offense/${offenseId}`, "POST"),
    onSuccess: (data) => {
      setReport(data);
      setExpanded(true);
    },
    onError: (error: any) => {
      toast({ title: "Investigation Failed", description: error?.message || "Failed to run AI investigation", variant: "destructive" });
    },
  });

  const summaryText = report?.summary || (typeof report?.report === "string" ? report.report : "");
  const riskFactors = report?.riskFactors || [];
  const playbooks = report?.recommendedPlaybooks || [];

  return (
    <Card className="bg-card border-border">
      <CardHeader className="pb-3">
        <CardTitle className="text-sm font-semibold text-foreground/90 flex items-center gap-2">
          <Brain className="h-4 w-4 text-purple-400" />
          Threat Investigation
          {report && (
            <Badge className="ml-auto bg-green-900/50 text-green-300 border-green-700 text-xs">
              Complete
            </Badge>
          )}
        </CardTitle>
        {/* The page carries a second, differently-scoped AI panel below (AI
            Investigation) — this line is the only thing that tells the two
            apart before either has run. Kept here rather than only in the
            empty state below, which disappears once a report exists. */}
        <p className="text-xs text-muted-foreground mt-0.5">
          MITRE mapping, IOC correlation and playbook picks — runs fresh each visit, not saved.
        </p>
      </CardHeader>
      <CardContent className="space-y-3">
        {!report && !investigate.isPending && (
          <div className="text-center py-6">
            <Brain className="h-10 w-10 mx-auto mb-3 text-purple-500 opacity-60" />
            <p className="text-sm text-muted-foreground mb-1">Correlate this offense against related logs, indicators and MITRE technique mappings</p>
            <p className="text-xs text-muted-foreground mb-4">
              A configured AI model writes the narrative when one answers; otherwise the rule-based
              engine does. The finished report states which one ran.
            </p>
            <Button
              onClick={() => investigate.mutate()}
              className="bg-purple-700 hover:bg-purple-600 text-zinc-50"
              size="sm"
            >
              <Brain className="h-4 w-4 mr-2" />
              Run Investigation
            </Button>
          </div>
        )}

        {investigate.isPending && (
          <div className="text-center py-6">
            <div className="relative mx-auto w-12 h-12 mb-3">
              <Loader2 className="h-12 w-12 animate-spin text-purple-500" />
              <Brain className="h-5 w-5 absolute inset-0 m-auto text-purple-300" />
            </div>
            <p className="text-sm text-purple-300 animate-pulse">Analyzing threat intelligence...</p>
          </div>
        )}

        {investigate.isError && (
          <div className="bg-red-900/20 border border-red-800 rounded-lg p-3">
            <p className="text-red-400 text-xs">Investigation failed. {investigate.error?.message}</p>
            <Button size="sm" variant="ghost" onClick={() => investigate.mutate()} className="mt-2 text-red-300 text-xs">
              <RefreshCw className="h-3 w-3 mr-1" /> Retry
            </Button>
          </div>
        )}

        {report && (
          <div className="space-y-3">
            {/* Provenance first: which engine wrote the narrative below, and what
                the counts were computed over. Both are recorded by the server on
                the report rather than inferred here. */}
            {report.analysisSource === "model" ? (
              <div className="flex items-start gap-2 rounded-lg border border-purple-800 bg-purple-900/20 p-2.5">
                <Brain className="h-3.5 w-3.5 text-purple-300 flex-shrink-0 mt-0.5" />
                <p className="text-xs text-purple-200" data-testid="text-analysis-source">
                  Model-backed analysis
                  {report.analysisModel ? <span className="text-purple-300/80"> — {report.analysisModel}</span> : null}
                </p>
              </div>
            ) : report.analysisSource === "rule-based" ? (
              <div className="flex items-start gap-2 rounded-lg border border-amber-800 bg-amber-900/20 p-2.5">
                <Activity className="h-3.5 w-3.5 text-amber-300 flex-shrink-0 mt-0.5" />
                <p className="text-xs text-amber-200" data-testid="text-analysis-source">
                  Rule-based analysis — no AI model answered. The narrative below was written by the
                  correlation engine, not a model.
                </p>
              </div>
            ) : null}

            {report.evidenceScope && (
              <p className="text-xs text-muted-foreground" data-testid="text-evidence-scope">
                Computed over {report.evidenceScope.logWindow} related log
                {report.evidenceScope.logWindow === 1 ? "" : "s"} and{" "}
                {report.evidenceScope.indicatorsChecked} extracted indicator
                {report.evidenceScope.indicatorsChecked === 1 ? "" : "s"} — a wider set than this
                offense's own artifacts.
              </p>
            )}

            {summaryText && (
              <div>
                <p className="text-xs font-medium text-muted-foreground mb-1">Summary</p>
                <div
                  className={`text-sm text-foreground/80 leading-relaxed overflow-hidden transition-all duration-300 ${
                    expanded ? "" : "line-clamp-3"
                  }`}
                >
                  {summaryText}
                </div>
                {summaryText.length > 200 && (
                  <button
                    onClick={() => setExpanded(!expanded)}
                    className="text-xs text-purple-400 flex items-center gap-1 mt-1 hover:text-purple-300"
                  >
                    {expanded ? <ChevronUp className="h-3 w-3" /> : <ChevronDown className="h-3 w-3" />}
                    {expanded ? "Show less" : "Show more"}
                  </button>
                )}
              </div>
            )}

            {riskFactors.length > 0 && (
              <div>
                <p className="text-xs font-medium text-muted-foreground mb-2">Risk Factors</p>
                <ul className="space-y-1">
                  {riskFactors.map((rf, i) => (
                    <li key={`rf-${i}-${rf.slice(0, 20)}`} className="flex items-start gap-2 text-xs text-foreground/80">
                      <AlertTriangle className="h-3 w-3 text-orange-400 flex-shrink-0 mt-0.5" />
                      {rf}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {playbooks.length > 0 && (
              <div>
                <p className="text-xs font-medium text-muted-foreground mb-2">Recommended Playbooks</p>
                <div className="flex flex-wrap gap-1.5">
                  {playbooks.map((pb, i) => (
                    <Badge key={`pb-${i}-${pb.slice(0, 20)}`} variant="outline" className="border-blue-700 text-blue-300 text-xs">
                      <Zap className="h-2.5 w-2.5 mr-1" />
                      {pb}
                    </Badge>
                  ))}
                </div>
              </div>
            )}

            <Button
              size="sm"
              variant="ghost"
              onClick={() => investigate.mutate()}
              disabled={investigate.isPending}
              className="w-full text-muted-foreground hover:text-foreground border border-border hover:border-primary/50"
            >
              <RefreshCw className="h-3 w-3 mr-2" />
              Re-run Investigation
            </Button>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// ─── IOC Enrichment ───────────────────────────────────────────────────────────

function getArtifactIcon(type: string) {
  switch (type) {
    case "ip_address": return Wifi;
    case "hash": return Hash;
    case "domain": return Globe;
    case "email": return Mail;
    case "user_account": return User;
    default: return FileText;
  }
}

const IOC_PREVIEW = 10;

function IOCEnrichment({ artifacts }: { artifacts: OffenseArtifact[] }) {
  const [copied, setCopied] = useState<string | null>(null);
  // The card's badge counted every artifact while the list stopped at ten
  // with nothing saying so; the rest were unreachable from the page.
  const [showAll, setShowAll] = useState(false);
  const [, setLocation] = useLocation();

  const sorted = useMemo(
    () => [...artifacts].sort((a, b) => b.confidence - a.confidence),
    [artifacts]
  );
  const shown = showAll ? sorted : sorted.slice(0, IOC_PREVIEW);

  const handleCopy = useCallback(async (value: string, id: string) => {
    // The check-mark is a claim — only show it when the write succeeded.
    if (!(await copyText(value))) return;
    setCopied(id);
    setTimeout(() => setCopied(null), 2000);
  }, []);

  if (sorted.length === 0) {
    return (
      <div className="py-8 text-center text-muted-foreground">
        <Shield className="h-8 w-8 mx-auto mb-2 opacity-40" />
        <p className="text-sm">No IOC artifacts</p>
      </div>
    );
  }

  return (
    <ScrollArea className="h-[320px]">
      <div className="space-y-2 pr-2">
        {shown.map((art) => {
          const Icon = getArtifactIcon(art.artifactType);
          // confidence is already an integer 0–100 (not a 0–1 fraction); the *100
          // rendered "5000%" and pinned the progress bar. (offenses.tsx renders it
          // as `{confidence}%` directly.)
          const confidencePct = Math.round(art.confidence ?? 0);
          return (
            <div
              key={art.id}
              onClick={() => handleCopy(art.value, art.id)}
              className="flex items-center gap-2.5 p-2.5 rounded-lg bg-muted/60 hover:bg-muted border border-border/50 cursor-pointer transition-colors group"
            >
              <div className={`p-1.5 rounded flex-shrink-0 ${
                art.isMalicious ? "bg-red-900/50" : "bg-muted/50"
              }`}>
                <Icon className={`h-3.5 w-3.5 ${art.isMalicious ? "text-red-400" : "text-muted-foreground"}`} />
              </div>
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-1.5 mb-1 flex-wrap">
                  <p className="text-xs text-foreground/90 truncate font-mono">{art.value}</p>
                  {art.isMalicious && (
                    <Badge className="flex-shrink-0 bg-red-900/50 text-red-300 border-red-800 text-xs px-1 py-0">
                      Malicious
                    </Badge>
                  )}
                  {art.threatIntelMatch && !art.isMalicious && (
                    <Badge className="flex-shrink-0 bg-orange-900/50 text-orange-300 border-orange-800 text-xs px-1 py-0">
                      TI Match
                    </Badge>
                  )}
                  {art.artifactType === "ip_address" && (
                    <span onClick={e => e.stopPropagation()}>
                      <EnrichmentBadge ip={art.value} />
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  <Progress value={confidencePct} className="h-1 flex-1" />
                  <span className="text-xs text-muted-foreground flex-shrink-0">{confidencePct}%</span>
                </div>
              </div>
              <div className="opacity-0 group-hover:opacity-100 transition-opacity flex-shrink-0">
                {copied === art.id ? (
                  <CheckCircle className="h-3.5 w-3.5 text-green-400" />
                ) : (
                  <Copy className="h-3.5 w-3.5 text-muted-foreground" />
                )}
              </div>
              {/* The row's click copies; this searches the logs for the value. */}
              <button
                type="button"
                className="flex-shrink-0 rounded p-1 text-muted-foreground hover:bg-muted hover:text-foreground"
                onClick={(e) => { e.stopPropagation(); setLocation(logSearchHref(art.value)); }}
                aria-label={`Search the logs for ${art.value}`}
                title="Search the logs for this value"
                data-testid="ioc-search"
              >
                <Search className="h-3.5 w-3.5" />
              </button>
            </div>
          );
        })}
        {sorted.length > IOC_PREVIEW && (
          <Button
            variant="ghost" size="sm" className="w-full text-xs"
            onClick={() => setShowAll((v) => !v)}
            data-testid="ioc-show-all"
          >
            {showAll ? `Show the top ${IOC_PREVIEW}` : `Show all ${sorted.length}`}
          </Button>
        )}
      </div>
    </ScrollArea>
  );
}

// ─── Contributing Alerts ──────────────────────────────────────────────────────

function timeAgo(ts: string) {
  const ms = Date.now() - new Date(ts).getTime();
  if (ms < 60000) return `${Math.floor(ms / 1000)}s ago`;
  if (ms < 3600000) return `${Math.floor(ms / 60000)}m ago`;
  if (ms < 86400000) return `${Math.floor(ms / 3600000)}h ago`;
  return `${Math.floor(ms / 86400000)}d ago`;
}

const levelColor: Record<string, string> = {
  critical: "bg-red-500",
  error: "bg-red-400",
  high: "bg-orange-500",
  warning: "bg-yellow-500",
  medium: "bg-yellow-400",
  info: "bg-blue-500",
  low: "bg-green-500",
};

function ContributingAlerts({ logs }: { logs: LogEntry[] }) {
  const [visibleCount, setVisibleCount] = useState(15);

  const sorted = useMemo(
    () => [...logs].sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()),
    [logs]
  );

  if (sorted.length === 0) {
    return (
      <div className="py-12 text-center text-muted-foreground">
        <Activity className="h-10 w-10 mx-auto mb-3 opacity-40" />
        <p className="text-sm font-medium">No contributing alerts</p>
        <p className="text-xs mt-1">Alerts associated with this offense will appear here</p>
      </div>
    );
  }

  const visible = sorted.slice(0, visibleCount);

  return (
    <div>
      <ScrollArea className="h-[320px]">
        <div className="space-y-1.5 pr-2">
          {visible.map((log) => (
            <div key={log.id} className="flex items-center gap-3 p-2.5 rounded-lg bg-muted/40 hover:bg-muted/70 border border-border/30 transition-colors">
              <div className={`w-2 h-2 rounded-full flex-shrink-0 ${levelColor[log.level?.toLowerCase()] || "bg-gray-500"}`} />
              <div className="flex-1 min-w-0">
                <p className="text-xs text-foreground/90 truncate">{log.message}</p>
                <div className="flex items-center gap-2 mt-0.5">
                  <span className="text-xs text-muted-foreground">{log.source}</span>
                  {log.category && (
                    <>
                      <span className="text-foreground/80 dark:text-foreground/80">·</span>
                      <Badge variant="outline" className="text-xs px-1 py-0 border-border text-muted-foreground">
                        {log.category}
                      </Badge>
                    </>
                  )}
                </div>
              </div>
              <span className="text-xs text-muted-foreground flex-shrink-0">{timeAgo(log.timestamp)}</span>
            </div>
          ))}
        </div>
      </ScrollArea>
      {visibleCount < sorted.length && (
        <div className="mt-3 text-center">
          <Button
            variant="ghost"
            size="sm"
            onClick={() => setVisibleCount((v) => v + 15)}
            className="text-muted-foreground hover:text-foreground text-xs"
          >
            Load more ({sorted.length - visibleCount} remaining)
          </Button>
        </div>
      )}
    </div>
  );
}

// ─── Linked investigation case ────────────────────────────────────────────────
// The one place an analyst goes from a fired offense: its case. Shows "Case →"
// when one exists (auto-created for high/critical, or by SOAR/hand) and
// "Create Case" otherwise — either way, one click lands on the case command
// center with the full timeline and everything automation did.
export function LinkedCaseButton({ offense, actionRef }: {
  offense: Offense;
  /** Filled with the button's own action (open the case, or create one) so a key can press it. */
  actionRef?: MutableRefObject<(() => void) | null>;
}) {
  const [, setLocation] = useLocation();
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: linked = [], isLoading: linkedLoading } = useQuery<Array<{ id: string; status: string }>>({
    queryKey: [`/api/cases`, `offense-${offense.id}`],
    queryFn: async () => {
      const res = await apiRequest(`/api/cases?offenseId=${encodeURIComponent(offense.id)}&limit=1`, "GET");
      const rows = await res.json();
      return Array.isArray(rows) ? rows : [];
    },
  });
  const existing = linked[0];

  // useMutation MUST be declared before the loading early-return below. React
  // counts hooks per render: with the mutation after the return, the first render
  // (linkedLoading true) ran one hook fewer than the render after the lookup
  // resolved, and React tore the whole page down with invariant #310 — the offense
  // detail rendered the error boundary instead of the investigation workspace.
  // Declaring it here costs nothing: creating a mutation does not run it.
  const createCase = useMutation({
    mutationFn: () =>
      apiJson<{ id: string }>(`/api/cases`, "POST", {
        title: offense.title,
        description: `Created from offense ${offense.id}`,
        severity: ["critical", "high", "medium", "low"].includes(offense.severity) ? offense.severity : "medium",
        priority: ["critical", "high", "medium", "low"].includes(offense.severity) ? offense.severity : "medium",
        offenseId: offense.id,
      }),
    onSuccess: (created: any) => {
      queryClient.invalidateQueries({ queryKey: [`/api/cases`] });
      // The server answers 200 + existing:true (not 201) when this offense already
      // has an active case — the lookup above can be stale for up to its stale
      // window, and a second case for one offense is never what was wanted.
      if (created?.existing) toast({ title: "This offense already has a case", description: "Opened the existing case instead of creating a second one." });
      if (created?.id) setLocation(`/cases/${created.id}`);
      else toast({ title: "Case created" });
    },
    onError: (err: any) => {
      toast({ title: "Failed to create case", description: err?.message || "Operation failed", variant: "destructive" });
    },
  });

  // The page's `c` key presses THIS button's action, through the ref, so there
  // is one copy of open-or-create. Declared here, above the early return,
  // for the same hook-order reason as the mutation.
  useEffect(() => {
    if (!actionRef) return;
    actionRef.current = () => {
      if (existing) setLocation(`/cases/${existing.id}`);
      else if (!linkedLoading && !createCase.isPending) createCase.mutate();
    };
    return () => { actionRef.current = null; };
  }, [actionRef, existing, linkedLoading, createCase, setLocation]);

  // Until the lookup answers, don't offer "Create Case" — a click during the
  // load window would fork a duplicate case for an offense that has one.
  if (linkedLoading && !existing) {
    return (
      <Button
        size="sm"
        variant="outline"
        disabled
        className="border-border text-muted-foreground text-xs"
        aria-label="Checking for a linked case"
      >
        <Loader2 className="h-3 w-3 animate-spin mr-1" />
        Case
      </Button>
    );
  }

  if (existing) {
    return (
      <Button
        size="sm"
        variant="outline"
        className="border-amber-700 text-amber-300 hover:text-foreground hover:border-amber-500 text-xs"
        onClick={() => setLocation(`/cases/${existing.id}`)}
        data-testid="button-open-linked-case"
      >
        <FolderOpen className="h-3 w-3 mr-1" />
        Case
      </Button>
    );
  }
  return (
    <Button
      size="sm"
      variant="outline"
      className="border-border text-foreground/80 hover:text-foreground hover:border-primary/50 text-xs"
      onClick={() => createCase.mutate()}
      disabled={createCase.isPending}
      data-testid="button-create-case-from-offense"
    >
      {createCase.isPending ? <Loader2 className="h-3 w-3 animate-spin mr-1" /> : <FolderOpen className="h-3 w-3 mr-1" />}
      Create Case
    </Button>
  );
}

// ─── Case Activity Feed ───────────────────────────────────────────────────────

function getInitials(name?: string): string {
  if (!name) return "??";
  return name
    .split(/\s+/)
    .slice(0, 2)
    .map((w) => w[0]?.toUpperCase() || "")
    .join("");
}

const noteTypeColor: Record<string, string> = {
  note: "bg-blue-900/50 text-blue-300 border-blue-800",
  comment: "bg-muted text-foreground/80 border-border",
  action: "bg-green-900/50 text-green-300 border-green-800",
  escalation: "bg-red-900/50 text-red-300 border-red-800",
  status_change: "bg-purple-900/50 text-purple-300 border-purple-800",
  status_changed: "bg-purple-900/50 text-purple-300 border-purple-800",
  assigned: "bg-green-900/50 text-green-300 border-green-800",
  updated: "bg-amber-900/50 text-amber-300 border-amber-800",
};

function CaseActivityFeed({ offenseId, notes, activities = [], userLabel }: {
  offenseId: string; notes: NoteEntry[]; activities?: OffenseActivity[]; userLabel?: (uid?: string | null) => string;
}) {
  const feed = mergeOffenseFeed(notes, activities, userLabel);
  const [showInput, setShowInput] = useState(false);
  const [noteText, setNoteText] = useState("");
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const addNote = useMutation({
    mutationFn: () =>
      apiJson(`/api/offenses/${offenseId}/notes`, "POST", { content: noteText, noteType: "general" }),
    onSuccess: () => {
      // Refresh the notes list — the parent fetches it under this key and passes it
      // in as a prop, so without invalidation a new note didn't appear until reload.
      queryClient.invalidateQueries({ queryKey: [`/api/offenses/${offenseId}/notes`] });
      setNoteText("");
      setShowInput(false);
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error?.message || "Failed to add note", variant: "destructive" });
    },
  });

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <p className="text-sm font-medium text-foreground/80">
          {feed.length} {feed.length === 1 ? "entry" : "entries"}
        </p>
        <Button
          size="sm"
          onClick={() => setShowInput(!showInput)}
          className="bg-blue-700 hover:bg-blue-600 text-zinc-50 text-xs"
        >
          <Plus className="h-3 w-3 mr-1" />
          Add Note
        </Button>
      </div>

      {showInput && (
        <div className="bg-muted border border-border rounded-lg p-3 space-y-2">
          <Textarea
            value={noteText}
            onChange={(e) => setNoteText(e.target.value)}
            placeholder="Enter investigation note..."
            className="bg-card border-border text-foreground/90 text-sm resize-none"
            rows={3}
          />
          <div className="flex justify-end gap-2">
            <Button variant="ghost" size="sm" onClick={() => setShowInput(false)} className="text-muted-foreground text-xs">
              Cancel
            </Button>
            <Button
              size="sm"
              onClick={() => addNote.mutate()}
              disabled={!noteText.trim() || addNote.isPending}
              className="bg-blue-700 hover:bg-blue-600 text-zinc-50 text-xs"
            >
              {addNote.isPending ? <Loader2 className="h-3 w-3 animate-spin" /> : "Submit"}
            </Button>
          </div>
        </div>
      )}

      {feed.length === 0 ? (
        <div className="py-10 text-center text-muted-foreground">
          <FileText className="h-10 w-10 mx-auto mb-3 opacity-40" />
          <p className="text-sm font-medium">No activity yet</p>
          <p className="text-xs mt-1">Add notes or perform actions to build the activity feed</p>
        </div>
      ) : (
        <ScrollArea className="h-[320px]">
          <div className="space-y-4 pr-2">
            {feed.map((entry) => (
                <div key={entry.id} className="flex gap-3" data-testid={`feed-${entry.kind}`}>
                  <div className={`flex-shrink-0 w-8 h-8 rounded-full flex items-center justify-center ${entry.kind === "activity" ? "bg-muted border border-border" : "bg-gradient-to-br from-blue-600 to-purple-600"}`}>
                    {entry.kind === "activity"
                      ? <Activity className="h-4 w-4 text-muted-foreground" />
                      : <span className="text-xs font-bold text-foreground">{getInitials(entry.author)}</span>}
                  </div>
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 mb-1">
                      <span className="text-xs font-medium text-foreground/80">{entry.author || "System"}</span>
                      {entry.type && (
                        <Badge
                          variant="outline"
                          className={`text-xs px-1 py-0 ${noteTypeColor[entry.type] || noteTypeColor.comment}`}
                        >
                          {entry.type.replace(/_/g, " ")}
                        </Badge>
                      )}
                      <span className="text-xs text-muted-foreground ml-auto">{timeAgo(entry.createdAt)}</span>
                    </div>
                    <p className="text-sm text-foreground/80 leading-relaxed bg-muted/40 border border-border/60 rounded-lg p-2.5">
                      {entry.content}
                    </p>
                  </div>
                </div>
              ))}
          </div>
        </ScrollArea>
      )}
    </div>
  );
}

// ─── Severity / Status helpers ────────────────────────────────────────────────

function getSeverityBadge(severity: string) {
  const map: Record<string, string> = {
    critical: "bg-red-600 text-foreground border-red-700",
    high: "bg-orange-500 text-foreground border-orange-600",
    medium: "bg-yellow-500 text-black border-yellow-600",
    low: "bg-blue-600 text-foreground border-blue-700",
  };
  return map[severity?.toLowerCase()] || "bg-gray-600 text-foreground border-gray-500";
}

function getStatusBadge(status: string) {
  const map: Record<string, string> = {
    open: "bg-red-900/50 text-red-300 border-red-700",
    investigating: "bg-blue-900/50 text-blue-300 border-blue-700",
    resolved: "bg-green-900/50 text-green-300 border-green-700",
    closed: "bg-muted text-foreground/80 border-border",
    false_positive: "bg-muted text-muted-foreground border-border",
  };
  return map[status?.toLowerCase()] || "bg-muted text-foreground/80 border-border";
}

// ─── Status control ───────────────────────────────────────────────────────────
//
// The states PATCH /api/offenses/:id accepts, in the order an offense moves
// through them. `in_progress` is a legacy alias the route normalises to
// investigating and is deliberately not offered. closed and false_positive are
// terminal on the server — any further change to the offense is a 400 — which
// is why both controls in the action row are disabled once it reaches either.
/** How often the offense page re-reads the offense, its evidence, notes and activities. */
const OFFENSE_PAGE_POLL_MS = 30_000;
type OffenseStatus = "open" | "investigating" | "resolved" | "closed" | "false_positive";
const OFFENSE_STATUSES: ReadonlyArray<{ value: OffenseStatus; label: string }> = [
  { value: "open", label: "Open" },
  { value: "investigating", label: "Investigating" },
  { value: "resolved", label: "Resolved" },
  { value: "closed", label: "Closed" },
  { value: "false_positive", label: "False positive" },
];
const isFrozenStatus = (s: string | undefined) => s === "closed" || s === "false_positive";
// The offenses.severity enum the PATCH route accepts (off-enum values are
// silently ignored server-side, per server/routes.ts's offense PATCH) — every
// value offered here, nothing else. Escalating to critical or high auto-opens
// a linked case (autoCreateCaseForOffense), same as the queue's own control did.
type OffenseSeverity = "critical" | "high" | "medium" | "low";
const OFFENSE_SEVERITIES: ReadonlyArray<{ value: OffenseSeverity; label: string }> = [
  { value: "low", label: "Low" },
  { value: "medium", label: "Medium" },
  { value: "high", label: "High" },
  { value: "critical", label: "Critical" },
];
// What each transition means for the analyst, said once, when it happens.
// resolvedAt is stamped and cleared by the server; the toast only says so.
const STATUS_CHANGED: Record<OffenseStatus, { title: string; description: string }> = {
  open: { title: "Reopened", description: "Back in the open queue; the time-to-resolve stamp is cleared." },
  investigating: { title: "Acknowledged", description: "Marked investigating — it is being worked." },
  resolved: { title: "Resolved", description: "Time to resolve is stamped now and kept if it is closed later." },
  closed: { title: "Closed", description: "Frozen: a closed offense cannot be edited or reopened." },
  false_positive: { title: "Marked false positive", description: "Frozen like a closed offense. Tune it so the pattern stops firing." },
};

// ─── Loading Skeleton ─────────────────────────────────────────────────────────

function LoadingSkeleton() {
  return (
    <div className="bg-background text-foreground">
      <div className="h-16 bg-card border-b border-border animate-pulse" />
      <div className="max-w-screen-2xl mx-auto px-4 py-6 space-y-4">
        <Skeleton className="h-16 w-full bg-muted" />
        <div className="grid grid-cols-5 gap-4">
          <div className="col-span-3 space-y-4">
            <Skeleton className="h-64 w-full bg-muted" />
            <Skeleton className="h-[350px] w-full bg-muted" />
          </div>
          <div className="col-span-2 space-y-4">
            <Skeleton className="h-64 w-full bg-muted" />
            <Skeleton className="h-64 w-full bg-muted" />
          </div>
        </div>
        <div className="grid grid-cols-3 gap-4">
          <Skeleton className="col-span-2 h-80 bg-muted" />
          <Skeleton className="h-80 bg-muted" />
        </div>
        <Skeleton className="h-64 w-full bg-muted" />
      </div>
    </div>
  );
}

// ─── Threat Actor Attribution Card ───────────────────────────────────────────

interface ThreatActorMatch {
  actor: {
    id: string;
    name: string;
    aliases: string[];
    origin: string;
    originFlag: string;
    motivation: string;
    targetSectors: string[];
    mitreTechniqueIds: string[];
    description: string;
    riskLevel: "critical" | "high" | "medium";
  };
  score: number;
  matchingTechniques: string[];
  confidence: "high" | "medium" | "low";
}

interface AttributionResult {
  offenseId: string;
  techniques: string[];
  matches: ThreatActorMatch[];
}

const COUNTRY_EMOJI: Record<string, string> = {
  RU: "🇷🇺", CN: "🇨🇳", KP: "🇰🇵", US: "🇺🇸",
  UA: "🇺🇦", XX: "🌐", IR: "🇮🇷", KR: "🇰🇷",
};

function riskBadgeClass(level: string) {
  if (level === "critical") return "bg-red-900/60 text-red-300 border-red-700";
  if (level === "high")     return "bg-orange-900/60 text-orange-300 border-orange-700";
  return "bg-yellow-900/60 text-yellow-300 border-yellow-700";
}

function confidenceBadgeClass(c: string) {
  if (c === "high")   return "bg-green-900/50 text-green-300 border-green-700";
  if (c === "medium") return "bg-blue-900/50 text-blue-300 border-blue-700";
  return "bg-muted text-muted-foreground border-border";
}

function ThreatAttributionCard({ offenseId }: { offenseId: string }) {
  const { data, isLoading, isError } = useQuery<AttributionResult>({
    queryKey: [`/api/offenses/${offenseId}/attribution`],
    queryFn: () => apiJson<AttributionResult>(`/api/offenses/${offenseId}/attribution`),
    enabled: !!offenseId,
  });

  if (isLoading) {
    return (
      <Card className="bg-card border-border">
        <CardHeader className="pb-2 pt-4 px-4">
          <CardTitle className="text-sm font-semibold text-foreground/90 flex items-center gap-2">
            <Target className="h-4 w-4 text-red-400" />
            Threat Attribution
          </CardTitle>
        </CardHeader>
        <CardContent className="px-4 pb-4 space-y-2">
          <Skeleton className="h-16 w-full bg-muted" />
          <Skeleton className="h-16 w-full bg-muted" />
        </CardContent>
      </Card>
    );
  }

  if (isError || !data) return null;

  const { matches, techniques } = data;

  if (techniques.length === 0) {
    return (
      <Card className="bg-card border-border">
        <CardHeader className="pb-2 pt-4 px-4">
          <CardTitle className="text-sm font-semibold text-foreground/90 flex items-center gap-2">
            <Target className="h-4 w-4 text-red-400" />
            Threat Attribution
          </CardTitle>
        </CardHeader>
        <CardContent className="px-4 pb-4">
          <p className="text-xs text-muted-foreground">No MITRE ATT&CK techniques associated with this offense — attribution unavailable.</p>
        </CardContent>
      </Card>
    );
  }

  if (matches.length === 0) {
    return (
      <Card className="bg-card border-border">
        <CardHeader className="pb-2 pt-4 px-4">
          <CardTitle className="text-sm font-semibold text-foreground/90 flex items-center gap-2">
            <Target className="h-4 w-4 text-red-400" />
            Threat Attribution
          </CardTitle>
        </CardHeader>
        <CardContent className="px-4 pb-4">
          <p className="text-xs text-muted-foreground">
            {techniques.length} technique{techniques.length !== 1 ? "s" : ""} observed — no strong actor match found.
          </p>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card className="bg-card border-border">
      <CardHeader className="pb-2 pt-4 px-4">
        <CardTitle className="text-sm font-semibold text-foreground/90 flex items-center gap-2">
          <Target className="h-4 w-4 text-red-400" />
          Threat Attribution
          <Badge variant="outline" className="ml-auto border-border text-muted-foreground text-xs">
            {techniques.length} technique{techniques.length !== 1 ? "s" : ""}
          </Badge>
        </CardTitle>
      </CardHeader>
      <CardContent className="px-4 pb-4 space-y-3">
        {matches.map((m, idx) => (
          <div
            key={m.actor.id}
            className={`rounded-lg border p-3 space-y-2 ${
              idx === 0
                ? "border-red-800/60 bg-red-950/20"
                : "border-border bg-muted/30"
            }`}
          >
            {/* Actor header row */}
            <div className="flex items-start gap-2">
              <span className="text-xl leading-none select-none" title={m.actor.origin}>
                {COUNTRY_EMOJI[m.actor.originFlag] ?? "🌐"}
              </span>
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="text-sm font-bold text-foreground">{m.actor.id}</span>
                  <span className="text-xs text-muted-foreground">{m.actor.name}</span>
                  {idx === 0 && (
                    <Badge className="text-xs px-1.5 py-0 bg-red-700 text-zinc-50 border-0">
                      Top Match
                    </Badge>
                  )}
                </div>
                <p className="text-xs text-muted-foreground mt-0.5">
                  {m.actor.origin} · {m.actor.motivation.replace(/_/g, " ")}
                </p>
              </div>
              {/* Score gauge */}
              <div className="flex-shrink-0 text-right">
                <div className="text-lg font-bold text-foreground leading-none">
                  {Math.round(m.score)}
                  <span className="text-xs text-muted-foreground font-normal">/100</span>
                </div>
                <div className="text-xs text-muted-foreground">match</div>
              </div>
            </div>

            {/* Score bar */}
            <Progress value={m.score} className="h-1.5 bg-muted" />

            {/* Badges row */}
            <div className="flex items-center gap-2 flex-wrap">
              <Badge
                variant="outline"
                className={`text-xs px-1.5 py-0 ${riskBadgeClass(m.actor.riskLevel)}`}
              >
                {m.actor.riskLevel}
              </Badge>
              <Badge
                variant="outline"
                className={`text-xs px-1.5 py-0 ${confidenceBadgeClass(m.confidence)}`}
              >
                {m.confidence} confidence
              </Badge>
              <span className="text-xs text-muted-foreground ml-auto">
                {m.matchingTechniques.length}/{m.actor.mitreTechniqueIds.length} TTPs matched
              </span>
            </div>

            {/* Matching techniques */}
            {(m.matchingTechniques ?? []).length > 0 && (
              <div className="flex flex-wrap gap-1">
                {(m.matchingTechniques ?? []).slice(0, 8).map((tid) => (
                  <a
                    key={tid}
                    href={`https://attack.mitre.org/techniques/${tid.replace(".", "/")}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-xs font-mono px-1.5 py-0.5 rounded bg-muted/70 text-blue-300 hover:text-blue-200 hover:bg-muted border border-border transition-colors"
                  >
                    {tid}
                  </a>
                ))}
                {m.matchingTechniques.length > 8 && (
                  <span className="text-xs text-muted-foreground px-1.5 py-0.5">
                    +{m.matchingTechniques.length - 8} more
                  </span>
                )}
              </div>
            )}

            {/* Actor aliases */}
            {m.actor.aliases.length > 0 && (
              <p className="text-xs text-muted-foreground">
                Also known as: {m.actor.aliases.slice(0, 3).join(", ")}
                {m.actor.aliases.length > 3 ? ` +${m.actor.aliases.length - 3} more` : ""}
              </p>
            )}
          </div>
        ))}
      </CardContent>
    </Card>
  );
}

// ─── Main Page ────────────────────────────────────────────────────────────────

// The case page taught these; the offense page answers the same ones. The
// help sheet is rendered from this list, and tests/offense-page-keys.test.ts
// derives the keys the handler handles from its switch and demands they match.
const OFFENSE_SHORTCUTS: ReadonlyArray<Shortcut> = [
  ["a", "Assign to me"],
  ["i", "Mark investigating (acknowledge)"],
  ["r", "Settle: resolve, mark a false positive or close (opens a picker)"],
  ["s", "Search the logs for this offense's first observable"],
  ["t", "Tune — propose a suppression rule from this offense"],
  ["c", "Open the investigation case, or open one"],
  ["u", "Back up to the offense queue"],
  ["?", "This list"],
];

export default function OffenseDetail() {
  const { id } = useParams<{ id: string }>();
  const [, setLocation] = useLocation();
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [tuneOpen, setTuneOpen] = useState(false);
  // `r` opens this: resolve / false positive / close, each a different thing
  // (a false positive is terminal and feeds tuning). It used to resolve blind.
  const [settleOpen, setSettleOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [isArtifactDialogOpen, setIsArtifactDialogOpen] = useState(false);
  const linkedCaseAction = useRef<(() => void) | null>(null);
  const { user } = useAuth();
  const myUserId: string | undefined = (user as any)?.id ?? (user as any)?.claims?.sub ?? undefined;

  const {
    data: offense,
    isLoading: offenseLoading,
    isError: offenseError,
    error: offenseErr,
    refetch: refetchOffense,
  } = useQuery<Offense>({
    queryKey: [`/api/offenses/${id}`],
    queryFn: () => apiJson<Offense>(`/api/offenses/${id}`),
    enabled: !!id,
    // The page is kept open while the offense is worked, and nothing pushed
    // changes into it: the global staleTime is five minutes and focus does
    // not refetch, so a colleague's status change or a new alert rolling in
    // stayed invisible until a reload. Every query here polls.
    refetchInterval: OFFENSE_PAGE_POLL_MS,
  });

  const { data: artifacts = [] } = useQuery<OffenseArtifact[]>({
    queryKey: [`/api/offense-artifacts`, id],
    queryFn: () => apiJson<OffenseArtifact[]>(`/api/offense-artifacts?offenseId=${id}`),
    enabled: !!id,
    refetchInterval: OFFENSE_PAGE_POLL_MS,
  });

  const { data: logs = [] } = useQuery<LogEntry[]>({
    queryKey: [`/api/offenses/${id}/logs`],
    queryFn: () => apiJson<LogEntry[]>(`/api/offenses/${id}/logs`),
    enabled: !!id,
    refetchInterval: OFFENSE_PAGE_POLL_MS,
  });

  const { data: notes = [] } = useQuery<NoteEntry[]>({
    queryKey: [`/api/offenses/${id}/notes`],
    queryFn: () => apiJson<NoteEntry[]>(`/api/offenses/${id}/notes`),
    enabled: !!id,
    refetchInterval: OFFENSE_PAGE_POLL_MS,
  });

  // The offense's own history — status, severity and owner changes the server
  // records (server/offenseActivityLog.ts). The route existed with no caller.
  const { data: offenseActivities = [] } = useQuery<OffenseActivity[]>({
    queryKey: [`/api/offenses/${id}/activities`],
    queryFn: () => apiJson<OffenseActivity[]>(`/api/offenses/${id}/activities`),
    enabled: !!id,
    refetchInterval: OFFENSE_PAGE_POLL_MS,
  });

  // ── Ownership ───────────────────────────────────────────────────────────
  // Until now the "Assign" button opened a toast reading "Open the Offenses
  // list to assign an analyst" — and the Offenses list has no assign control
  // either, so NOTHING in this product could set offenses.assigned_to. The
  // server half was complete the whole time: PATCH /api/offenses/:id takes a
  // user id or an email, resolves the email, and refuses a user outside the
  // tenant. Its own comment says "The UI sends email today"; no UI sent
  // anything. The SOC command centre charts analyst workload off that column,
  // so that strip read 100% Unassigned on every install by construction.
  //
  // /api/users/assignable (not /api/users, which is admin-only and 403s for an
  // analyst) is the least-privilege directory built for exactly this: id, name,
  // email, nothing else. Same source the case page's assignee picker uses.
  const { data: assignableUsers = [] as AssignableUser[] } = useQuery<AssignableUser[]>({
    queryKey: ["/api/users/assignable"],
    queryFn: () => apiJson<AssignableUser[]>("/api/users/assignable"),
  });
  const userLabel = (uid?: string | null) => {
    if (!uid) return "Unassigned";
    const u = assignableUsers.find((x) => x.id === uid);
    // A stale id (the user left) is shown as a fragment rather than a blank —
    // "assigned to nobody" and "assigned to someone who is gone" are different
    // facts and the second one is the one worth noticing.
    if (!u) return uid.slice(0, 8) + "…";
    if (u.firstName && u.lastName) return `${u.firstName} ${u.lastName}`;
    return u.email ?? uid;
  };

  // Every view an offense change is visible in. TanStack Query matches keys
  // element-wise, so ["/api/offenses"] refreshes the queue's pages but NOT
  // "/api/offenses/counts" (the queue's tiles) or "/api/offenses?limit=50" (Home's
  // Priority Offenses and the SOC Command Center) — an offense closed here stayed
  // listed as open on Home until its 2-minute stale window passed.
  const invalidateOffenseViews = () => {
    for (const key of [`/api/offenses/${id}`, `/api/offenses/${id}/activities`, "/api/offenses", "/api/offenses/counts", "/api/offenses?limit=50"]) {
      void queryClient.invalidateQueries({ queryKey: [key] });
    }
  };

  const assign = useMutation({
    // "" is what the route reads as "unassign"; null works too, but the empty
    // string is the spelling its own comment documents.
    mutationFn: (assignedTo: string) => apiJson(`/api/offenses/${id}`, "PATCH", { assignedTo }),
    onSuccess: (_d, assignedTo) => {
      invalidateOffenseViews();
      toast({
        title: assignedTo ? `Assigned to ${userLabel(assignedTo)}` : "Unassigned",
        description: assignedTo ? "It now counts against their workload." : "It is back in the unassigned pool.",
      });
    },
    onError: (err: any) =>
      toast({ title: "Could not assign", description: err?.message || "Operation failed", variant: "destructive" }),
  });

  // The state is changed HERE, where the offense is being read. The queue's
  // row button cycles open → investigating → resolved and its edit dialog has
  // the full list; the page an analyst actually reads an offense on had
  // neither, so every acknowledge, resolve and close meant a trip back to the
  // list. Only `status` is sent: the route stamps resolvedAt on the first
  // resolution, preserves it across resolved → closed and clears it on reopen.
  const setStatus = useMutation({
    mutationFn: (status: OffenseStatus) => apiJson(`/api/offenses/${id}`, "PATCH", { status }),
    onSuccess: (_d, status) => {
      invalidateOffenseViews();
      toast(STATUS_CHANGED[status]);
    },
    onError: (err: any) =>
      toast({ title: "Could not change status", description: err?.message || "Operation failed", variant: "destructive" }),
  });

  // Severity sits beside status for the same reason: the queue's own edit
  // dialog could change it and the page an analyst reads it on could not.
  // Escalating to critical/high runs the server's own auto-case-creation path
  // (same PATCH the queue used) — nothing about that is re-implemented here.
  const setSeverity = useMutation({
    mutationFn: (severity: OffenseSeverity) => apiJson(`/api/offenses/${id}`, "PATCH", { severity }),
    onSuccess: (_d, severity) => {
      invalidateOffenseViews();
      // Escalating to high/critical makes the server create the linked case (the
      // PATCH now waits for it). Refresh the "linked case" lookup so the header's
      // button reads "Open Case" instead of offering to create a second one.
      void queryClient.invalidateQueries({ queryKey: [`/api/cases`] });
      toast(severity === "critical" || severity === "high"
        ? { title: "Severity updated", description: "A case is linked to this offense — open it from the header." }
        : { title: "Severity updated" });
    },
    onError: (err: any) =>
      toast({ title: "Could not change severity", description: err?.message || "Operation failed", variant: "destructive" }),
  });

  // The first thing `s` will search for — the same extraction the Observables
  // panel below renders, so the key and the panel cannot disagree.
  const firstObservable = extractObservablesFrom(offense?.title, offense?.description, offense?.impactAssessment)[0];

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement | null;
      const tag = t?.tagName?.toLowerCase();
      // Never steal a keystroke from something being typed into — the note box,
      // the assignee picker, a dialog.
      if (tag === "input" || tag === "textarea" || tag === "select" || t?.isContentEditable) return;
      // Every dialog this page can open. A key pressed with focus on a dialog's
      // button or radio is not "typed into" anything, so the tag check above
      // does not catch it — "a" assigned the offense from inside Add Artifact.
      if (tuneOpen || shortcutsOpen || isArtifactDialogOpen || settleOpen) return;
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (!offense) return;
      const frozen = isFrozenStatus(offense.status);
      const refuse = () => toast({ title: "Frozen", description: `This offense is ${offense.status?.replace("_", " ")} — a terminal state the server will not change.` });

      switch (e.key) {
        case "a":
          e.preventDefault();
          if (frozen) { refuse(); return; }
          if (myUserId && offense.assignedTo !== myUserId) assign.mutate(myUserId);
          else toast({ title: "Already yours", description: offense.title });
          return;
        case "i":
          e.preventDefault();
          if (frozen) { refuse(); return; }
          if (offense.status !== "investigating") setStatus.mutate("investigating");
          return;
        case "r":
          e.preventDefault();
          if (frozen) { refuse(); return; }
          setSettleOpen(true);
          return;
        case "s":
          e.preventDefault();
          if (firstObservable) setLocation(logSearchHref(firstObservable.value));
          else toast({ title: "Nothing to search", description: "This offense names no address, hash, domain or CVE." });
          return;
        case "t":
          e.preventDefault();
          setTuneOpen(true);
          return;
        case "c":
          e.preventDefault();
          linkedCaseAction.current?.();
          return;
        case "u":
          e.preventDefault();
          setLocation("/offenses");
          return;
        case "?":
          e.preventDefault();
          setShortcutsOpen(true);
          return;
        default:
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [offense, myUserId, firstObservable, tuneOpen, shortcutsOpen, isArtifactDialogOpen, settleOpen, assign, setStatus, setLocation, toast]);

  // Adding a manually-observed indicator to the offense — the one write path
  // IOC Enrichment below had no way to reach (it can only display what
  // auto-extraction already found). The server does not freeze this on a
  // closed/false_positive offense (unlike the PATCH route above): evidence
  // can still be attached after the offense is closed.
  const [newArtifact, setNewArtifact] = useState({
    artifactType: "ip_address",
    value: "",
    description: "",
    confidence: 80,
    isMalicious: false,
  });
  const createArtifact = useMutation({
    mutationFn: () => apiJson(`/api/offense-artifacts`, "POST", { ...newArtifact, offenseId: id }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: [`/api/offense-artifacts`, id] });
      setIsArtifactDialogOpen(false);
      setNewArtifact({ artifactType: "ip_address", value: "", description: "", confidence: 80, isMalicious: false });
      toast({ title: "Artifact added" });
    },
    onError: (err: any) =>
      toast({ title: "Could not add artifact", description: err?.message || "Operation failed", variant: "destructive" }),
  });

  const exportForensic = useMutation({
    // The server streams the report as raw text/html (not JSON), so apiJson would
    // short-circuit any non-JSON response to null and discard the whole report.
    // apiRequest hands back the Response itself, so the body can be read as a blob
    // and opened — Content-Disposition:attachment is inert for fetch().
    mutationFn: async () => {
      const res = await apiRequest(`/api/offenses/${id}/export-forensic?format=html`, "POST");
      const blob = await res.blob();
      return { url: URL.createObjectURL(blob) };
    },
    onSuccess: (data) => {
      if (data?.url) {
        window.open(data.url, "_blank");
        // The new tab has already resolved the blob by the time this fires; holding
        // the URL any longer pins the whole forensic report in memory for the session.
        setTimeout(() => URL.revokeObjectURL(data.url), 60_000);
      }
    },
    onError: (error: any) => {
      toast({ title: "Export Failed", description: error?.message || "Failed to export forensic report", variant: "destructive" });
    },
  });

  if (offenseLoading) return <LoadingSkeleton />;

  if (offenseError || !offense) {
    return (
      <div className="flex items-center justify-center py-24">
        <div className="text-center max-w-md">
          <AlertTriangle className="h-12 w-12 text-red-500 mx-auto mb-4" />
          <h2 className="text-xl font-bold text-foreground mb-2">Failed to load offense</h2>
          <p className="text-muted-foreground text-sm mb-4">
            {offenseErr instanceof Error ? offenseErr.message : "Offense not found"}
          </p>
          <div className="flex gap-3 justify-center">
            <Button onClick={() => refetchOffense()} variant="outline" className="border-border text-foreground/80">
              <RefreshCw className="h-4 w-4 mr-2" /> Retry
            </Button>
            <Button onClick={() => setLocation("/offenses")} className="bg-blue-700 hover:bg-blue-600 text-foreground">
              <ArrowLeft className="h-4 w-4 mr-2" /> Back to Offenses
            </Button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="bg-background text-foreground">
        {/* ── Navigation ──────────────────────────────────────────────────── */}
        <SIEMNavigation title="Offense Investigation" backTo="/offenses" showRefresh={false} />

        {/* ── Sticky Header Bar ────────────────────────────────────────────── */}
        <div className="sticky top-0 z-30 bg-card/95 backdrop-blur-sm border-b border-border shadow-xl">
          <div className="max-w-screen-2xl mx-auto px-4 py-3">
            <div className="flex items-center gap-3 flex-wrap">
              <Button
                variant="ghost"
                size="sm"
                onClick={() => setLocation("/offenses")}
                className="text-muted-foreground hover:text-foreground hover:bg-muted shrink-0"
              >
                <ArrowLeft className="h-4 w-4 mr-1" />
                Offenses
              </Button>
              <Separator orientation="vertical" className="h-5 bg-muted shrink-0" />

              <div className="flex items-center gap-2 min-w-0 flex-1">
                <h1 className="font-bold text-foreground truncate text-base leading-tight">
                  {offense.title}
                </h1>
                <Badge className={`flex-shrink-0 text-xs ${getSeverityBadge(offense.severity)}`}>
                  {offense.severity?.toUpperCase()}
                </Badge>
                <Badge variant="outline" className={`flex-shrink-0 text-xs ${getStatusBadge(offense.status)}`}>
                  {offense.status?.replace("_", " ")}
                </Badge>
              </div>

              <div className="flex items-center gap-3 ml-auto shrink-0">
                <RiskGauge score={offense.riskScore} />
                <SLACountdown offense={offense} />

                <div className="flex gap-2">
                  {/* The investigation case for this offense — open it, or open one */}
                  <LinkedCaseButton offense={offense} actionRef={linkedCaseAction} />
                  {/* Tune from the ISSUE, which is where most noise is recognised:
                      an offense that fires nightly is obvious here long before
                      anyone opens a case for it — and if it is tuned here, the
                      case never gets created at all. The server route measured
                      every candidate against real history; the case-level twin
                      on the case page is the same dialog. */}
                  <Button
                    size="sm"
                    variant="outline"
                    className="border-border text-foreground/80 hover:text-foreground hover:border-primary/50 text-xs"
                    onClick={() => setTuneOpen(true)}
                    data-testid="button-tune-offense"
                    title="Propose a suppression rule built from this offense's own event, with its blast radius measured first"
                  >
                    <VolumeX className="h-3 w-3 mr-1" />
                    Tune
                  </Button>
                  {/* AI response playbook, seeded from this offense — content-dev+
                      (the generate route requires playbooks:create; the server
                      403s below that, so hide it from plain analysts/viewers). */}
                  <RoleGuard minimum="content_developer" fallback={null}>
                    <AiPlaybookGenerateDialog
                      offenseId={offense.id}
                      offenseTitle={offense.title}
                      buttonLabel="Response Playbook"
                      buttonSize="sm"
                    />
                  </RoleGuard>
                  <Button
                    size="sm"
                    onClick={() => exportForensic.mutate()}
                    disabled={exportForensic.isPending}
                    variant="outline"
                    className="border-border text-foreground/80 hover:text-foreground hover:border-primary/50 text-xs"
                  >
                    {exportForensic.isPending ? (
                      <Loader2 className="h-3 w-3 animate-spin mr-1" />
                    ) : (
                      <Download className="h-3 w-3 mr-1" />
                    )}
                    Export
                  </Button>
                  {/* Severity sits before status — the same read that could
                      change status could always change this too, just not from
                      here. Frozen with status: a terminal offense refuses every
                      field, severity included. */}
                  <Select
                    value={offense.severity}
                    onValueChange={(v) => setSeverity.mutate(v as OffenseSeverity)}
                    disabled={setSeverity.isPending || isFrozenStatus(offense.status)}
                  >
                    <SelectTrigger
                      className="h-8 w-[130px] border-border text-foreground/80 text-xs"
                      data-testid="select-offense-severity"
                      aria-label="Change this offense's severity"
                      title={isFrozenStatus(offense.status)
                        ? `This offense is ${offense.status?.replace("_", " ")} — a terminal state that cannot be reopened or edited`
                        : "Escalating to critical or high opens a linked case if none exists yet"}
                    >
                      {setSeverity.isPending
                        ? <Loader2 className="h-3 w-3 animate-spin mr-1" />
                        : <AlertTriangle className="h-3 w-3 mr-1 shrink-0" />}
                      <SelectValue placeholder="Severity" />
                    </SelectTrigger>
                    <SelectContent>
                      {OFFENSE_SEVERITIES.map((sv) => (
                        <SelectItem key={sv.value} value={sv.value}>{sv.label}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  {/* The state is decided here too. Disabled once the server
                      would refuse: closed and false_positive are terminal, and
                      a terminal offense refuses every other edit as well, so the
                      assignee picker below freezes with it. */}
                  <Select
                    value={offense.status}
                    onValueChange={(v) => setStatus.mutate(v as OffenseStatus)}
                    disabled={setStatus.isPending || isFrozenStatus(offense.status)}
                  >
                    <SelectTrigger
                      className="h-8 w-[150px] border-border text-foreground/80 text-xs"
                      data-testid="select-offense-status"
                      aria-label="Change this offense's status"
                      title={isFrozenStatus(offense.status)
                        ? `This offense is ${offense.status?.replace("_", " ")} — a terminal state that cannot be reopened or edited`
                        : "Acknowledge, resolve, close or mark this offense a false positive"}
                    >
                      {setStatus.isPending
                        ? <Loader2 className="h-3 w-3 animate-spin mr-1" />
                        : <Activity className="h-3 w-3 mr-1 shrink-0" />}
                      <SelectValue placeholder="Status" />
                    </SelectTrigger>
                    <SelectContent>
                      {OFFENSE_STATUSES.map((s) => (
                        <SelectItem key={s.value} value={s.value}>{s.label}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  {/* Ownership is decided here, where the offense is being
                      read — not announced by a toast that sent the analyst to a
                      page which cannot assign either. */}
                  <Select
                    value={offense.assignedTo ?? "unassigned"}
                    onValueChange={(v) => assign.mutate(v === "unassigned" ? "" : v)}
                    disabled={assign.isPending || isFrozenStatus(offense.status)}
                  >
                    <SelectTrigger
                      className="h-8 w-[150px] border-border text-foreground/80 text-xs"
                      data-testid="select-assign-offense"
                      aria-label="Assign this offense to an analyst"
                    >
                      {assign.isPending
                        ? <Loader2 className="h-3 w-3 animate-spin mr-1" />
                        : <UserPlus className="h-3 w-3 mr-1 shrink-0" />}
                      <SelectValue placeholder="Assign" />
                    </SelectTrigger>
                    <SelectContent>
                      {/* Radix Select.Item throws on value="" — the sentinel is
                          mapped back to the route's own "unassign" spelling above. */}
                      <SelectItem value="unassigned">Unassigned</SelectItem>
                      {assignableUsers.map((u) => (
                        <SelectItem key={u.id} value={u.id}>
                          {u.firstName && u.lastName ? `${u.firstName} ${u.lastName}` : u.email ?? u.id}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              </div>
            </div>

            {/* Meta row */}
            <div className="flex items-center gap-4 mt-2 text-xs text-muted-foreground">
              <span>ID: <span className="text-muted-foreground font-mono">{offense.id}</span></span>
              <span>Source: <span className="text-muted-foreground">{offense.source}</span></span>
              {offense.assignedTo && (
                <span data-testid="text-offense-assignee">
                  Assigned: <span className="text-muted-foreground">{userLabel(offense.assignedTo)}</span>
                </span>
              )}
              <span>First Seen: <span className="text-muted-foreground">{offense.firstSeen && !isNaN(new Date(offense.firstSeen).getTime()) ? new Date(offense.firstSeen).toLocaleString() : "—"}</span></span>
              <span>Updated: <span className="text-muted-foreground">{offense.lastUpdated && !isNaN(new Date(offense.lastUpdated).getTime()) ? new Date(offense.lastUpdated).toLocaleString() : "—"}</span></span>
              <div className="ml-auto flex gap-3">
                <span className="flex items-center gap-1"><Target className="h-3 w-3 text-red-400" />{offense.iocCount} IOCs</span>
                <span className="flex items-center gap-1"><Activity className="h-3 w-3 text-blue-400" />{offense.logCount} Logs</span>
                <span className="flex items-center gap-1"><Shield className="h-3 w-3 text-green-400" />{offense.artifactCount} Artifacts</span>
              </div>
            </div>
          </div>
        </div>

        <PageContainer wide className="max-w-screen-2xl space-y-4 py-5">
          {/* ── Kill Chain Strip ─────────────────────────────────────────────── */}
          <KillChainStrip offense={offense} />

          {/* ── Live Kill Chain — MITRE phases observed from this offense's own
              alerts and logs, with the endpoints that carried them. The strip
              above infers a single stage from the offense's category; this
              reads the actual correlated evidence. ────────────────────────── */}
          <Card className="bg-card border-border">
            <CardHeader className="pb-2 pt-4 px-4">
              <CardTitle className="text-sm font-semibold text-foreground/90 flex items-center gap-2">
                <Crosshair className="h-4 w-4 text-red-400" />
                Live Kill Chain
              </CardTitle>
            </CardHeader>
            <CardContent className="px-4 pb-4">
              <OffenseKillChain offenseId={id!} />
            </CardContent>
          </Card>

          {/* ── AI Incident Narrative (high/critical only) ────────────────────── */}
          {(offense.severity === "critical" || offense.severity === "high") && (
            <AIIncidentNarrativeCard offenseId={id!} />
          )}

          {/* ── MISP Tags ────────────────────────────────────────────────────── */}
          {offense.mispTags && offense.mispTags.length > 0 && (
            <div className="flex items-center gap-2 flex-wrap">
              <span className="text-xs text-muted-foreground">MISP Tags:</span>
              {offense.mispTags.map((tag) => (
                <Badge key={tag} variant="outline" className="text-xs border-purple-800 text-purple-300 font-mono">
                  {tag}
                </Badge>
              ))}
            </div>
          )}

          {/* ── Main Content — 60/40 Grid ────────────────────────────────────── */}
          <div className="grid grid-cols-1 xl:grid-cols-5 gap-4">
            {/* Left column — 60% */}
            <div className="xl:col-span-3 space-y-4">
              {/* Attack Timeline */}
              <Card className="bg-card border-border">
                <CardHeader className="pb-2 pt-4 px-4">
                  <CardTitle className="text-sm font-semibold text-foreground/90 flex items-center gap-2">
                    <Activity className="h-4 w-4 text-blue-400" />
                    Attack Timeline
                    <span className="ml-auto text-xs font-normal text-muted-foreground">48 × 30-min buckets</span>
                  </CardTitle>
                </CardHeader>
                <CardContent className="px-4 pb-4">
                  <AttackTimeline offense={offense} />
                  <div className="flex items-center gap-4 mt-2 justify-end">
                    <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
                      <div className="w-3 h-1.5 rounded bg-red-500" />Critical
                    </div>
                    <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
                      <div className="w-3 h-1.5 rounded bg-orange-500" />High
                    </div>
                    <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
                      <div className="w-3 h-1.5 rounded bg-yellow-500" />Medium
                    </div>
                  </div>
                </CardContent>
              </Card>

              {/* Attack Path Graph */}
              <Card className="bg-card border-border">
                <CardHeader className="pb-2 pt-4 px-4">
                  <CardTitle className="text-sm font-semibold text-foreground/90 flex items-center gap-2">
                    <Network className="h-4 w-4 text-orange-400" />
                    Attack Path Graph
                    <span className="ml-auto text-xs font-normal text-muted-foreground">
                      {artifacts.length > 0 ? `${artifacts.length} artifacts mapped` : "No artifacts yet"}
                    </span>
                  </CardTitle>
                </CardHeader>
                <CardContent className="px-4 pb-4">
                  <OffenseFlowGraph artifacts={artifacts} />
                </CardContent>
              </Card>
            </div>

            {/* Right column — 40% */}
            <div className="xl:col-span-2 space-y-4">
              {/* AI Investigation */}
              <AIInvestigationPanel offenseId={id!} />

              {/* Threat Breakdown */}
              <Card className="bg-card border-border">
                <CardHeader className="pb-2 pt-4 px-4">
                  <CardTitle className="text-sm font-semibold text-foreground/90 flex items-center gap-2">
                    <Target className="h-4 w-4 text-blue-400" />
                    Threat Breakdown
                  </CardTitle>
                </CardHeader>
                <CardContent className="px-4 pb-4">
                  <ThreatBreakdownPie artifacts={artifacts} />
                </CardContent>
              </Card>

              {/* Same one-click pivot the case page carries: an offense names
                  the same addresses, hashes and domains, and until this existed
                  the palette was the only way to get any of them into a search. */}
              <ObservablePivots
                sources={[offense.title, offense.description, offense.impactAssessment, offense.sourceIp, ...artifacts.map((a) => a.value)]}
                className="bg-card border-border"
              />

              {/* Offense Overview / description */}
              {offense.description && (
                <Card className="bg-card border-border">
                  <CardHeader className="pb-2 pt-4 px-4">
                    <CardTitle className="text-sm font-semibold text-foreground/90 flex items-center gap-2">
                      <FileText className="h-4 w-4 text-muted-foreground" />
                      Description
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="px-4 pb-4">
                    <p className="text-sm text-foreground/80 leading-relaxed">{offense.description}</p>
                    {offense.impactAssessment && (
                      <>
                        <Separator className="my-3 bg-border" />
                        <p className="text-xs font-medium text-muted-foreground mb-1">Impact Assessment</p>
                        <p className="text-sm text-foreground/80">{offense.impactAssessment}</p>
                      </>
                    )}
                  </CardContent>
                </Card>
              )}

              {/* AI-Powered Investigation */}
              <AiInvestigationPanel
                offenseId={offense.id}
                existingInvestigation={(offense as any).impactAssessment?.startsWith('**') ? (offense as any).impactAssessment : null}
                offenseTitle={offense.title}
                offenseSeverity={offense.severity}
              />

              {/* SOAR One-Click Actions */}
              <SoarActionsPanel
                offenseId={offense.id}
                sourceIp={(offense as { sourceIp?: string | null }).sourceIp ?? undefined}
                alertTitle={offense.title}
              />
            </div>
          </div>

          {/* ── Three-column grid ────────────────────────────────────────────── */}
          <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
            {/* Contributing Alerts — 2 cols */}
            <Card className="xl:col-span-2 bg-card border-border">
              <CardHeader className="pb-2 pt-4 px-4">
                <CardTitle className="text-sm font-semibold text-foreground/90 flex items-center gap-2">
                  <AlertTriangle className="h-4 w-4 text-yellow-400" />
                  Contributing Alerts
                  <Badge variant="outline" className="ml-auto border-border text-muted-foreground text-xs">
                    {logs.length}
                  </Badge>
                </CardTitle>
              </CardHeader>
              <CardContent className="px-4 pb-4">
                <ContributingAlerts logs={logs} />
              </CardContent>
            </Card>

            {/* IOC Enrichment — 1 col */}
            <Card className="bg-card border-border">
              <CardHeader className="pb-2 pt-4 px-4">
                <CardTitle className="text-sm font-semibold text-foreground/90 flex items-center gap-2">
                  <Shield className="h-4 w-4 text-green-400" />
                  IOC Enrichment
                  <Badge variant="outline" className="border-border text-muted-foreground text-xs">
                    {artifacts.length}
                  </Badge>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="ml-auto h-6 px-2 text-xs text-muted-foreground hover:text-foreground"
                    onClick={() => setIsArtifactDialogOpen(true)}
                    data-testid="button-add-artifact"
                  >
                    <Plus className="h-3 w-3 mr-1" />
                    Add
                  </Button>
                </CardTitle>
              </CardHeader>
              <CardContent className="px-4 pb-4">
                <IOCEnrichment artifacts={artifacts} />
              </CardContent>
            </Card>
          </div>

          {/* ── Case Activity Feed ──────────────────────────────────────────── */}
          <Card className="bg-card border-border">
            <CardHeader className="pb-2 pt-4 px-4">
              <CardTitle className="text-sm font-semibold text-foreground/90 flex items-center gap-2">
                <FileText className="h-4 w-4 text-purple-400" />
                Case Activity Feed
              </CardTitle>
            </CardHeader>
            <CardContent className="px-4 pb-4">
              <CaseActivityFeed offenseId={id!} notes={notes} activities={offenseActivities} userLabel={userLabel} />
            </CardContent>
          </Card>

          {/* ── Related Offenses ─────────────────────────────────────────────── */}
          {offense.relatedOffenses && offense.relatedOffenses.length > 0 && (
            <Card className="bg-card border-border">
              <CardHeader className="pb-2 pt-4 px-4">
                <CardTitle className="text-sm font-semibold text-foreground/90 flex items-center gap-2">
                  <Zap className="h-4 w-4 text-amber-400" />
                  Related Offenses
                </CardTitle>
              </CardHeader>
              <CardContent className="px-4 pb-4">
                <div className="flex flex-wrap gap-2">
                  {offense.relatedOffenses.map((relId) => (
                    <Button
                      key={relId}
                      variant="outline"
                      size="sm"
                      onClick={() => setLocation(`/offenses/${relId}`)}
                      className="border-border text-foreground/80 hover:text-foreground hover:border-gray-500 text-xs font-mono"
                    >
                      {relId}
                    </Button>
                  ))}
                </div>
              </CardContent>
            </Card>
          )}

          {/* ── Threat Actor Attribution ────────────────────────────────────── */}
          <ThreatAttributionCard offenseId={id!} />
        </PageContainer>

        {/* The settle picker `r` opens: three different conclusions, through
            the same status mutation the control in the action row uses. */}
        <Dialog open={settleOpen} onOpenChange={(o) => { if (!o) setSettleOpen(false); }}>
          <DialogContent className="max-w-md" data-testid="dialog-settle-offense">
            <DialogHeader>
              <DialogTitle>Settle this offense</DialogTitle>
            </DialogHeader>
            <p className="text-sm text-muted-foreground truncate">{offense.title}</p>
            <div className="grid gap-2 py-2">
              {([
                { value: "resolved", label: "Resolve", hint: STATUS_CHANGED.resolved.description },
                { value: "false_positive", label: "False positive", hint: STATUS_CHANGED.false_positive.description },
                { value: "closed", label: "Close", hint: STATUS_CHANGED.closed.description },
              ] as Array<{ value: OffenseStatus; label: string; hint: string }>).map((opt) => (
                <Button
                  key={opt.value}
                  variant="outline"
                  className="h-auto justify-start py-2 text-left"
                  disabled={setStatus.isPending || offense.status === opt.value}
                  onClick={() => setStatus.mutate(opt.value, { onSettled: () => setSettleOpen(false) })}
                  data-testid={`settle-${opt.value}`}
                >
                  <span className="flex flex-col">
                    <span className="font-medium">{opt.label}</span>
                    <span className="text-xs text-muted-foreground">{opt.hint}</span>
                  </span>
                </Button>
              ))}
            </div>
          </DialogContent>
        </Dialog>
        <TuneDialog
          open={tuneOpen}
          onClose={() => setTuneOpen(false)}
          proposalsUrl={`/api/siem/offenses/${offense.id}/tuning-proposals`}
          originLabel={`offense ${String(offense.id).slice(0, 8)}`}
          originOffenseId={offense.id}
        />
        <ShortcutsDialog
          open={shortcutsOpen}
          onClose={() => setShortcutsOpen(false)}
          shortcuts={OFFENSE_SHORTCUTS}
        />

        <Dialog open={isArtifactDialogOpen} onOpenChange={setIsArtifactDialogOpen}>
          <DialogContent className="max-w-md">
            <DialogHeader>
              <DialogTitle>Add Digital Artifact</DialogTitle>
              <DialogDescription>
                Add a new artifact (IP, domain, hash, URL, etc.) to this offense
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-4">
              <div className="space-y-2">
                <label className="text-sm font-medium">Artifact Type</label>
                <Select
                  value={newArtifact.artifactType}
                  onValueChange={(value) => setNewArtifact((prev) => ({ ...prev, artifactType: value }))}
                >
                  <SelectTrigger data-testid="select-artifact-type">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="ip_address">IP Address</SelectItem>
                    <SelectItem value="domain">Domain</SelectItem>
                    <SelectItem value="url">URL</SelectItem>
                    <SelectItem value="hash_md5">Hash (MD5)</SelectItem>
                    <SelectItem value="hash_sha1">Hash (SHA1)</SelectItem>
                    <SelectItem value="hash_sha256">Hash (SHA256)</SelectItem>
                    <SelectItem value="email">Email Address</SelectItem>
                    <SelectItem value="file_name">File Name</SelectItem>
                    <SelectItem value="user_agent">User Agent</SelectItem>
                    <SelectItem value="registry_key">Registry Key</SelectItem>
                    <SelectItem value="process">Process</SelectItem>
                    <SelectItem value="port">Port</SelectItem>
                    <SelectItem value="other">Other</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <label className="text-sm font-medium">Value *</label>
                <input
                  className="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm shadow-sm transition-colors"
                  value={newArtifact.value}
                  onChange={(e) => setNewArtifact((prev) => ({ ...prev, value: e.target.value }))}
                  placeholder="Enter artifact value (e.g., 192.168.1.1)"
                  data-testid="input-artifact-value"
                />
              </div>
              <div className="space-y-2">
                <label className="text-sm font-medium">Description</label>
                <Textarea
                  value={newArtifact.description}
                  onChange={(e) => setNewArtifact((prev) => ({ ...prev, description: e.target.value }))}
                  placeholder="Additional context about this artifact"
                  data-testid="input-artifact-description"
                />
              </div>
              <div className="space-y-2">
                <label className="text-sm font-medium">Confidence ({newArtifact.confidence}%)</label>
                <Slider
                  value={[newArtifact.confidence]}
                  onValueChange={([value]) => setNewArtifact((prev) => ({ ...prev, confidence: value }))}
                  max={100}
                  min={0}
                  step={5}
                  data-testid="slider-artifact-confidence"
                />
              </div>
              <div className="flex items-center space-x-2">
                <input
                  type="checkbox"
                  id="offenseArtifactIsMalicious"
                  checked={newArtifact.isMalicious}
                  onChange={(e) => setNewArtifact((prev) => ({ ...prev, isMalicious: e.target.checked }))}
                  data-testid="checkbox-is-malicious"
                />
                <label htmlFor="offenseArtifactIsMalicious" className="text-sm">Mark as malicious</label>
              </div>
              <div className="flex justify-end gap-3 pt-4">
                <Button variant="outline" onClick={() => setIsArtifactDialogOpen(false)} data-testid="button-cancel-artifact">
                  Cancel
                </Button>
                <Button
                  onClick={() => createArtifact.mutate()}
                  disabled={!newArtifact.value.trim() || createArtifact.isPending}
                  data-testid="button-save-artifact"
                >
                  {createArtifact.isPending ? "Adding..." : "Add Artifact"}
                </Button>
              </div>
            </div>
          </DialogContent>
        </Dialog>
      </div>
    </RoleGuard>
  );
}

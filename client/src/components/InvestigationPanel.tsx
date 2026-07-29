/**
 * InvestigationPanel — Autonomous AI Investigation UI
 *
 * Usage:
 *   <InvestigationPanel
 *     triggerId="alert-id-or-offense-id"
 *     triggerType="alert"       // or "offense"
 *     onClose={() => setOpen(false)}
 *   />
 *
 * #StumpIndustriesLLC;)
 */

import { useState, useEffect, useRef } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { apiJson } from "@/lib/queryClient";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  X,
  Play,
  Loader2,
  CheckCircle2,
  AlertTriangle,
  ShieldCheck,
  Target,
  Layers,
  Clock,
  User,
  FileText,
  BookOpen,
  Download,
  ChevronDown,
  ChevronRight,
  Zap,
  Activity,
  Shield,
  Crosshair,
  type LucideIcon,
} from "lucide-react";

// ── Types ─────────────────────────────────────────────────────────────────────

interface InvestigationReport {
  id: string;
  tenantId: string;
  triggeredBy: "alert" | "offense";
  triggerId: string;
  status: "running" | "complete" | "failed";
  summary: string;
  rootCause: string;
  attackPhases: Array<{ phase: string; technique: string; evidence: string }>;
  affectedAssets: string[];
  iocMatches: Array<{ value: string; type: string; threatLevel: string; source: string }>;
  mitreMapping: Array<{ techniqueId: string; techniqueName: string; confidence: number }>;
  blastRadius: string;
  confidence: number;
  attackerProfile: string;
  remediationSteps: string[];
  recommendedPlaybooks: string[];
  investigatedAt: string;
  durationMs: number;
  rawLogCount: number;
}

interface Props {
  triggerId: string;
  triggerType: "alert" | "offense";
  onClose: () => void;
}

// ── Constants ─────────────────────────────────────────────────────────────────

const PROGRESS_STEPS = [
  { label: "Gathering context...", icon: Activity },
  { label: "Enriching IOCs...", icon: Crosshair },
  { label: "Reconstructing timeline...", icon: Clock },
  { label: "Analyzing with AI...", icon: Zap },
  { label: "Generating report...", icon: FileText },
];

const THREAT_LEVEL_COLORS: Record<string, string> = {
  critical: "#dc2626",
  high: "#ea580c",
  medium: "#ca8a04",
  low: "#16a34a",
};

// ── Helpers ───────────────────────────────────────────────────────────────────

function confidenceBadgeColor(confidence: number): string {
  if (confidence >= 80) return "bg-green-900/40 text-green-400 border-green-700";
  if (confidence >= 60) return "bg-yellow-900/40 text-yellow-400 border-yellow-700";
  return "bg-red-900/40 text-red-400 border-red-700";
}

function confidenceBannerBg(confidence: number): string {
  if (confidence >= 80) return "border-green-700 bg-green-950/30";
  if (confidence >= 60) return "border-yellow-700 bg-yellow-950/30";
  return "border-red-700 bg-red-950/30";
}

function confidenceLabel(confidence: number): string {
  if (confidence >= 80) return "High Confidence";
  if (confidence >= 60) return "Moderate Confidence";
  return "Low Confidence";
}

function threatLevelBadge(level: string) {
  const color = THREAT_LEVEL_COLORS[level] || "#94a3b8";
  return (
    <span
      style={{
        background: `${color}22`,
        border: `1px solid ${color}55`,
        color,
        borderRadius: 4,
        padding: "1px 6px",
        fontSize: 11,
        fontWeight: 600,
        textTransform: "uppercase",
      }}
    >
      {level}
    </span>
  );
}

function SectionHeader({ icon: Icon, title }: { icon: LucideIcon; title: string }) {
  return (
    <div className="flex items-center gap-2 mb-3">
      <Icon size={16} className="text-blue-400" />
      <h3 className="text-sm font-semibold text-slate-200 uppercase tracking-wide">{title}</h3>
    </div>
  );
}

// ── Sub-components ────────────────────────────────────────────────────────────

function ProgressAnimation({ step }: { step: number }) {
  return (
    <div className="flex flex-col gap-3 py-6 px-2">
      {PROGRESS_STEPS.map((s, i) => {
        const isDone = i < step;
        const isActive = i === step;
        const Icon = s.icon;
        return (
          <div key={s.label ?? i} className="flex items-center gap-3">
            <div
              style={{
                width: 28,
                height: 28,
                borderRadius: "50%",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                background: isDone
                  ? "rgba(34,197,94,0.2)"
                  : isActive
                  ? "rgba(59,130,246,0.2)"
                  : "rgba(51,65,85,0.4)",
                border: isDone
                  ? "1px solid rgba(34,197,94,0.5)"
                  : isActive
                  ? "1px solid rgba(59,130,246,0.5)"
                  : "1px solid rgba(51,65,85,0.6)",
                flexShrink: 0,
              }}
            >
              {isDone ? (
                <CheckCircle2 size={14} className="text-green-400" />
              ) : isActive ? (
                <Loader2 size={14} className="text-blue-400 animate-spin" />
              ) : (
                <Icon size={14} className="text-slate-500 dark:text-slate-400" />
              )}
            </div>
            <span
              style={{
                fontSize: 13,
                color: isDone ? "#4ade80" : isActive ? "#60a5fa" : "#475569",
                fontWeight: isActive ? 600 : 400,
              }}
            >
              {s.label}
            </span>
          </div>
        );
      })}
    </div>
  );
}

function AttackPhaseStepper({
  phases,
}: {
  phases: Array<{ phase: string; technique: string; evidence: string }>;
}) {
  const [expanded, setExpanded] = useState<number | null>(null);

  if (phases.length === 0) {
    return (
      <p className="text-slate-500 dark:text-slate-400 text-sm italic">No distinct attack phases identified.</p>
    );
  }

  return (
    <div className="relative">
      {/* Vertical line */}
      <div
        style={{
          position: "absolute",
          left: 13,
          top: 14,
          bottom: 14,
          width: 2,
          background: "rgba(59,130,246,0.2)",
        }}
      />
      <div className="flex flex-col gap-1">
        {phases.map((phase, i) => (
          <div key={phase.phase ?? i} className="relative pl-8">
            {/* Node */}
            <div
              style={{
                position: "absolute",
                left: 6,
                top: 8,
                width: 16,
                height: 16,
                borderRadius: "50%",
                background: "rgba(59,130,246,0.3)",
                border: "2px solid rgba(59,130,246,0.7)",
                zIndex: 1,
              }}
            />
            <div
              className="cursor-pointer rounded-lg p-3 mb-1"
              style={{
                background: "rgba(30,41,59,0.8)",
                border: "1px solid rgba(51,65,85,0.6)",
              }}
              onClick={() => setExpanded(expanded === i ? null : i)}
            >
              <div className="flex items-center justify-between">
                <div>
                  <span className="text-xs font-bold text-blue-400 uppercase tracking-wide">
                    Phase {i + 1}
                  </span>
                  <span className="mx-2 text-slate-600">·</span>
                  <span className="text-sm font-semibold text-slate-200">{phase.phase}</span>
                </div>
                {expanded === i ? (
                  <ChevronDown size={14} className="text-slate-500 dark:text-slate-400" />
                ) : (
                  <ChevronRight size={14} className="text-slate-500 dark:text-slate-400" />
                )}
              </div>
              <div className="mt-1">
                <Badge variant="outline" className="text-xs text-purple-400 border-purple-800 bg-purple-950/30">
                  {phase.technique}
                </Badge>
              </div>
              {expanded === i && (
                <p className="mt-2 text-xs text-slate-400 leading-relaxed border-t border-slate-700 pt-2">
                  {phase.evidence}
                </p>
              )}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

function IOCTable({
  matches,
}: {
  matches: Array<{ value: string; type: string; threatLevel: string; source: string }>;
}) {
  if (matches.length === 0) {
    return (
      <p className="text-slate-500 dark:text-slate-400 text-sm italic">No IOC matches found in threat intelligence.</p>
    );
  }

  return (
    <div className="overflow-x-auto rounded-lg border border-slate-700">
      <table className="w-full text-xs">
        <thead>
          <tr className="border-b border-slate-700 bg-slate-800/60">
            <th className="text-left p-2 text-slate-400 font-semibold">Indicator</th>
            <th className="text-left p-2 text-slate-400 font-semibold">Type</th>
            <th className="text-left p-2 text-slate-400 font-semibold">Threat</th>
            <th className="text-left p-2 text-slate-400 font-semibold">Source</th>
          </tr>
        </thead>
        <tbody>
          {matches.map((m, i) => (
            <tr key={m.value ?? i} className="border-b border-slate-800 hover:bg-slate-800/40">
              <td className="p-2 font-mono text-slate-300 max-w-[140px] truncate" title={m.value}>
                {m.value}
              </td>
              <td className="p-2 text-slate-400">{m.type}</td>
              <td className="p-2">{threatLevelBadge(m.threatLevel)}</td>
              <td className="p-2 text-slate-500 dark:text-slate-400">{m.source}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function MITREBadges({
  mapping,
}: {
  mapping: Array<{ techniqueId: string; techniqueName: string; confidence: number }>;
}) {
  if (mapping.length === 0) {
    return <p className="text-slate-500 dark:text-slate-400 text-sm italic">No MITRE ATT&CK techniques mapped.</p>;
  }

  return (
    <div className="flex flex-wrap gap-2">
      {mapping.map((m, i) => (
        <div
          key={m.techniqueId ?? i}
          style={{
            background: "rgba(139,92,246,0.15)",
            border: "1px solid rgba(139,92,246,0.4)",
            borderRadius: 6,
            padding: "4px 10px",
            display: "flex",
            flexDirection: "column",
            gap: 2,
          }}
        >
          <span style={{ fontSize: 11, fontWeight: 700, color: "#a78bfa", fontFamily: "monospace" }}>
            {m.techniqueId}
          </span>
          <span style={{ fontSize: 11, color: "#c4b5fd" }}>{m.techniqueName}</span>
          <div
            style={{
              height: 3,
              borderRadius: 2,
              background: "rgba(139,92,246,0.2)",
              overflow: "hidden",
            }}
          >
            <div
              style={{
                height: "100%",
                width: `${m.confidence}%`,
                background: "#7c3aed",
                borderRadius: 2,
              }}
            />
          </div>
        </div>
      ))}
    </div>
  );
}

function RemediationChecklist({ steps }: { steps: string[] }) {
  const [checked, setChecked] = useState<Set<number>>(new Set());

  const toggle = (i: number) => {
    const next = new Set(checked);
    if (next.has(i)) next.delete(i);
    else next.add(i);
    setChecked(next);
  };

  if (steps.length === 0) {
    return <p className="text-slate-500 dark:text-slate-400 text-sm italic">No remediation steps available.</p>;
  }

  return (
    <div className="flex flex-col gap-2">
      {steps.map((step, i) => (
        <label
          key={`${step?.slice?.(0, 20) ?? i}-${i}`}
          className="flex items-start gap-3 cursor-pointer group"
          onClick={() => toggle(i)}
        >
          <div
            style={{
              width: 18,
              height: 18,
              borderRadius: 4,
              border: checked.has(i) ? "1px solid #22c55e" : "1px solid #475569",
              background: checked.has(i) ? "rgba(34,197,94,0.2)" : "transparent",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              flexShrink: 0,
              marginTop: 1,
            }}
          >
            {checked.has(i) && <CheckCircle2 size={12} className="text-green-400" />}
          </div>
          <span
            style={{
              fontSize: 13,
              color: checked.has(i) ? "#475569" : "#cbd5e1",
              textDecoration: checked.has(i) ? "line-through" : "none",
              lineHeight: 1.5,
            }}
          >
            {step}
          </span>
        </label>
      ))}
    </div>
  );
}

function PlaybooksList({
  playbooks,
  onExecute,
}: {
  playbooks: string[];
  onExecute: (name: string) => void;
}) {
  if (playbooks.length === 0) return null;

  return (
    <div className="flex flex-col gap-2">
      {playbooks.map((pb, i) => (
        <div
          key={pb ?? i}
          className="flex items-center justify-between rounded-lg p-3"
          style={{ background: "rgba(30,41,59,0.8)", border: "1px solid rgba(51,65,85,0.6)" }}
        >
          <div className="flex items-center gap-2">
            <BookOpen size={14} className="text-blue-400 flex-shrink-0" />
            <span className="text-sm text-slate-300">{pb}</span>
          </div>
          <button
            onClick={() => onExecute(pb)}
            className="flex items-center gap-1 px-3 py-1.5 rounded text-xs font-semibold cursor-pointer"
            style={{
              background: "rgba(59,130,246,0.2)",
              border: "1px solid rgba(59,130,246,0.4)",
              color: "#60a5fa",
            }}
          >
            <Play size={11} />
            Execute
          </button>
        </div>
      ))}
    </div>
  );
}

// ── Main Component ────────────────────────────────────────────────────────────

export default function InvestigationPanel({ triggerId, triggerType, onClose }: Props) {
  const [report, setReport] = useState<InvestigationReport | null>(null);
  const [progressStep, setProgressStep] = useState(0);
  const [isInvestigating, setIsInvestigating] = useState(false);
  const [executedPlaybooks, setExecutedPlaybooks] = useState<Set<string>>(new Set());
  const printRef = useRef<HTMLDivElement>(null);
  const stepTimer = useRef<ReturnType<typeof setInterval> | null>(null);

  const investigateMutation = useMutation<InvestigationReport>({
    mutationFn: () =>
      apiJson(`/api/investigate/${triggerType}/${triggerId}`, "POST") as Promise<InvestigationReport>,
    onMutate: () => {
      setIsInvestigating(true);
      setProgressStep(0);
      // Advance progress steps for UX
      let step = 0;
      stepTimer.current = setInterval(() => {
        step++;
        if (step < PROGRESS_STEPS.length) {
          setProgressStep(step);
        } else {
          if (stepTimer.current) clearInterval(stepTimer.current);
        }
      }, 1800);
    },
    onSuccess: (data: InvestigationReport) => {
      if (stepTimer.current) clearInterval(stepTimer.current);
      setProgressStep(PROGRESS_STEPS.length);
      setIsInvestigating(false);
      setReport(data);
    },
    onError: (err: any) => {
      if (stepTimer.current) clearInterval(stepTimer.current);
      setIsInvestigating(false);
      setReport({
        id: "error",
        tenantId: "",
        triggeredBy: triggerType,
        triggerId,
        status: "failed",
        summary: `Investigation failed: ${err?.message || 'Unknown error'}`,
        rootCause: "",
        attackPhases: [],
        affectedAssets: [],
        iocMatches: [],
        mitreMapping: [],
        blastRadius: "",
        confidence: 0,
        attackerProfile: "",
        remediationSteps: [],
        recommendedPlaybooks: [],
        investigatedAt: new Date().toISOString(),
        durationMs: 0,
        rawLogCount: 0,
      });
    },
  });

  useEffect(() => {
    return () => {
      if (stepTimer.current) clearInterval(stepTimer.current);
    };
  }, []);

  const handleExportPDF = () => {
    if (!printRef.current) return;
    const win = window.open("", "_blank");
    if (!win) return;
    const doc = win.document;
    // Use DOM APIs instead of document.write with string interpolation to avoid
    // injecting arbitrary HTML into the print window.
    doc.title = "ExSIEM Investigation Report";
    const style = doc.createElement("style");
    style.textContent = [
      "body { font-family: -apple-system, sans-serif; background: #0f172a; color: #f1f5f9; padding: 24px; }",
      "h1 { color: #dc2626; }",
      "h3 { color: #60a5fa; border-bottom: 1px solid #1e293b; padding-bottom: 6px; }",
      "pre { background: #1e293b; padding: 12px; border-radius: 6px; font-size: 12px; }",
      "table { border-collapse: collapse; width: 100%; }",
      "th, td { border: 1px solid #334155; padding: 6px 10px; font-size: 12px; text-align: left; }",
      "th { background: #1e293b; }",
    ].join("\n");
    doc.head.appendChild(style);
    doc.body.appendChild(printRef.current.cloneNode(true));
    doc.close();
    win.print();
  };

  const handleExecutePlaybook = (name: string) => {
    setExecutedPlaybooks(prev => new Set([...prev, name]));
    // In production: navigate to SOAR or trigger playbook execution
    window.open("/soar-playbooks", "_blank");
  };

  // ── Idle state ──────────────────────────────────────────────────────────────
  const renderIdle = () => (
    <div className="flex flex-col items-center justify-center py-12 gap-4">
      <div
        style={{
          width: 64,
          height: 64,
          borderRadius: "50%",
          background: "rgba(220,38,38,0.15)",
          border: "1px solid rgba(220,38,38,0.3)",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
        }}
      >
        <Shield size={28} className="text-red-400" />
      </div>
      <div className="text-center">
        <h3 className="text-base font-semibold text-slate-200 mb-1">Autonomous AI Investigation</h3>
        <p className="text-sm text-slate-500 dark:text-slate-400 max-w-sm">
          Trigger a full investigation of this {triggerType}. The AI engine will analyze logs, enrich IOCs,
          map MITRE techniques, and produce a remediation report — no human input required.
        </p>
      </div>
      <button
        onClick={() => investigateMutation.mutate()}
        disabled={investigateMutation.isPending}
        className="flex items-center gap-2 px-5 py-2.5 rounded-lg font-semibold text-sm cursor-pointer disabled:cursor-wait disabled:opacity-70"
        style={{
          background: "rgba(220,38,38,0.2)",
          border: "1px solid rgba(220,38,38,0.5)",
          color: "#fca5a5",
        }}
      >
        {investigateMutation.isPending ? (
          <><Loader2 size={16} className="animate-spin" /> Investigating…</>
        ) : (
          <><Play size={16} /> Investigate Now</>
        )}
      </button>
    </div>
  );

  // ── Report ──────────────────────────────────────────────────────────────────
  const renderReport = (r: InvestigationReport) => {
    if (r.status === "failed") {
      return (
        <div className="flex flex-col items-center justify-center py-12 gap-3">
          <AlertTriangle size={32} className="text-red-400" />
          <p className="text-sm text-red-400">{r.summary}</p>
          <button
            onClick={() => { setReport(null); }}
            className="text-xs text-slate-500 dark:text-slate-400 underline cursor-pointer"
          >
            Try again
          </button>
        </div>
      );
    }

    return (
      <div ref={printRef} className="flex flex-col gap-5">
        {/* Summary banner */}
        <div
          className={`rounded-xl p-4 border ${confidenceBannerBg(r.confidence)}`}
        >
          <div className="flex items-start justify-between gap-3 mb-3">
            <div className="flex items-center gap-2">
              <ShieldCheck size={18} className="text-slate-400 flex-shrink-0" />
              <h3 className="text-sm font-semibold text-slate-200">Investigation Summary</h3>
            </div>
            <div className="flex items-center gap-2 flex-shrink-0">
              <span className={`text-xs font-bold px-2 py-0.5 rounded border ${confidenceBadgeColor(r.confidence)}`}>
                {confidenceLabel(r.confidence)} · {r.confidence}%
              </span>
            </div>
          </div>
          <p className="text-sm text-slate-300 leading-relaxed">{r.summary}</p>
          <div className="mt-3 grid grid-cols-3 gap-2 text-xs text-slate-500 dark:text-slate-400">
            <span>Logs analyzed: <span className="text-slate-300 font-medium">{r.rawLogCount}</span></span>
            <span>IOC matches: <span className="text-slate-300 font-medium">{r.iocMatches.length}</span></span>
            <span>Duration: <span className="text-slate-300 font-medium">{(r.durationMs / 1000).toFixed(1)}s</span></span>
          </div>
        </div>

        {/* Root Cause */}
        <Card className="bg-white dark:bg-slate-900 border-gray-200 dark:border-slate-700">
          <CardHeader className="pb-2 pt-4 px-4">
            <SectionHeader icon={Target} title="Root Cause" />
          </CardHeader>
          <CardContent className="px-4 pb-4">
            <p className="text-sm text-slate-300 leading-relaxed">{r.rootCause}</p>
          </CardContent>
        </Card>

        {/* Blast Radius */}
        <Card className="bg-white dark:bg-slate-900 border-gray-200 dark:border-slate-700">
          <CardHeader className="pb-2 pt-4 px-4">
            <SectionHeader icon={Layers} title="Blast Radius" />
          </CardHeader>
          <CardContent className="px-4 pb-4">
            <p className="text-sm text-slate-300 leading-relaxed mb-3">{r.blastRadius}</p>
            {r.affectedAssets.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {r.affectedAssets.map((asset, i) => (
                  <span
                    key={asset ?? i}
                    className="text-xs px-2 py-0.5 rounded font-mono"
                    style={{
                      background: "rgba(239,68,68,0.1)",
                      border: "1px solid rgba(239,68,68,0.3)",
                      color: "#fca5a5",
                    }}
                  >
                    {asset}
                  </span>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        {/* Attacker Profile */}
        <Card className="bg-white dark:bg-slate-900 border-gray-200 dark:border-slate-700">
          <CardHeader className="pb-2 pt-4 px-4">
            <SectionHeader icon={User} title="Attacker Profile" />
          </CardHeader>
          <CardContent className="px-4 pb-4">
            <p className="text-sm text-slate-300 leading-relaxed">{r.attackerProfile}</p>
          </CardContent>
        </Card>

        {/* Attack Phases Timeline */}
        <Card className="bg-white dark:bg-slate-900 border-gray-200 dark:border-slate-700">
          <CardHeader className="pb-2 pt-4 px-4">
            <SectionHeader icon={Clock} title="Attack Timeline" />
          </CardHeader>
          <CardContent className="px-4 pb-4">
            <AttackPhaseStepper phases={r.attackPhases} />
          </CardContent>
        </Card>

        {/* IOC Matches */}
        <Card className="bg-white dark:bg-slate-900 border-gray-200 dark:border-slate-700">
          <CardHeader className="pb-2 pt-4 px-4">
            <SectionHeader icon={Crosshair} title="IOC Matches" />
          </CardHeader>
          <CardContent className="px-4 pb-4">
            <IOCTable matches={r.iocMatches} />
          </CardContent>
        </Card>

        {/* MITRE ATT&CK */}
        <Card className="bg-white dark:bg-slate-900 border-gray-200 dark:border-slate-700">
          <CardHeader className="pb-2 pt-4 px-4">
            <SectionHeader icon={Shield} title="MITRE ATT&CK Mapping" />
          </CardHeader>
          <CardContent className="px-4 pb-4">
            <MITREBadges mapping={r.mitreMapping} />
          </CardContent>
        </Card>

        {/* Remediation Steps */}
        <Card className="bg-white dark:bg-slate-900 border-gray-200 dark:border-slate-700">
          <CardHeader className="pb-2 pt-4 px-4">
            <SectionHeader icon={CheckCircle2} title="Remediation Steps" />
          </CardHeader>
          <CardContent className="px-4 pb-4">
            <RemediationChecklist steps={r.remediationSteps} />
          </CardContent>
        </Card>

        {/* Recommended Playbooks */}
        {r.recommendedPlaybooks.length > 0 && (
          <Card className="bg-white dark:bg-slate-900 border-gray-200 dark:border-slate-700">
            <CardHeader className="pb-2 pt-4 px-4">
              <SectionHeader icon={BookOpen} title="Recommended Playbooks" />
            </CardHeader>
            <CardContent className="px-4 pb-4">
              <PlaybooksList
                playbooks={r.recommendedPlaybooks}
                onExecute={handleExecutePlaybook}
              />
            </CardContent>
          </Card>
        )}

        {/* Export button */}
        <button
          onClick={handleExportPDF}
          className="flex items-center justify-center gap-2 w-full py-2.5 rounded-lg text-sm font-semibold cursor-pointer mt-1"
          style={{
            background: "rgba(51,65,85,0.4)",
            border: "1px solid rgba(71,85,105,0.6)",
            color: "#94a3b8",
          }}
        >
          <Download size={15} />
          Export Report as PDF
        </button>
      </div>
    );
  };

  // ── Container ───────────────────────────────────────────────────────────────

  return (
    <div
      style={{
        position: "fixed",
        inset: 0,
        background: "rgba(0,0,0,0.75)",
        zIndex: 1000,
        display: "flex",
        alignItems: "flex-start",
        justifyContent: "center",
        padding: "20px 12px",
        overflowY: "auto",
      }}
    >
      <div
        style={{
          background: "#0f172a",
          border: "1px solid #1e293b",
          borderRadius: 16,
          width: "100%",
          maxWidth: 680,
          display: "flex",
          flexDirection: "column",
          boxShadow: "0 25px 50px rgba(0,0,0,0.6)",
        }}
      >
        {/* Panel header */}
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            padding: "16px 20px",
            borderBottom: "1px solid #1e293b",
          }}
        >
          <div className="flex items-center gap-3">
            <div
              style={{
                width: 32,
                height: 32,
                borderRadius: 8,
                background: "rgba(220,38,38,0.2)",
                border: "1px solid rgba(220,38,38,0.4)",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
              }}
            >
              <Zap size={16} className="text-red-400" />
            </div>
            <div>
              <h2 className="text-sm font-bold text-slate-100">Autonomous Investigation</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 capitalize">
                {triggerType} · ID: {triggerId.slice(0, 16)}…
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            aria-label="Close investigation panel"
            title="Close"
            style={{
              background: "transparent",
              border: "none",
              cursor: "pointer",
              padding: 6,
              borderRadius: 6,
              color: "#64748b",
            }}
          >
            <X size={18} />
          </button>
        </div>

        {/* Panel body */}
        <div style={{ padding: "20px", overflowY: "auto", maxHeight: "calc(90vh - 80px)" }}>
          {!report && !isInvestigating && renderIdle()}
          {isInvestigating && (
            <div>
              <h3 className="text-sm font-semibold text-slate-300 mb-2">Investigation in progress…</h3>
              <ProgressAnimation step={progressStep} />
            </div>
          )}
          {report && !isInvestigating && renderReport(report)}
        </div>
      </div>
    </div>
  );
}

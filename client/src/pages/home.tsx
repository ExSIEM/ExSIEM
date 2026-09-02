import { useState, useMemo } from "react";
import { useAuth } from "@/hooks/useAuth";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { Link } from "wouter";
import {
  Shield, AlertTriangle, Activity, Clock, ChevronRight,
  Eye, EyeOff, TrendingUp, Zap, GitBranch, Bell,
  CheckCircle2, XCircle, AlertCircle, ArrowUpRight,
  Users, Database,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { LiveEpsWidget } from "@/components/LiveEpsWidget";

/* ─── Types ─────────────────────────────────────────────────── */
interface SystemStatus {
  systemStatus: string;
  aiModelsActive: number;
  aiModelsTotal: number;
  recentAlerts: number;
  threatScore: number;
}

interface Offense {
  id: number | string;
  title: string;
  severity: string;
  status: string;
  // Field names must match the offenses table (schema.ts) that /api/offenses
  // returns verbatim. The old sourceIp/eventCount/startTime/lastUpdatedTime names
  // don't exist on the row, so every source/count/timestamp rendered as "—".
  source?: string;
  logCount?: number;
  firstSeen?: string;
  lastUpdated?: string;
  createdAt?: string;
  assignedTo?: string;
}

/* ─── Helpers ───────────────────────────────────────────────── */
function severityVariant(sev: string): "critical" | "high" | "medium" | "low" | "info" {
  const s = sev?.toLowerCase();
  if (s === "critical") return "critical";
  if (s === "high") return "high";
  if (s === "medium") return "medium";
  if (s === "low") return "low";
  return "info";
}

function severityOrder(sev: string): number {
  return { critical: 0, high: 1, medium: 2, low: 3 }[sev?.toLowerCase()] ?? 4;
}

function timeAgo(ts?: string): string {
  if (!ts) return "—";
  const d = new Date(ts);
  if (isNaN(d.getTime())) return "—";
  const diff = Date.now() - d.getTime();
  const m = Math.floor(diff / 60000);
  if (m < 1) return "just now";
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

/* ─── Metric card ───────────────────────────────────────────── */
interface MetricProps {
  label: string;
  value: string | number;
  sub?: string;
  icon: React.ElementType;
  iconClass: string;
  href?: string;
  pulse?: boolean;
}
function MetricCard({ label, value, sub, icon: Icon, iconClass, href, pulse }: MetricProps) {
  const content = (
    <div className={cn(
      "rounded-md border border-white/[0.07] bg-[#0d1525] p-4",
      "flex items-start justify-between gap-3",
      href && "hover:border-white/[0.14] hover:bg-[#111d35] transition-colors cursor-pointer",
    )}>
      <div className="min-w-0">
        <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">{label}</p>
        <p className="mt-1 text-2xl font-bold text-slate-100 font-mono leading-none">{value}</p>
        {sub && <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">{sub}</p>}
      </div>
      <div className={cn("rounded-md p-2 bg-white/[0.04] shrink-0 relative", iconClass)}>
        <Icon className="h-5 w-5" />
        {pulse && (
          <span className="absolute top-1 right-1 h-1.5 w-1.5 rounded-full bg-current animate-ping opacity-75" />
        )}
      </div>
    </div>
  );
  return href ? <Link href={href}><a>{content}</a></Link> : content;
}

/* ─── Priority offense row ──────────────────────────────────── */
function OffenseRow({ offense }: { offense: Offense }) {
  return (
    <Link href={`/offenses/${offense.id}`}>
      <a className="flex items-center gap-3 px-4 py-3 hover:bg-white/[0.03] border-b border-white/[0.05] last:border-0 transition-colors group">
        <Badge variant={severityVariant(offense.severity)} className="shrink-0 w-16 justify-center">
          {offense.severity}
        </Badge>
        <div className="flex-1 min-w-0">
          <p className="text-sm text-slate-200 truncate font-medium group-hover:text-sky-400 transition-colors">
            {offense.title}
          </p>
          <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 font-mono">
            {offense.source ? `src: ${offense.source}` : "—"}
            {offense.logCount ? ` · ${offense.logCount} logs` : ""}
          </p>
        </div>
        <div className="text-right shrink-0">
          <p className="text-[11px] text-slate-500 dark:text-slate-400 font-mono">{timeAgo(offense.lastUpdated || offense.firstSeen || offense.createdAt)}</p>
          {offense.status !== "open" && (
            <p className="text-[10px] text-slate-600 capitalize">{offense.status}</p>
          )}
        </div>
        <ChevronRight className="h-3.5 w-3.5 text-slate-600 group-hover:text-sky-400 transition-colors shrink-0" />
      </a>
    </Link>
  );
}

/* ─── Home page ─────────────────────────────────────────────── */
export default function Home() {
  const { user } = useAuth();
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [showPwDialog, setShowPwDialog] = useState(false);
  const [pwForm, setPwForm] = useState({ current: "", next: "", confirm: "" });
  const [showCurrent, setShowCurrent] = useState(false);
  const [showNext, setShowNext] = useState(false);

  const { data: systemStatus, isError: systemStatusError } = useQuery<SystemStatus>({
    queryKey: ["/api/system-status"],
    refetchInterval: 120_000,
    staleTime: 120_000,
    retry: false,
  });

  // KPI tiles read server-computed counts (correct at any scale — a client tally
  // over the capped list under-reports). The list query is bounded to a small
  // page for the "priority" widget instead of pulling up to 500 rows.
  const { data: offenses = [], isError: offensesError } = useQuery<Offense[]>({
    queryKey: ["/api/offenses?limit=50"],
    refetchInterval: 120_000,
    staleTime: 120_000,
    retry: false,
  });
  const { data: offenseCounts } = useQuery<{
    total?: number;
    activeBySeverity?: { critical: number; high: number; medium: number; low: number };
    bySeverity?: { critical: number; high: number; medium: number; low: number };
    byStatus?: { open: number };
  }>({
    queryKey: ["/api/offenses/counts"],
    refetchInterval: 120_000,
    staleTime: 120_000,
    retry: false,
  });

  const changePwMutation = useMutation({
    mutationFn: (data: { currentPassword: string; newPassword: string }) =>
      apiJson("/api/auth/change-password", "POST", data),
    onSuccess: () => {
      toast({ title: "Password updated", description: "Your password has been changed." });
      setShowPwDialog(false);
      setPwForm({ current: "", next: "", confirm: "" });
    },
    onError: (err: any) => {
      toast({ title: "Failed to update password", description: err?.message || "Failed to update password.", variant: "destructive" });
    },
  });

  /* ─── Derived data ─────────────────────────── */
  // "Active" is open/investigating. Excluding only "closed" let resolved and
  // false_positive offenses inflate the critical/high tiles and the priority
  // queue (a critical offense already marked resolved still counted). Matches
  // soc-command-center's active-status list.
  const isActive = (status: string) => status === "open" || status === "investigating";

  // Memoized: this page re-renders on every keystroke in the password dialog and on
  // each poll tick, and the copy+sort plus the three fallback filters ran every time.
  const priorityOffenses = useMemo(
    () => [...offenses]
      .filter((o) => isActive(o.status))
      .sort((a, b) => severityOrder(a.severity) - severityOrder(b.severity))
      .slice(0, 10),
    [offenses],
  );

  // Fallback tallies in a single pass over the bounded list.
  const localTallies = useMemo(() => {
    let critical = 0, high = 0, open = 0;
    for (const o of offenses) {
      const active = isActive(o.status);
      if (active && o.severity === "critical") critical++;
      if (active && o.severity === "high") high++;
      if (o.status === "open") open++;
    }
    return { critical, high, open };
  }, [offenses]);

  // Accurate at any scale (server aggregate), with a graceful fallback to the
  // bounded list if the counts request hasn't resolved yet.
  const criticalCount = offenseCounts?.activeBySeverity?.critical ?? localTallies.critical;
  const highCount = offenseCounts?.activeBySeverity?.high ?? localTallies.high;
  const openCount = offenseCounts?.byStatus?.open ?? localTallies.open;

  const threatScore = systemStatus?.threatScore ?? 0;
  const scaledScore = threatScore * 10;
  const threatColor =
    scaledScore > 70 ? "text-red-400"
    : scaledScore > 40 ? "text-amber-400"
    : "text-green-400";

  const greeting = (() => {
    const h = new Date().getHours();
    const u = user as { firstName?: string } | undefined;
    const name = u?.firstName ? `, ${u.firstName}` : "";
    if (h < 12) return `Good morning${name}`;
    if (h < 17) return `Good afternoon${name}`;
    return `Good evening${name}`;
  })();

  if (offensesError) return (
    <div className="p-6">
      <div className="bg-red-900/20 border border-red-500/30 rounded-lg p-4 text-red-400">
        Failed to load data. Please refresh the page.
      </div>
    </div>
  );

  return (
    <div className="flex flex-col h-full bg-[#070b14]">
      {/* ── Header strip ── */}
      <div className="flex items-center justify-between px-6 py-4 border-b border-white/[0.06]">
        <div>
          <h1 className="text-base font-semibold text-slate-200">{greeting}</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            {new Date().toLocaleDateString("en-US", { weekday: "long", month: "long", day: "numeric" })}
            {" · "}
            <span className={threatColor}>
              Threat score {scaledScore.toFixed(0)}/100
            </span>
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Link href="/offenses">
            <a>
              <Button size="sm" variant="default" className="gap-1.5">
                <Shield className="h-3.5 w-3.5" />
                View all offenses
              </Button>
            </a>
          </Link>
          <Link href="/soc-command-center">
            <a>
              {/* Explicit colors: this header hardcodes a dark background, so the
                  theme-token `outline` variant rendered dark-on-dark (invisible). */}
              <Button
                size="sm"
                variant="outline"
                className="gap-1.5 bg-transparent border-white/15 text-slate-200 hover:bg-white/10 hover:text-white"
              >
                <Activity className="h-3.5 w-3.5" />
                SOC Center
              </Button>
            </a>
          </Link>
        </div>
      </div>

      {/* ── Metric cards ── */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 p-6 pb-0">
        <MetricCard
          label="Critical offenses"
          value={criticalCount}
          sub={`${highCount} high severity`}
          icon={Shield}
          iconClass="text-red-400"
          href="/offenses"
          pulse={criticalCount > 0}
        />
        <MetricCard
          label="Open offenses"
          value={openCount}
          sub="need attention"
          icon={AlertTriangle}
          iconClass="text-amber-400"
          href="/offenses"
        />
        <MetricCard
          label="Active alerts"
          value={systemStatus?.recentAlerts ?? 0}
          sub="last 24 hours"
          icon={Bell}
          iconClass="text-sky-400"
          href="/siem-alerts"
        />
        <MetricCard
          label="AI models"
          value={`${systemStatus?.aiModelsActive ?? 0}/${systemStatus?.aiModelsTotal ?? 0}`}
          sub="inference ready"
          icon={Zap}
          iconClass="text-violet-400"
          href="/ai-harness"
        />
      </div>

      {/* ── Main content ── */}
      {/* (The page used to mount a SECOND full LiveEpsWidget banner here — the
          right column below already has one, so the landing page opened two
          identical SSE streams and ran two 2s setState loops for the same data.) */}
      <div className="flex-1 grid grid-cols-1 lg:grid-cols-3 gap-4 p-6 min-h-0">
        {/* Priority offense queue */}
        <div className="lg:col-span-2 flex flex-col rounded-md border border-white/[0.07] bg-[#0d1525] overflow-hidden">
          <div className="flex items-center justify-between px-4 py-3 border-b border-white/[0.07]">
            <div className="flex items-center gap-2">
              <Shield className="h-4 w-4 text-red-400" />
              <span className="text-sm font-semibold text-slate-200">Priority Offenses</span>
              {criticalCount > 0 && (
                <span className="rounded px-1.5 py-0.5 text-[9px] font-bold bg-red-500/15 text-red-400 font-mono">
                  {criticalCount} CRITICAL
                </span>
              )}
            </div>
            <Link href="/offenses">
              <a className="text-[11px] text-sky-400 hover:text-sky-300 flex items-center gap-0.5 transition-colors">
                All offenses <ArrowUpRight className="h-3 w-3" />
              </a>
            </Link>
          </div>
          <div className="flex-1 overflow-y-auto">
            {priorityOffenses.length === 0 ? (
              <div className="flex flex-col items-center justify-center h-full py-12 text-slate-600">
                <CheckCircle2 className="h-8 w-8 mb-2" />
                <p className="text-sm">No open offenses</p>
              </div>
            ) : (
              priorityOffenses.map((o) => <OffenseRow key={o.id} offense={o} />)
            )}
          </div>
        </div>

        {/* Right column */}
        {/* overflow-y-auto: on short viewports this column SCROLLS instead of
            flex-crushing its children. shrink-0 on the EPS widget: its Card is
            overflow-hidden, and a flex child with non-visible overflow has an
            automatic minimum size of ZERO — so it silently absorbed the whole
            height shortfall (rendered 60px tall against 253px of content, the
            header visible and everything below clipped) while its plain-div
            siblings kept their intrinsic heights. */}
        <div className="flex flex-col gap-4 min-h-0 overflow-y-auto">
          {/* Live EPS widget */}
          <div className="shrink-0">
            <LiveEpsWidget />
          </div>

          {/* System health */}
          <div className="rounded-md border border-white/[0.07] bg-[#0d1525] p-4">
            <div className="flex items-center gap-2 mb-3">
              <Activity className="h-4 w-4 text-emerald-400" />
              <span className="text-sm font-semibold text-slate-200">System Health</span>
            </div>
            <div className="space-y-2.5">
              {[
                {
                  label: "Ingestion pipeline",
                  ok: systemStatus?.systemStatus !== "error",
                  detail: systemStatusError ? "Status unavailable" : systemStatus?.systemStatus === "error" ? "Degraded" : "Operational",
                },
                {
                  label: "AI inference",
                  ok: (systemStatus?.aiModelsActive ?? 0) > 0,
                  detail: `${systemStatus?.aiModelsActive ?? 0} model${(systemStatus?.aiModelsActive ?? 0) !== 1 ? "s" : ""} ready`,
                },
                {
                  label: "Correlation engine",
                  ok: true,
                  detail: "Active",
                },
                {
                  label: "Alert pipeline",
                  ok: true,
                  detail: "Streaming",
                },
              ].map((row) => (
                <div key={row.label} className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    {row.ok
                      ? <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400 shrink-0" />
                      : <XCircle className="h-3.5 w-3.5 text-red-400 shrink-0" />}
                    <span className="text-xs text-slate-400">{row.label}</span>
                  </div>
                  <span className={cn("text-[11px] font-mono", row.ok ? "text-emerald-400" : "text-red-400")}>
                    {row.detail}
                  </span>
                </div>
              ))}
            </div>
          </div>

          {/* Quick actions */}
          <div className="rounded-md border border-white/[0.07] bg-[#0d1525] p-4">
            <div className="flex items-center gap-2 mb-3">
              <Zap className="h-4 w-4 text-sky-400" />
              <span className="text-sm font-semibold text-slate-200">Quick Actions</span>
            </div>
            <div className="space-y-1.5">
              {[
                { label: "Hunt for threats",      href: "/threat-hunting",    icon: TrendingUp,   color: "text-sky-400" },
                { label: "View attack chains",     href: "/attack-chains",     icon: GitBranch,    color: "text-orange-400" },
                { label: "Run purple team sim",    href: "/purple-team",       icon: Zap,          color: "text-purple-400" },
                { label: "Check MITRE coverage",   href: "/mitre-coverage",    icon: AlertCircle,  color: "text-emerald-400" },
                { label: "Manage log sources",     href: "/log-sources",       icon: Database,     color: "text-slate-400" },
                { label: "Review user activity",   href: "/ueba",              icon: Users,        color: "text-pink-400" },
              ].map((item) => (
                <Link key={item.href} href={item.href}>
                  <a className="flex items-center gap-2.5 rounded px-2.5 py-2 text-xs text-slate-400 hover:bg-white/[0.04] hover:text-slate-200 transition-colors group">
                    <item.icon className={cn("h-3.5 w-3.5 shrink-0", item.color)} />
                    <span className="flex-1">{item.label}</span>
                    <ChevronRight className="h-3 w-3 text-slate-700 dark:text-slate-300 group-hover:text-slate-400 transition-colors" />
                  </a>
                </Link>
              ))}
            </div>
          </div>

          {/* Recent high-sev offenses sparkline (count by severity) */}
          <div className="rounded-md border border-white/[0.07] bg-[#0d1525] p-4">
            <div className="flex items-center gap-2 mb-3">
              <Shield className="h-4 w-4 text-slate-400" />
              <span className="text-sm font-semibold text-slate-200">Severity Breakdown</span>
            </div>
            {(["critical", "high", "medium", "low"] as const).map((sev) => {
              // Use the server-computed totals (the list is bounded to 50 rows, so
              // counting it here would understate the breakdown on busy tenants).
              const sevCounts = offenseCounts?.bySeverity;
              const totalForPct = offenseCounts?.total ?? offenses.length;
              const count = sevCounts ? (sevCounts[sev] ?? 0) : offenses.filter((o) => o.severity === sev).length;
              const pct = totalForPct > 0 ? (count / totalForPct) * 100 : 0;
              const barColor = {
                critical: "bg-red-500",
                high:     "bg-orange-500",
                medium:   "bg-amber-500",
                low:      "bg-sky-600",
              }[sev];
              return (
                <div key={sev} className="mb-2 last:mb-0">
                  <div className="flex items-center justify-between mb-0.5">
                    <span className="text-[11px] uppercase text-slate-500 dark:text-slate-400 tracking-wide">{sev}</span>
                    <span className="text-[11px] font-mono text-slate-400">{count}</span>
                  </div>
                  <div className="h-1 rounded-full bg-white/[0.05] overflow-hidden">
                    <div
                      className={cn("h-full rounded-full transition-all duration-500", barColor)}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* ── Change password modal (kept for user settings) ── */}
      <Dialog open={showPwDialog} onOpenChange={setShowPwDialog}>
        <DialogContent className="sm:max-w-md bg-[#0d1525] border-white/[0.1]">
          <DialogHeader>
            <DialogTitle className="text-slate-200">Change password</DialogTitle>
            <DialogDescription className="text-slate-500 dark:text-slate-400">
              Enter your current password and choose a new one.
            </DialogDescription>
          </DialogHeader>
          <form
            className="space-y-4 mt-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (pwForm.next !== pwForm.confirm) {
                toast({ title: "Passwords don't match", variant: "destructive" });
                return;
              }
              changePwMutation.mutate({ currentPassword: pwForm.current, newPassword: pwForm.next });
            }}
          >
            <div className="space-y-1.5">
              <Label className="text-slate-400">Current password</Label>
              <div className="relative">
                <Input
                  type={showCurrent ? "text" : "password"}
                  value={pwForm.current}
                  onChange={(e) => setPwForm((p) => ({ ...p, current: e.target.value }))}
                  className="bg-[#070b14] border-white/[0.1] text-slate-200 pr-10"
                />
                <button
                  type="button"
                  onClick={() => setShowCurrent((v) => !v)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-500 dark:text-slate-400 hover:text-slate-300"
                >
                  {showCurrent ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>
            <div className="space-y-1.5">
              <Label className="text-slate-400">New password</Label>
              <div className="relative">
                <Input
                  type={showNext ? "text" : "password"}
                  value={pwForm.next}
                  onChange={(e) => setPwForm((p) => ({ ...p, next: e.target.value }))}
                  className="bg-[#070b14] border-white/[0.1] text-slate-200 pr-10"
                />
                <button
                  type="button"
                  onClick={() => setShowNext((v) => !v)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-500 dark:text-slate-400 hover:text-slate-300"
                >
                  {showNext ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>
            <div className="space-y-1.5">
              <Label className="text-slate-400">Confirm new password</Label>
              <Input
                type="password"
                value={pwForm.confirm}
                onChange={(e) => setPwForm((p) => ({ ...p, confirm: e.target.value }))}
                className="bg-[#070b14] border-white/[0.1] text-slate-200"
              />
            </div>
            <Button
              type="submit"
              className="w-full"
              disabled={changePwMutation.isPending}
            >
              {changePwMutation.isPending ? "Updating…" : "Update password"}
            </Button>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}

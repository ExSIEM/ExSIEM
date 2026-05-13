import { useState } from "react";
import { useAuth } from "@/hooks/useAuth";
import { useQuery, useMutation } from "@tanstack/react-query";
import { EnhancedThemeToggle } from "@/components/ui/enhanced-theme-toggle";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { Link, useLocation } from "wouter";
import {
  Shield,
  Search,
  Brain,
  AlertTriangle,
  Users,
  FileText,
  Settings,
  LogOut,
  Activity,
  Bell,
  UserCheck,
  KeyRound,
  Target,
  ChevronDown,
  Database,
  Zap,
  GitBranch,
  Eye,
  EyeOff,
  Server,
  Globe,
  Lock,
  Cpu,
  Swords,
  Radio,
  LayoutDashboard,
  FolderOpen,
  Map,
  Network,
  Bot,
  User,
  RefreshCw,
} from "lucide-react";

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
}

/* ─── Nav data ─────────────────────────────────────────────── */
const NAV_SECTIONS = [
  {
    label: "OPERATIONS",
    items: [
      { icon: LayoutDashboard, label: "Dashboard",           href: "/dashboard" },
      { icon: Shield,          label: "Security Offenses",   href: "/offenses",  badge: "critical" },
      { icon: Radio,           label: "SOC Command Center",  href: "/soc-command-center" },
      { icon: Bell,            label: "SIEM Alerts",         href: "/siem-alerts" },
    ],
  },
  {
    label: "DETECTION",
    items: [
      { icon: Zap,       label: "Correlation Rules", href: "/correlation-rules" },
      { icon: GitBranch, label: "Attack Chains",     href: "/attack-chains" },
      { icon: Swords,    label: "Purple Team",       href: "/purple-team" },
      { icon: UserCheck, label: "UEBA",              href: "/ueba" },
    ],
  },
  {
    label: "INVESTIGATION",
    items: [
      { icon: Brain,    label: "AI Analyst",             href: "/ai-analyst" },
      { icon: Search,   label: "Threat Hunting",         href: "/threat-hunting" },
      { icon: FolderOpen, label: "Case Management",      href: "/cases" },
      { icon: Bot,      label: "Autonomous Investigator", href: "/offenses" },
    ],
  },
  {
    label: "INTELLIGENCE",
    items: [
      { icon: Globe,   label: "Threat Intel",        href: "/threat-intel" },
      { icon: Target,  label: "IOC Management",      href: "/ioc-management" },
      { icon: Map,     label: "MITRE Coverage",      href: "/mitre-coverage" },
      { icon: Eye,     label: "Dark Web Monitor",    href: "/dark-web-monitoring" },
    ],
  },
  {
    label: "INFRASTRUCTURE",
    items: [
      { icon: Database, label: "Log Sources",   href: "/log-sources" },
      { icon: Network,  label: "Network Flow",  href: "/network-flow" },
      { icon: Server,   label: "Assets",        href: "/assets" },
    ],
  },
  {
    label: "PLATFORM",
    items: [
      { icon: Cpu,      label: "AI Harness", href: "/ai-harness" },
      { icon: Settings, label: "Settings",   href: "/integrations" },
      { icon: Users,    label: "Users",      href: "/users" },
    ],
  },
];

/* ─── Feature card data ─────────────────────────────────────── */
interface FeatureCard {
  icon: React.ElementType;
  iconClass: string;
  title: string;
  description: string;
  href: string;
  metric?: string;
  metricClass?: string;
}

interface CardGroup {
  groupLabel: string;
  cards: FeatureCard[];
}

const CARD_GROUPS: CardGroup[] = [
  {
    groupLabel: "CORE OPERATIONS",
    cards: [
      {
        icon: Shield,
        iconClass: "text-red-400",
        title: "Security Offenses",
        description: "Investigate security incidents and track threat artifacts across all ingestion sources.",
        href: "/offenses",
        metric: "View offenses",
        metricClass: "text-red-400",
      },
      {
        icon: Radio,
        iconClass: "text-sky-400",
        title: "SOC Command Center",
        description: "Real-time live operations: breach risk, attack queues, analyst load, and escalation.",
        href: "/soc-command-center",
        metric: "Live ops",
        metricClass: "text-sky-400",
      },
      {
        icon: Bell,
        iconClass: "text-amber-400",
        title: "SIEM Alerts",
        description: "Manage security alerts from all integrated detection sources and SOAR playbooks.",
        href: "/siem-alerts",
        metric: "Active alerts",
        metricClass: "text-amber-400",
      },
      {
        icon: LayoutDashboard,
        iconClass: "text-emerald-400",
        title: "Dashboard",
        description: "Threat analytics, EPS trends, and platform health metrics at a glance.",
        href: "/dashboard",
        metric: "Analytics",
        metricClass: "text-emerald-400",
      },
      {
        icon: FolderOpen,
        iconClass: "text-blue-400",
        title: "Case Management",
        description: "Full SOC workflow: assign, track SLA, collect evidence, and escalate incidents.",
        href: "/cases",
        metric: "Open cases",
        metricClass: "text-blue-400",
      },
      {
        icon: Network,
        iconClass: "text-cyan-400",
        title: "Network Flow",
        description: "NetFlow/IPFIX traffic analysis with anomaly detection and lateral movement alerts.",
        href: "/network-flow",
        metric: "Traffic analysis",
        metricClass: "text-cyan-400",
      },
    ],
  },
  {
    groupLabel: "AI & DETECTION",
    cards: [
      {
        icon: Brain,
        iconClass: "text-violet-400",
        title: "AI Analyst",
        description: "Expert AI digs deeper into offenses, logs, and artifacts with structured analysis.",
        href: "/ai-analyst",
        metric: "AI-powered",
        metricClass: "text-violet-400",
      },
      {
        icon: Cpu,
        iconClass: "text-indigo-400",
        title: "AI Harness",
        description: "Hardware-adaptive model routing, output validation, and analyst feedback loop.",
        href: "/ai-harness",
        metric: "Model routing",
        metricClass: "text-indigo-400",
      },
      {
        icon: Zap,
        iconClass: "text-yellow-400",
        title: "Correlation Rules",
        description: "Configure threat detection logic and correlation rules across all data sources.",
        href: "/correlation-rules",
        metric: "Rules active",
        metricClass: "text-yellow-400",
      },
      {
        icon: GitBranch,
        iconClass: "text-orange-400",
        title: "Attack Chains",
        description: "Real-time MITRE kill chain tracking and next-move prediction with AI scoring.",
        href: "/attack-chains",
        metric: "Kill chains",
        metricClass: "text-orange-400",
      },
      {
        icon: Swords,
        iconClass: "text-purple-400",
        title: "Purple Team Simulator",
        description: "Inject 30+ MITRE ATT&CK scenarios and score detection coverage live.",
        href: "/purple-team",
        metric: "30+ scenarios",
        metricClass: "text-purple-400",
      },
      {
        icon: Search,
        iconClass: "text-teal-400",
        title: "Threat Hunting",
        description: "Hypothesis-driven hunting sessions with AI evidence analysis and IOC correlation.",
        href: "/threat-hunting",
        metric: "Hunt workspace",
        metricClass: "text-teal-400",
      },
      {
        icon: UserCheck,
        iconClass: "text-pink-400",
        title: "UEBA",
        description: "User and entity behavior analytics: insider threat detection and anomaly scoring.",
        href: "/ueba",
        metric: "Behavior models",
        metricClass: "text-pink-400",
      },
      {
        icon: Bot,
        iconClass: "text-sky-300",
        title: "Autonomous Investigator",
        description: "AI-driven autonomous offense triage, evidence collection, and remediation steps.",
        href: "/offenses",
        metric: "Auto-triage",
        metricClass: "text-sky-300",
      },
    ],
  },
  {
    groupLabel: "THREAT INTELLIGENCE",
    cards: [
      {
        icon: Globe,
        iconClass: "text-blue-400",
        title: "Threat Intel",
        description: "Aggregate and correlate threat feeds from commercial, open-source, and ISAC sources.",
        href: "/threat-intel",
        metric: "Intel feeds",
        metricClass: "text-blue-400",
      },
      {
        icon: Target,
        iconClass: "text-red-400",
        title: "IOC Management",
        description: "Manage indicators of compromise, reference sets, and automated enrichment pipelines.",
        href: "/ioc-management",
        metric: "IOC database",
        metricClass: "text-red-400",
      },
      {
        icon: Map,
        iconClass: "text-emerald-400",
        title: "MITRE Coverage",
        description: "Visualize your detection coverage against the full MITRE ATT&CK framework matrix.",
        href: "/mitre-coverage",
        metric: "Coverage map",
        metricClass: "text-emerald-400",
      },
      {
        icon: Eye,
        iconClass: "text-slate-400",
        title: "Dark Web Monitor",
        description: "Monitor for credential leaks, data dumps, and dark web mentions of your assets.",
        href: "/dark-web-monitoring",
        metric: "Dark web scan",
        metricClass: "text-slate-400",
      },
      {
        icon: Users,
        iconClass: "text-indigo-400",
        title: "Community Intel",
        description: "Opt-in anonymous IOC sharing with 47,000+ ExSIEM installations worldwide.",
        href: "/community-intel",
        metric: "47k+ nodes",
        metricClass: "text-indigo-400",
      },
      {
        icon: Activity,
        iconClass: "text-cyan-400",
        title: "Breach Likelihood",
        description: "GDPR/HIPAA/CCPA/PCI regulatory fine exposure and breach likelihood scoring.",
        href: "/soc-command-center",
        metric: "Risk score",
        metricClass: "text-cyan-400",
      },
    ],
  },
  {
    groupLabel: "FORENSICS & COMPLIANCE",
    cards: [
      {
        icon: FileText,
        iconClass: "text-amber-400",
        title: "Forensic Exporter",
        description: "Export offense evidence chains, timelines, and artifacts for legal proceedings.",
        href: "/offenses",
        metric: "Export bundles",
        metricClass: "text-amber-400",
      },
      {
        icon: Shield,
        iconClass: "text-green-400",
        title: "Zero Trust",
        description: "Zero trust posture assessment and continuous identity verification controls.",
        href: "/ip-access-rules",
        metric: "Policy engine",
        metricClass: "text-green-400",
      },
      {
        icon: AlertTriangle,
        iconClass: "text-orange-400",
        title: "Deception Layer",
        description: "Honeypots, honey tokens, and decoy assets to detect and profile attackers.",
        href: "/deception",
        metric: "Active decoys",
        metricClass: "text-orange-400",
      },
      {
        icon: GitBranch,
        iconClass: "text-violet-400",
        title: "Supply Chain",
        description: "Monitor third-party risk, software supply chain indicators, and vendor exposure.",
        href: "/attack-chains",
        metric: "Vendor risk",
        metricClass: "text-violet-400",
      },
      {
        icon: LayoutDashboard,
        iconClass: "text-blue-400",
        title: "Executive Dashboard",
        description: "Board-level security metrics, ROI tracking, and compliance posture summaries.",
        href: "/dashboard",
        metric: "Exec reporting",
        metricClass: "text-blue-400",
      },
    ],
  },
  {
    groupLabel: "PLATFORM",
    cards: [
      {
        icon: Database,
        iconClass: "text-sky-400",
        title: "Log Sources",
        description: "Manage log ingestion pipelines from servers, cloud, and network devices.",
        href: "/log-sources",
        metric: "Ingest sources",
        metricClass: "text-sky-400",
      },
      {
        icon: Server,
        iconClass: "text-slate-400",
        title: "Assets",
        description: "Comprehensive asset inventory with risk scoring and vulnerability correlation.",
        href: "/assets",
        metric: "Asset registry",
        metricClass: "text-slate-400",
      },
      {
        icon: Server,
        iconClass: "text-gray-400",
        title: "Cluster Management",
        description: "Manage distributed ingest nodes, AI endpoint pool, and deployment topology.",
        href: "/cluster-management",
        metric: "Node cluster",
        metricClass: "text-gray-400",
      },
      {
        icon: Globe,
        iconClass: "text-blue-300",
        title: "Fleet Dashboard",
        description: "Central pane of glass — live metrics, EPS trends, and alerts across all ExSIEM nodes.",
        href: "/fleet-dashboard",
        metric: "Multi-node view",
        metricClass: "text-blue-300",
      },
      {
        icon: Settings,
        iconClass: "text-teal-400",
        title: "Log Management",
        description: "Configure retention policies, storage backends, and lifecycle rules for all log data.",
        href: "/retention-settings",
        metric: "Storage config",
        metricClass: "text-teal-400",
      },
    ],
  },
];

/* ─── Helpers ───────────────────────────────────────────────── */
function getUserInitials(user: any): string {
  if (!user) return "?";
  const first = user.firstName || "";
  const last = user.lastName || "";
  if (first && last) return `${first[0]}${last[0]}`.toUpperCase();
  if (user.email) return user.email.slice(0, 2).toUpperCase();
  return "U";
}

function getUserDisplayName(user: any): string {
  if (!user) return "Analyst";
  if (user.firstName && user.lastName) return `${user.firstName} ${user.lastName}`;
  return user.email || "Analyst";
}

function getThreatScoreColor(score: number): string {
  if (score > 70) return "text-red-400";
  if (score > 40) return "text-amber-400";
  return "text-emerald-400";
}

/* ─── Component ─────────────────────────────────────────────── */
export default function Home() {
  const { user } = useAuth();
  const [location, setLocation] = useLocation();
  const { toast } = useToast();

  // Password change state
  const [showChangePassword, setShowChangePassword] = useState(false);
  const [cpCurrentPassword, setCpCurrentPassword] = useState("");
  const [cpNewPassword, setCpNewPassword] = useState("");
  const [cpConfirmPassword, setCpConfirmPassword] = useState("");
  const [cpShowCurrent, setCpShowCurrent] = useState(false);
  const [cpShowNew, setCpShowNew] = useState(false);

  const changePasswordMutation = useMutation({
    mutationFn: async () => {
      return apiJson("/api/auth/change-password", "POST", {
        currentPassword: cpCurrentPassword,
        newPassword: cpNewPassword,
      });
    },
    onSuccess: () => {
      setShowChangePassword(false);
      setCpCurrentPassword(""); setCpNewPassword(""); setCpConfirmPassword("");
      toast({ title: "Password changed", description: "Your password has been updated successfully." });
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to change password", variant: "destructive" });
    },
  });

  // System status query (30s refetch)
  const { data: systemStatus, isLoading: statusLoading, dataUpdatedAt } = useQuery<SystemStatus>({
    queryKey: ["/api/system-status"],
    refetchInterval: 30000,
  });

  // Offenses query for critical count
  const { data: offensesData } = useQuery<Offense[]>({
    queryKey: ["/api/offenses"],
    refetchInterval: 30000,
  });

  const criticalCount = Array.isArray(offensesData)
    ? offensesData.filter((o) => o.severity === "critical" && o.status !== "closed").length
    : 0;

  const threatScore = systemStatus?.threatScore ?? 0;
  const aiModelsLabel = statusLoading
    ? "—"
    : `${systemStatus?.aiModelsActive ?? 0}/${systemStatus?.aiModelsTotal ?? 0}`;
  const alertCount = systemStatus?.recentAlerts ?? 0;

  const lastUpdated = dataUpdatedAt
    ? new Date(dataUpdatedAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })
    : "—";

  return (
    <div className="flex min-h-screen bg-[#070b14] text-slate-300">
      {/* ══════════════════════════════════════════════════════════
          LEFT SIDEBAR
      ══════════════════════════════════════════════════════════ */}
      <aside className="w-60 flex-shrink-0 flex flex-col bg-[#0a0f1e] border-r border-white/[0.06] overflow-y-auto">
        {/* Logo */}
        <div className="px-4 pt-5 pb-4 border-b border-white/[0.06]">
          <div className="text-xl font-bold tracking-tight text-sky-400 leading-none">EXSIEM</div>
          <div className="text-[10px] text-slate-500 mt-0.5 tracking-wide">SIEM Platform v0.8</div>
        </div>

        {/* User info */}
        <div className="px-3 py-3 border-b border-white/[0.06]">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-full bg-gradient-to-br from-sky-500 to-indigo-600 flex items-center justify-center text-white text-xs font-bold flex-shrink-0">
              {getUserInitials(user)}
            </div>
            <div className="min-w-0 flex-1">
              <p className="text-sm text-slate-200 font-medium truncate">{getUserDisplayName(user)}</p>
              <div className="flex items-center gap-1.5 mt-0.5">
                <Badge variant="ghost" className="text-[9px] px-1 py-0 capitalize">
                  {(user as any)?.role || "analyst"}
                </Badge>
              </div>
            </div>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <button className="text-slate-500 hover:text-slate-300 transition-colors p-0.5 rounded">
                  <ChevronDown className="h-3.5 w-3.5" />
                </button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-52">
                <DropdownMenuItem onClick={() => setShowChangePassword(true)}>
                  <Lock className="mr-2 h-4 w-4" />
                  Change Password
                </DropdownMenuItem>
                <DropdownMenuItem asChild>
                  <Link href="/mfa-setup" className="flex items-center cursor-pointer">
                    <KeyRound className="mr-2 h-4 w-4" />
                    Two-Factor Auth
                  </Link>
                </DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuItem
                  onClick={() => { window.location.href = "/api/logout"; }}
                  className="text-red-500 dark:text-red-400"
                >
                  <LogOut className="mr-2 h-4 w-4" />
                  Logout
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </div>

        {/* Navigation sections */}
        <nav className="flex-1 px-2 py-2 space-y-4 overflow-y-auto">
          {NAV_SECTIONS.map((section) => (
            <div key={section.label}>
              <p className="text-[9px] font-semibold tracking-widest uppercase text-slate-600 px-1 mb-1">
                {section.label}
              </p>
              <div className="space-y-0.5">
                {section.items.map((item) => {
                  const isActive = location === item.href;
                  const showBadge = item.badge === "critical" && criticalCount > 0;
                  return (
                    <div
                      key={item.href + item.label}
                      onClick={() => setLocation(item.href)}
                      className={`flex items-center gap-2.5 px-3 py-2 rounded text-sm cursor-pointer transition-colors ${
                        isActive
                          ? "bg-sky-500/10 text-sky-400 font-medium"
                          : "text-slate-400 hover:text-slate-100 hover:bg-white/[0.05]"
                      }`}
                    >
                      <item.icon className="h-3.5 w-3.5 flex-shrink-0" />
                      <span className="flex-1 truncate">{item.label}</span>
                      {showBadge && (
                        <span className="bg-red-500/15 text-red-400 text-[10px] px-1.5 py-0.5 rounded font-mono ml-auto">
                          {criticalCount}
                        </span>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        {/* Theme toggle at bottom */}
        <div className="px-3 py-3 border-t border-white/[0.06]">
          <EnhancedThemeToggle variant="default" />
        </div>
      </aside>

      {/* ══════════════════════════════════════════════════════════
          RIGHT CONTENT
      ══════════════════════════════════════════════════════════ */}
      <div className="flex-1 flex flex-col min-h-screen overflow-hidden">
        {/* ── Security Posture Strip ─────────────────────────────── */}
        <div className="bg-gradient-to-r from-[#0d1525] to-[#070b14] border-b border-white/[0.07] px-6 py-4">
          <div className="flex items-center gap-8">
            {/* Threat score */}
            <div className="flex-shrink-0">
              <p className="text-[10px] uppercase tracking-widest text-slate-500 mb-0.5">Security Posture</p>
              <div className="flex items-baseline gap-1">
                <span className={`text-5xl font-bold font-data leading-none ${getThreatScoreColor(threatScore)}`}>
                  {statusLoading ? "—" : Math.round(threatScore)}
                </span>
                <span className="text-slate-600 text-lg">/100</span>
              </div>
            </div>

            {/* Micro-stats */}
            <div className="flex items-center gap-6 flex-1">
              <div className="text-center">
                <p className="text-[10px] uppercase tracking-wider text-slate-600 mb-0.5">Critical Offenses</p>
                <p className={`text-2xl font-bold font-data ${criticalCount > 0 ? "text-red-400" : "text-slate-400"}`}>
                  {criticalCount}
                </p>
              </div>
              <div className="w-px h-8 bg-white/[0.07]" />
              <div className="text-center">
                <p className="text-[10px] uppercase tracking-wider text-slate-600 mb-0.5">Active Alerts</p>
                <p className={`text-2xl font-bold font-data ${alertCount > 0 ? "text-amber-400" : "text-slate-400"}`}>
                  {statusLoading ? "—" : alertCount}
                </p>
              </div>
              <div className="w-px h-8 bg-white/[0.07]" />
              <div className="text-center">
                <p className="text-[10px] uppercase tracking-wider text-slate-600 mb-0.5">AI Models Active</p>
                <p className="text-2xl font-bold font-data text-sky-400">
                  {aiModelsLabel}
                </p>
              </div>
              <div className="w-px h-8 bg-white/[0.07]" />
              <div className="text-center">
                <p className="text-[10px] uppercase tracking-wider text-slate-600 mb-0.5">System</p>
                <p className={`text-2xl font-bold font-data ${systemStatus?.systemStatus === "online" ? "text-emerald-400" : "text-red-400"}`}>
                  {statusLoading ? "—" : (systemStatus?.systemStatus === "online" ? "Online" : "Offline")}
                </p>
              </div>
            </div>

            {/* Live indicator */}
            <div className="flex-shrink-0 flex flex-col items-end gap-1">
              <div className="flex items-center gap-2">
                <span className="pulse-dot relative flex h-2 w-2">
                  <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
                  <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500" />
                </span>
                <span className="text-[10px] font-bold tracking-widest text-emerald-400 uppercase">Live</span>
              </div>
              <div className="flex items-center gap-1 text-[10px] text-slate-600">
                <RefreshCw className="h-2.5 w-2.5" />
                <span className="font-data">{lastUpdated}</span>
              </div>
            </div>
          </div>
        </div>

        {/* ── Feature Grid ───────────────────────────────────────── */}
        <div className="flex-1 overflow-y-auto px-6 py-5">
          <div className="grid grid-cols-2 xl:grid-cols-3 gap-3">
            {CARD_GROUPS.map((group) => (
              <>
                {/* Group header */}
                <div key={group.groupLabel} className="col-span-full mt-2 mb-1">
                  <p className="text-[10px] font-semibold tracking-widest uppercase text-slate-600">
                    {group.groupLabel}
                  </p>
                </div>

                {/* Cards */}
                {group.cards.map((card) => (
                  <Link key={card.href + card.title} href={card.href}>
                    <div className="group rounded-md border border-white/[0.07] bg-[#0d1525] hover:border-sky-500/30 hover:bg-[#0f1a2f] transition-all duration-150 cursor-pointer p-4 flex flex-col gap-2 h-full">
                      {/* Icon + title row */}
                      <div className="flex items-center gap-2.5">
                        <card.icon className={`h-4 w-4 flex-shrink-0 ${card.iconClass}`} />
                        <span className="text-xs tracking-wider uppercase text-slate-300 font-medium leading-tight">
                          {card.title}
                        </span>
                      </div>
                      {/* Description */}
                      <p className="text-xs text-slate-500 leading-relaxed flex-1">
                        {card.description}
                      </p>
                      {/* Metric */}
                      {card.metric && (
                        <p className={`text-[10px] font-data font-medium ${card.metricClass ?? "text-slate-500"}`}>
                          {card.metric} →
                        </p>
                      )}
                    </div>
                  </Link>
                ))}
              </>
            ))}
          </div>
        </div>
      </div>

      {/* ══════════════════════════════════════════════════════════
          CHANGE PASSWORD DIALOG
      ══════════════════════════════════════════════════════════ */}
      <Dialog
        open={showChangePassword}
        onOpenChange={(open) => {
          if (!open) {
            setCpCurrentPassword("");
            setCpNewPassword("");
            setCpConfirmPassword("");
          }
          setShowChangePassword(open);
        }}
      >
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Lock className="h-5 w-5 text-blue-500" />
              Change Password
            </DialogTitle>
            <DialogDescription>
              Enter your current password and choose a new one.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4 py-2">
            <div className="space-y-2">
              <Label>Current Password</Label>
              <div className="relative">
                <input
                  type={cpShowCurrent ? "text" : "password"}
                  className="flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm ring-offset-background placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring pr-10"
                  placeholder="Your current password"
                  value={cpCurrentPassword}
                  onChange={(e) => setCpCurrentPassword(e.target.value)}
                />
                <button
                  type="button"
                  className="absolute right-3 top-2.5 text-gray-400 hover:text-gray-600"
                  onClick={() => setCpShowCurrent(!cpShowCurrent)}
                >
                  {cpShowCurrent ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>
            <div className="space-y-2">
              <Label>New Password</Label>
              <div className="relative">
                <input
                  type={cpShowNew ? "text" : "password"}
                  className="flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm ring-offset-background placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring pr-10"
                  placeholder="Min. 8 characters"
                  value={cpNewPassword}
                  onChange={(e) => setCpNewPassword(e.target.value)}
                />
                <button
                  type="button"
                  className="absolute right-3 top-2.5 text-gray-400 hover:text-gray-600"
                  onClick={() => setCpShowNew(!cpShowNew)}
                >
                  {cpShowNew ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>
            <div className="space-y-2">
              <Label>Confirm New Password</Label>
              <input
                type="password"
                className="flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm ring-offset-background placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                placeholder="Repeat new password"
                value={cpConfirmPassword}
                onChange={(e) => setCpConfirmPassword(e.target.value)}
              />
              {cpConfirmPassword && cpConfirmPassword !== cpNewPassword && (
                <p className="text-xs text-red-500">Passwords do not match</p>
              )}
            </div>
          </div>
          <div className="flex justify-end space-x-2">
            <Button variant="outline" onClick={() => setShowChangePassword(false)}>
              Cancel
            </Button>
            <Button
              onClick={() => changePasswordMutation.mutate()}
              disabled={
                !cpCurrentPassword ||
                cpNewPassword.length < 8 ||
                cpNewPassword !== cpConfirmPassword ||
                changePasswordMutation.isPending
              }
            >
              {changePasswordMutation.isPending ? "Saving..." : "Change Password"}
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}

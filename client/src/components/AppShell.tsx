"use client";

import { createContext, useContext, useState, useEffect } from "react";
import { Link, useLocation } from "wouter";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { cn } from "@/lib/utils";
import {
  LayoutDashboard, Shield, Radio, Bell, Zap, GitBranch, Swords, UserCheck,
  Brain, Search, FolderOpen, Bot, Globe, Target, Map, Eye, Database,
  Network, Server, Cpu, Settings, Users, ChevronLeft, ChevronRight,
  Activity, RefreshCw, User, Lock, Building2, ClipboardList, Clock, LogOut,
  FileCode2, Filter, Key, ClipboardCheck, CalendarClock, PanelTop, Share2,
  Plug, Paintbrush, Crosshair, Moon, Sun, Check, Workflow,
  Boxes, TrendingUp, DollarSign, Bug, Radar, HeartPulse,
  UserCog, KeyRound, Fingerprint, ScrollText, DatabaseBackup, Layers, HardDrive, Gauge, CreditCard,
  SlidersHorizontal, ShieldHalf, Telescope, BarChart3, Waypoints,
  ShieldAlert, Route as RouteIcon, Terminal, UserSearch, FileBox, Calculator, Handshake,
  FileSearch, Bookmark, FileStack, Table2, Laptop, BellRing, BookOpen, LifeBuoy, DownloadCloud,
  Smartphone, ShieldCheck,
} from "lucide-react";
import { useAuth } from "@/hooks/useAuth";
import { useRole, type Role } from "@/hooks/useRole";
import { useTheme } from "@/contexts/ThemeContext";
import { Button } from "@/components/ui/button";
import { LiveEpsWidget } from "@/components/LiveEpsWidget";
import { getSelectedTenant, setSelectedTenant } from "@/lib/queryClient";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";

/* ─── Sidebar context ───────────────────────────────────────── */
interface ShellCtx { collapsed: boolean; toggle: () => void; }
const ShellContext = createContext<ShellCtx>({ collapsed: false, toggle: () => {} });
export function useShell() { return useContext(ShellContext); }

/* ─── Nav definition ────────────────────────────────────────── */
interface NavItem {
  icon: React.ElementType;
  label: string;
  href: string;
  /** Minimum role required to see this item. Omit = all roles. */
  minRole?: Role;
  badge?: "critical";
}

interface NavSection {
  label: string;
  minRole?: Role;
  items: NavItem[];
}

const NAV_SECTIONS: NavSection[] = [
  {
    label: "OPERATIONS",
    items: [
      { icon: LayoutDashboard, label: "Dashboard",          href: "/dashboard" },
      { icon: PanelTop,        label: "Custom Dashboards",  href: "/custom-dashboards" },
      { icon: Shield,          label: "Security Offenses",  href: "/offenses", badge: "critical" },
      { icon: Radio,           label: "SOC Command Center", href: "/soc-command-center" },
      { icon: Bell,            label: "SIEM Alerts",        href: "/siem-alerts" },
      { icon: TrendingUp,      label: "Executive Dashboard", href: "/executive-dashboard" },
      { icon: DollarSign,      label: "ROI Dashboard",      href: "/roi-dashboard" },
      { icon: SlidersHorizontal, label: "Operations",       href: "/operations" },
    ],
  },
  {
    label: "MONITORING",
    items: [
      { icon: ShieldHalf, label: "Security Dashboard", href: "/security-dashboard" },
      { icon: Telescope,  label: "Observability",      href: "/observability" },
      { icon: BarChart3,  label: "SOC Metrics",        href: "/soc-metrics" },
      { icon: Waypoints,  label: "Network Hierarchy",  href: "/network-hierarchy" },
    ],
  },
  {
    label: "DETECTION",
    items: [
      { icon: Zap,            label: "Correlation Rules",  href: "/correlation-rules" },
      { icon: FileCode2,      label: "Sigma Rules",         href: "/sigma-rules",        minRole: "content_developer" as const },
      { icon: GitBranch,      label: "Attack Chains",      href: "/attack-chains" },
      { icon: Swords,         label: "Purple Team",        href: "/purple-team" },
      { icon: UserCheck,      label: "UEBA",               href: "/ueba" },
      { icon: Lock,           label: "Zero Trust",         href: "/zero-trust" },
      { icon: Bug,            label: "Deception",          href: "/deception" },
      { icon: ShieldAlert,    label: "Detection Rules",    href: "/detection-rules" },
      { icon: RouteIcon,      label: "Attack Path",        href: "/attack-path" },
      { icon: Filter,         label: "Suppression Rules",  href: "/suppression-rules",  minRole: "analyst" as const },
    ],
  },
  {
    label: "INVESTIGATION",
    items: [
      { icon: Brain,      label: "AI Analyst",             href: "/ai-analyst" },
      { icon: Search,     label: "Threat Hunting",          href: "/threat-hunting" },
      { icon: Crosshair,  label: "Hunt Workbench",          href: "/hunt-workbench" },
      { icon: Terminal,   label: "ExQL Explorer",           href: "/exql" },
      { icon: FolderOpen, label: "Case Management",         href: "/cases" },
      { icon: FileBox,    label: "Artifacts",               href: "/artifacts" },
      { icon: Workflow,   label: "SOAR Playbooks",          href: "/soar-playbooks", minRole: "analyst" as const },
      { icon: Search,     label: "Federated Search",        href: "/federated-search" },
      { icon: UserSearch, label: "Entity Profiling",        href: "/entity-profiling" },
      { icon: Calculator, label: "Breach Calculator",       href: "/breach-calculator" },
      { icon: Bot,        label: "Autonomous Investigator", href: "/offenses" },
      { icon: Fingerprint, label: "Agent Identity",         href: "/agent-identity", minRole: "analyst" as const },
    ],
  },
  {
    label: "INTELLIGENCE",
    items: [
      { icon: Globe,    label: "Threat Intel",     href: "/threat-intel" },
      { icon: Target,   label: "IOC Management",   href: "/ioc-management" },
      { icon: Fingerprint, label: "Threat-Scan Rules", href: "/threat-rules", minRole: "content_developer" as const },
      { icon: Shield,   label: "IOC Enrichment",   href: "/ioc-enrichment" },
      { icon: Map,      label: "MITRE Coverage",   href: "/mitre-coverage" },
      { icon: Eye,      label: "Dark Web Monitor", href: "/dark-web-monitoring" },
      { icon: Boxes,    label: "Supply Chain",     href: "/supply-chain" },
      { icon: Handshake, label: "Community Intel", href: "/community-intel" },
    ],
  },
  {
    label: "INFRASTRUCTURE",
    items: [
      { icon: Database,  label: "Log Sources",      href: "/log-sources" },
      { icon: Radio,     label: "Live Logs",        href: "/live-logs" },
      { icon: FileSearch, label: "Log Search",      href: "/log-search" },
      { icon: Bookmark,  label: "Saved Searches",   href: "/saved-searches" },
      { icon: FileStack, label: "Log Management",   href: "/log-management" },
      { icon: Table2,    label: "Data Fields",      href: "/data-fields" },
      { icon: Network,   label: "Network Flow",     href: "/network-flow" },
      { icon: Activity,  label: "Network Baseline", href: "/network-baseline" },
      { icon: Server,    label: "Assets",           href: "/assets" },
      { icon: ShieldAlert, label: "Vulnerabilities", href: "/vulnerabilities" },
      { icon: Laptop,    label: "Agents",           href: "/agents" },
      { icon: Layers,    label: "Agent Groups",     href: "/agent-groups", minRole: "content_developer" as const },
      // superadmin, not admin: every /api/fleet/* endpoint is behind
      // requireRole("superadmin") (server/fleetRoutes.ts). Ungated, this item
      // showed to every role down to viewer, and the page then fired four
      // requests that all 403'd — overview, alerts, eps-trend, storage — and
      // rendered an empty dashboard with no error and no explanation. The
      // server was right to refuse; the navigation was advertising a page that
      // could not work for anyone who could see it. Its two siblings below were
      // already gated, which is what made this one stand out.
      { icon: Radar,     label: "Fleet",            href: "/fleet-dashboard", minRole: "superadmin" as const },
      { icon: Search,    label: "Fleet Query",      href: "/fleet-query", minRole: "admin" as const },
      { icon: HeartPulse, label: "Fleet Health",    href: "/fleet-health", minRole: "admin" as const },
      { icon: Crosshair, label: "Agent Detection Rules", href: "/agent-detection-rules", minRole: "content_developer" as const },
      { icon: Filter,    label: "Log Pipeline",        href: "/log-pipeline-rules", minRole: "content_developer" as const },
    ],
  },
  {
    label: "INTEGRATIONS",
    minRole: "admin",
    items: [
      { icon: Plug, label: "EDR Integrations", href: "/edr-integrations", minRole: "admin" },
    ],
  },
  {
    label: "REPORTING",
    items: [
      { icon: CalendarClock, label: "Scheduled Reports", href: "/scheduled-reports", minRole: "analyst" as const },
      { icon: ClipboardCheck, label: "Compliance",       href: "/compliance",        minRole: "analyst" as const },
    ],
  },
  {
    label: "SYSTEM",
    items: [
      { icon: BellRing,      label: "Notifications",  href: "/notifications" },
      { icon: Smartphone,    label: "Mobile App",     href: "/mobile-app" },
      { icon: BookOpen,      label: "API Docs",       href: "/api-documentation" },
      { icon: LifeBuoy,      label: "Support",        href: "/support" },
      { icon: DownloadCloud, label: "Update Center",  href: "/update-center", minRole: "admin" },
    ],
  },
  {
    /* PLATFORM is admin-only */
    label: "PLATFORM",
    minRole: "admin",
    items: [
      { icon: Building2,    label: "Tenants",         href: "/tenants",              minRole: "admin" },
      { icon: Bot,          label: "AI Models",       href: "/ai-models",            minRole: "admin" },
      { icon: ClipboardList,label: "AI Tasks",        href: "/ai-task-assignments",  minRole: "admin" },
      { icon: Cpu,          label: "AI Harness",      href: "/ai-harness",           minRole: "admin" },
      { icon: Activity,     label: "System Health",   href: "/system-health",        minRole: "admin" },
      { icon: Clock,        label: "Retention",       href: "/retention-settings",   minRole: "admin" },
      { icon: Settings,     label: "Settings",        href: "/integrations",         minRole: "admin" },
      { icon: Users,        label: "Users",           href: "/users",                minRole: "admin" },
      { icon: UserCog,      label: "Roles",           href: "/roles",                minRole: "admin" },
      { icon: Key,          label: "SSO / LDAP",      href: "/sso-config",           minRole: "admin" },
      { icon: KeyRound,     label: "API Keys",        href: "/api-keys",             minRole: "admin" },
      // Not an activation screen — it answers "does anyone hold support access
      // to this deployment right now, and until when", and is where that access
      // is withdrawn. A security-status page has to be findable.
      { icon: BookOpen,     label: "Detection Content", href: "/detection-content",  minRole: "admin" },
      { icon: ShieldCheck,  label: "Support Access",  href: "/license",              minRole: "admin" },
      { icon: Fingerprint,  label: "IP Access Rules", href: "/ip-access-rules",      minRole: "admin" },
      { icon: ScrollText,   label: "Security Audit Logs", href: "/security-audit-logs", minRole: "admin" },
      { icon: Gauge,        label: "SLA Config",      href: "/sla-config",           minRole: "admin" },
      { icon: HardDrive,    label: "Storage Settings", href: "/storage-settings",    minRole: "admin" },
      { icon: DatabaseBackup, label: "Backup",        href: "/backup-dashboard",     minRole: "admin" },
      { icon: Layers,       label: "Cluster Management", href: "/cluster-management", minRole: "admin" },
      { icon: CreditCard,   label: "Billing",         href: "/billing",              minRole: "admin" },
      { icon: Paintbrush,   label: "Branding",        href: "/branding",             minRole: "admin" },
      { icon: Share2,       label: "Data Export",     href: "/data-export",          minRole: "admin" },
    ],
  },
];

/* ─── Role badge colours ────────────────────────────────────── */
const ROLE_CHIP: Record<string, { bg: string; text: string; label: string }> = {
  superadmin:        { bg: "bg-red-500/20",     text: "text-red-400",    label: "SUPER ADMIN" },
  admin:             { bg: "bg-amber-500/15",   text: "text-amber-400",  label: "ADMIN" },
  content_developer: { bg: "bg-violet-500/15",  text: "text-violet-400", label: "CONTENT DEV" },
  analyst:           { bg: "bg-sky-500/15",     text: "text-sky-400",    label: "ANALYST" },
};

/* ─── Branding type ─────────────────────────────────────────── */
interface BrandingConfig {
  logoUrl?: string | null;
  logoLightUrl?: string | null;
  primaryColor?: string | null;
  accentColor?: string | null;
  companyName?: string | null;
  customCss?: string | null;
}

/* ─── Sidebar ───────────────────────────────────────────────── */
interface SidebarProps {
  collapsed: boolean;
  criticalCount: number;
  branding?: BrandingConfig;
}
function Sidebar({ collapsed, criticalCount, branding }: SidebarProps) {
  const [location] = useLocation();
  const { canAccess, role } = useRole();
  const chip = ROLE_CHIP[role] ?? ROLE_CHIP.analyst;

  const visibleSections = NAV_SECTIONS
    .filter((s) => !s.minRole || canAccess(s.minRole))
    .map((s) => ({
      ...s,
      items: s.items.filter((item) => !item.minRole || canAccess(item.minRole)),
    }))
    .filter((s) => s.items.length > 0);

  return (
    <nav
      className={cn(
        "flex flex-col h-full overflow-y-auto overflow-x-hidden",
        "bg-[#080d1c] border-r border-white/[0.06]",
        "transition-all duration-200 ease-in-out",
        collapsed ? "w-14" : "w-56",
      )}
    >
      {/* Logo */}
      <div className={cn(
        "flex items-center h-12 shrink-0 border-b border-white/[0.06]",
        collapsed ? "justify-center px-0" : "px-4 gap-2",
      )}>
        {branding?.logoUrl ? (
          <img
            src={branding.logoUrl}
            alt={branding.companyName ?? "ExSIEM"}
            className={cn("object-contain shrink-0", collapsed ? "h-7 w-7" : "h-8 w-auto max-w-[140px]")}
          />
        ) : (
          <>
            <Shield className="h-5 w-5 text-sky-400 shrink-0" />
            {!collapsed && (
              <div className="min-w-0">
                <span className="text-sm font-bold text-sky-400 tracking-wider">
                  {branding?.companyName ? branding.companyName.toUpperCase() : "EXSIEM"}
                </span>
                <span className="ml-1 text-[10px] font-mono text-slate-500 dark:text-slate-400">v{__APP_VERSION__}</span>
              </div>
            )}
          </>
        )}
      </div>

      {/* Role chip (expanded only) */}
      {!collapsed && (
        <div className="px-3 pt-3 pb-0">
          <div className={cn(
            "flex items-center gap-1.5 rounded px-2 py-1",
            chip.bg,
          )}>
            <Lock className={cn("h-2.5 w-2.5 shrink-0", chip.text)} />
            <span className={cn("text-[9px] font-bold tracking-[0.1em]", chip.text)}>
              {chip.label}
            </span>
          </div>
        </div>
      )}

      {/* Nav sections */}
      <div className="flex-1 py-2 space-y-0.5 overflow-y-auto">
        {visibleSections.map((section) => (
          <div key={section.label}>
            {!collapsed && (
              <p className="px-3 pt-3 pb-1 text-[9px] font-semibold tracking-[0.12em] text-slate-400 uppercase select-none">
                {section.label}
              </p>
            )}
            {collapsed && <div className="my-1 mx-2 border-t border-white/[0.05]" />}
            {section.items.map((item) => {
              const isActive = location === item.href || location.startsWith(item.href + "/");
              const isCriticalBadge = item.badge === "critical";
              return (
                <Link key={`${section.label}-${item.href}`} href={item.href}>
                  <a
                    className={cn(
                      "relative flex items-center gap-2.5 mx-1.5 rounded",
                      "text-xs font-medium transition-colors duration-100",
                      collapsed ? "justify-center h-9 w-9 mx-auto" : "h-8 px-2.5",
                      isActive
                        ? "bg-sky-500/10 text-sky-400"
                        : "text-slate-400 hover:bg-white/[0.04] hover:text-slate-200",
                    )}
                    title={collapsed ? item.label : undefined}
                  >
                    <item.icon className={cn("shrink-0", collapsed ? "h-4 w-4" : "h-3.5 w-3.5")} />
                    {!collapsed && (
                      <span className="flex-1 truncate">{item.label}</span>
                    )}
                    {!collapsed && isCriticalBadge && criticalCount > 0 && (
                      <span className="shrink-0 rounded px-1.5 py-0.5 text-[9px] font-bold bg-red-500/20 text-red-400 font-mono">
                        {criticalCount > 99 ? "99+" : criticalCount}
                      </span>
                    )}
                    {collapsed && isCriticalBadge && criticalCount > 0 && (
                      <span className="absolute -top-0.5 -right-0.5 h-2 w-2 rounded-full bg-red-500" />
                    )}
                  </a>
                </Link>
              );
            })}
          </div>
        ))}
      </div>

      {/* Live EPS indicator (expanded sidebar only) */}
      {!collapsed && (
        <div className="px-2 pb-3 pt-1 shrink-0">
          <LiveEpsWidget compact />
        </div>
      )}
    </nav>
  );
}

/* ─── Top bar ───────────────────────────────────────────────── */
interface TopBarProps {
  collapsed: boolean;
  toggle: () => void;
  isRefreshing: boolean;
  onRefresh: () => void;
}

interface SystemStatus {
  threatScore: number;
  systemStatus: string;
  recentAlerts: number;
}

// Superadmin-only tenant view switcher. Lets a superadmin scope the whole app
// to a specific tenant, to their own tenant ("My tenant" — the default), or to
// an aggregate "All tenants" view. The choice is persisted and sent as a header
// on every request (see queryClient.withTenantHeader + enforceTenantIsolation).
function TenantSwitcher() {
  const [selected, setSelected] = useState<string>(() => getSelectedTenant());
  const { data: tenantsData } = useQuery<Array<{ id: string; name: string }>>({
    queryKey: ["/api/tenants"],
    staleTime: 300_000,
    retry: false,
  });
  // The default query fn can resolve to null (misrouted non-JSON response), and
  // a `= []` destructuring default does NOT apply to null. This component
  // renders OUTSIDE the route ErrorBoundary, so `null.find(...)` here used to
  // unmount the entire app to a white screen.
  const tenants = Array.isArray(tenantsData) ? tenantsData : [];

  const apply = (value: string) => {
    setSelected(value);
    setSelectedTenant(value); // persists + invalidates all queries (refetch under new scope)
  };

  const label =
    selected === "all" ? "All tenants"
    : selected === "" ? "Default tenant"
    : (tenants.find((t) => t.id === selected)?.name ?? `Tenant ${selected.slice(0, 8)}`);

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button
          variant="ghost"
          size="sm"
          className="h-7 gap-1.5 px-2 text-xs text-gray-600 dark:text-slate-300 hover:text-gray-900 dark:hover:text-white max-w-[180px]"
          title="Tenant view (superadmin)"
        >
          <Building2 className="h-3.5 w-3.5 shrink-0" />
          <span className="truncate">{label}</span>
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-56 max-h-80 overflow-y-auto">
        <div className="px-2 py-1.5 text-[11px] font-medium uppercase tracking-wider text-gray-400 dark:text-slate-500">
          Tenant view
        </div>
        <DropdownMenuItem onSelect={(e) => { e.preventDefault(); apply("all"); }}>
          <Globe className="h-3.5 w-3.5 mr-2" />
          <span className="flex-1">All tenants</span>
          {selected === "all" && <Check className="h-3.5 w-3.5" />}
        </DropdownMenuItem>
        <DropdownMenuItem onSelect={(e) => { e.preventDefault(); apply(""); }}>
          <Building2 className="h-3.5 w-3.5 mr-2" />
          <span className="flex-1">Default tenant</span>
          {selected === "" && <Check className="h-3.5 w-3.5" />}
        </DropdownMenuItem>
        {tenants.length > 0 && <DropdownMenuSeparator />}
        {tenants.map((t) => (
          <DropdownMenuItem key={t.id} onSelect={(e) => { e.preventDefault(); apply(t.id); }}>
            <Building2 className="h-3.5 w-3.5 mr-2" />
            <span className="flex-1 truncate">{t.name}</span>
            {selected === t.id && <Check className="h-3.5 w-3.5" />}
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

function TopBar({ collapsed, toggle, isRefreshing, onRefresh }: TopBarProps) {
  const { user } = useAuth();
  const { roleLabel, role } = useRole();
  const { theme, toggleTheme } = useTheme();
  const [location] = useLocation();

  const { data: systemStatus } = useQuery<SystemStatus>({
    queryKey: ["/api/system-status"],
    refetchInterval: 300_000,
    staleTime: 300_000,
    retry: false,
  });

  const score = (systemStatus?.threatScore ?? 0) * 10;
  const threat =
    score > 70 ? { dot: "bg-red-500",   text: "text-red-700 dark:text-red-400",   label: "HIGH RISK" }
    : score > 40 ? { dot: "bg-amber-500", text: "text-amber-700 dark:text-amber-400", label: "ELEVATED" }
    : { dot: "bg-green-500", text: "text-green-700 dark:text-green-400", label: "NOMINAL" };

  const initials = (() => {
    const u = user as { firstName?: string; lastName?: string; email?: string } | undefined;
    if (!u) return null;
    if (u.firstName && u.lastName) return `${u.firstName[0]}${u.lastName[0]}`.toUpperCase();
    if (u.firstName) return u.firstName[0].toUpperCase();
    if (u.email) return u.email[0].toUpperCase();
    return null;
  })();

  const pageLabel = location === "/"
    ? "Operations Center"
    : location.slice(1).replace(/-/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());

  return (
    <header className="flex h-12 shrink-0 items-center gap-3 px-3 bg-white dark:bg-[#070b14] border-b border-gray-200 dark:border-white/[0.07]">
      {/* Sidebar toggle */}
      <Button
        variant="ghost"
        size="icon-sm"
        onClick={toggle}
        aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
        className="text-gray-500 dark:text-slate-500 hover:text-gray-900 dark:hover:text-white shrink-0"
      >
        {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronLeft className="h-4 w-4" />}
      </Button>

      {/* Page label */}
      <span className="text-sm font-semibold text-gray-700 dark:text-slate-300 tracking-wide truncate">
        {pageLabel}
      </span>

      {/* Global search */}
      <Link href="/exql">
        <a className={cn(
          "hidden md:flex items-center gap-2 px-3 h-7 rounded",
          "border border-gray-200 dark:border-white/10 bg-gray-100 dark:bg-white/[0.04]",
          "text-gray-500 dark:text-slate-400 text-xs cursor-pointer",
          "hover:border-gray-300 dark:hover:border-white/20 hover:bg-gray-200 dark:hover:bg-white/[0.07]",
          "transition-colors select-none ml-2 w-56",
        )}>
          <Search className="h-3 w-3 shrink-0" />
          <span>Search offenses, alerts, IPs…</span>
        </a>
      </Link>

      <div className="ml-auto flex items-center gap-3">
        {/* Tenant view switcher (superadmin only) */}
        {role === "superadmin" && <TenantSwitcher />}

        {/* Threat level */}
        <div className="flex items-center gap-1.5">
          <span className={cn("h-1.5 w-1.5 rounded-full shrink-0", threat.dot)} />
          <span className={cn("text-[10px] font-semibold uppercase tracking-wider hidden sm:block", threat.text)}>
            {threat.label}
          </span>
        </div>

        {/* Refresh */}
        <Button
          variant="ghost"
          size="icon-sm"
          onClick={onRefresh}
          aria-label="Refresh all data"
          className="text-gray-400 dark:text-slate-400 hover:text-gray-900 dark:hover:text-white"
        >
          <RefreshCw className={cn("h-3.5 w-3.5", isRefreshing && "animate-spin")} />
        </Button>

        {/* Alert count */}
        {(systemStatus?.recentAlerts ?? 0) > 0 && (
          <Link
            href="/siem-alerts"
            className="relative flex items-center"
            aria-label={`SIEM alerts — ${systemStatus?.recentAlerts ?? 0} recent`}
          >
            <Bell className="h-4 w-4 text-gray-400 dark:text-slate-400 hover:text-gray-900 dark:hover:text-white transition-colors" />
            <span className="absolute -top-1 -right-1 h-2 w-2 rounded-full bg-amber-500" />
          </Link>
        )}

        {/* User avatar + dropdown with logout */}
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <button
              className={cn(
                "h-7 w-7 rounded-full shrink-0",
                "bg-sky-500/20 dark:bg-sky-500/20 border border-sky-500/30",
                "text-sky-700 dark:text-sky-400 text-[10px] font-bold",
                "flex items-center justify-center cursor-pointer",
                "outline-none focus-visible:ring-2 focus-visible:ring-sky-500",
              )}
              title={`${(user as { email?: string } | undefined)?.email ?? "Profile"} · ${roleLabel}`}
              aria-label="User menu"
            >
              {initials ?? <User className="h-3.5 w-3.5" />}
            </button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-52">
            <div className="px-2 py-1.5">
              <p className="text-xs font-medium text-gray-900 dark:text-gray-100 truncate">
                {(user as { email?: string } | undefined)?.email ?? "User"}
              </p>
              <p className="text-xs text-gray-500 dark:text-gray-400 capitalize">{roleLabel}</p>
            </div>
            <DropdownMenuSeparator />
            <DropdownMenuItem asChild>
              <Link href="/mfa-setup">
                <a className="flex items-center gap-2 cursor-pointer w-full">
                  <Shield className="h-3.5 w-3.5" />
                  Two-Factor Auth
                </a>
              </Link>
            </DropdownMenuItem>
            <DropdownMenuItem asChild>
              <Link href="/integrations">
                <a className="flex items-center gap-2 cursor-pointer w-full">
                  <Settings className="h-3.5 w-3.5" />
                  Settings
                </a>
              </Link>
            </DropdownMenuItem>
            <DropdownMenuItem
              className="flex items-center gap-2 cursor-pointer"
              onSelect={(e) => { e.preventDefault(); toggleTheme(); }}
              data-testid="theme-toggle-item"
            >
              {theme === "dark" ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
              {theme === "dark" ? "Light mode" : "Dark mode"}
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem
              className="text-red-600 dark:text-red-400 focus:text-red-700 dark:focus:text-red-300 cursor-pointer"
              onClick={async () => {
                await fetch("/api/auth/logout", { method: "POST" }).catch(() => {});
                window.location.href = "/";
              }}
            >
              <LogOut className="h-3.5 w-3.5 mr-2" />
              Log out
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
    </header>
  );
}

/* ─── AppShell ──────────────────────────────────────────────── */
export default function AppShell({ children }: { children: React.ReactNode }) {
  const [collapsed, setCollapsed] = useState<boolean>(() => {
    try { return localStorage.getItem("sidebar-collapsed") === "true"; } catch { return false; }
  });
  const [isRefreshing, setIsRefreshing] = useState(false);
  const queryClient = useQueryClient();

  const { data: branding } = useQuery<BrandingConfig>({
    queryKey: ["/api/branding"],
    staleTime: 10 * 60 * 1000,
    retry: false,
  });

  useEffect(() => {
    if (!branding) return;
    const root = document.documentElement;
    if (branding.primaryColor) {
      root.style.setProperty("--brand-primary", branding.primaryColor);
    }
    if (branding.accentColor) {
      root.style.setProperty("--brand-accent", branding.accentColor);
    }
    const existingStyle = document.getElementById("tenant-custom-css");
    if (branding.customCss) {
      const style = existingStyle ?? document.createElement("style");
      style.id = "tenant-custom-css";
      style.textContent = branding.customCss;
      if (!existingStyle) document.head.appendChild(style);
    } else if (existingStyle) {
      existingStyle.remove();
    }
  }, [branding]);

  // Sidebar critical badge — read the server-computed count, NOT the full offense
  // list. Fetching up to 500 offenses on every page just to count criticals was
  // wasteful app-wide AND wrong (the client tally over the capped page
  // under-reported on busy tenants). `/api/offenses/counts` aggregates in SQL.
  const { data: offenseCounts } = useQuery<{ activeCritical?: number }>({
    queryKey: ["/api/offenses/counts"],
    staleTime: 60_000,
    retry: false,
  });

  const criticalCount = offenseCounts?.activeCritical ?? 0;

  const toggle = () => {
    setCollapsed((prev) => {
      const next = !prev;
      try { localStorage.setItem("sidebar-collapsed", String(next)); } catch {}
      return next;
    });
  };

  const handleRefresh = () => {
    setIsRefreshing(true);
    queryClient.invalidateQueries();
    setTimeout(() => setIsRefreshing(false), 800);
  };

  return (
    <ShellContext.Provider value={{ collapsed, toggle }}>
      <div className="flex h-screen w-full overflow-hidden bg-gray-50 dark:bg-[#070b14]">
        <Sidebar collapsed={collapsed} criticalCount={criticalCount} branding={branding} />
        <div className="flex flex-col flex-1 min-w-0">
          <TopBar
            collapsed={collapsed}
            toggle={toggle}
            isRefreshing={isRefreshing}
            onRefresh={handleRefresh}
          />
          <main className="flex-1 overflow-y-auto bg-gray-50 dark:bg-[#070b14]">
            {children}
          </main>
        </div>
      </div>
    </ShellContext.Provider>
  );
}

"use client";

import { createContext, useContext, useState, useEffect, lazy, Suspense } from "react";
import { Link, useLocation } from "wouter";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { cn } from "@/lib/utils";
import {
  Shield, Globe, Settings, ChevronLeft, ChevronRight, ChevronDown,
  RefreshCw, User, Lock, Building2, LogOut, Moon, Sun, Check, Clock, AlertTriangle, X,
} from "lucide-react";
import { useAuth } from "@/hooks/useAuth";
import { useRole } from "@/hooks/useRole";
import { NAV_SECTIONS, effectiveMinRole, titleCaseRoute, defaultCollapsedSections, navHomeFor } from "@/lib/navigation";
import { documentTitleFor } from "@/lib/documentTitle";
import { ReadinessStrip } from "@/components/ReadinessCard";
import { GlobalSearch } from "@/components/GlobalSearch";
import { InboxBell } from "@/components/InboxBell";
import { useTheme } from "@/contexts/ThemeContext";
import { useClockPreference } from "@/hooks/useClockPreference";
import { zoneLabel } from "@/lib/clock";
import { Button } from "@/components/ui/button";
import { defaultSidebarCollapsed, isPhoneWidth, sidebarPresentation, PHONE_MAX_WIDTH_QUERY } from "@/lib/phoneShell";
import PoweredByExsiem from "@/components/PoweredByExsiem";
import { useTenantBranding } from "@/hooks/useTenantBranding";
// Lazy: LiveEpsWidget pulls recharts + framer-motion (~560K of JS) that the
// pre-auth login card never uses; statically importing it put both in the
// entry chunk of every cold load.
const LiveEpsWidget = lazy(() => import("@/components/LiveEpsWidget").then((m) => ({ default: m.LiveEpsWidget })));
import { getSelectedTenant, setSelectedTenant, clearSelectedTenant } from "@/lib/queryClient";
import { TenantScopeToggle } from "@/components/TenantScopeControls";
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


/* ─── Role badge colours ────────────────────────────────────── */
const ROLE_CHIP: Record<string, { bg: string; text: string; label: string }> = {
  superadmin:        { bg: "bg-red-500/20",     text: "text-red-400",    label: "SUPER ADMIN" },
  admin:             { bg: "bg-amber-500/15",   text: "text-amber-400",  label: "ADMIN" },
  content_developer: { bg: "bg-violet-500/15",  text: "text-violet-400", label: "CONTENT DEV" },
  analyst:           { bg: "bg-sky-500/15",     text: "text-sky-400",    label: "ANALYST" },
  viewer:            { bg: "bg-zinc-500/15",    text: "text-zinc-400",   label: "VIEWER" },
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
  // Unknown roles fall back to the LEAST privileged label, not "ANALYST".
  const chip = ROLE_CHIP[role] ?? ROLE_CHIP.viewer;

  // Each section header is a collapse/expand toggle, persisted per browser so
  // the menu stays the shape its owner folded it into. Only meaningful while
  // the sidebar is expanded — the icon rail has no headers to fold.
  //
  // With NOTHING stored — a first visit, a fresh browser — the shape comes
  // from defaultCollapsedSections(role): an analyst opens on their queue and
  // their search tools with everyone else's sections folded, not on a 48-item
  // taxonomy. The moment they toggle anything the stored shape takes over for
  // good; the default is never re-applied on top of a preference.
  const [collapsedSections, setCollapsedSections] = useState<Record<string, boolean>>(() => {
    try {
      const stored = localStorage.getItem("sidebar-collapsed-sections");
      if (stored === null) return defaultCollapsedSections(role);
      return JSON.parse(stored) ?? {};
    } catch { return defaultCollapsedSections(role); }
  });
  const toggleSection = (label: string) => {
    setCollapsedSections((prev) => {
      const next = { ...prev, [label]: !prev[label] };
      try { localStorage.setItem("sidebar-collapsed-sections", JSON.stringify(next)); } catch {}
      return next;
    });
  };

  // Sidebar items are gated on the role that can actually OPEN the page — the
  // strictest of the section gate, the item's own gate and the page's RoleGuard
  // — not on the item gate alone. Ten items (Observability, Agents, Data Fields,
  // Notifications, Correlation Rules, Detection Rules, …) carried no item gate
  // while their pages require admin or content_developer, so an analyst was
  // shown a link whose only possible outcome was "Access Restricted". Same
  // reasoning as the Fleet item in the catalogue: navigation should not
  // advertise a page that cannot work for the person reading it.
  //
  // Viewer is deliberately exempt. It is the default role for a JIT/SSO-
  // provisioned user (OIDC_DEFAULT_ROLE, server/auth.ts) and almost every page
  // requires analyst, so filtering by page guard would hand a brand-new user a
  // near-empty sidebar and no explanation. Access Restricted at least names the
  // role they need and the role they have. Their nav is unchanged until an admin
  // elevates them — the fix for a viewer is a role, not a shorter menu.
  //
  // `hidden` items live in the catalogue for global search only (profile pages,
  // the onboarding wizard, the home route) — they were never sidebar entries.
  const gateOnPageGuard = role !== "viewer";
  const visibleSections = NAV_SECTIONS
    .filter((s) => !s.minRole || canAccess(s.minRole))
    .map((s) => ({
      ...s,
      items: s.items.filter((item) => {
        if (item.hidden) return false;
        const gate = gateOnPageGuard ? effectiveMinRole(item, s) : item.minRole;
        return !gate || canAccess(gate);
      }),
    }))
    .filter((s) => s.items.length > 0);

  return (
    <nav
      className={cn(
        "flex flex-col h-full overflow-y-auto overflow-x-hidden",
        "bg-sidebar border-r border-sidebar-border",
        "transition-all duration-200 ease-in-out",
        collapsed ? "w-14" : "w-56",
      )}
    >
      {/* Logo */}
      <div className={cn(
        "flex items-center h-12 shrink-0 border-b border-sidebar-border",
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
        {/* Setup progress: one strip until every required readiness check is
          verified by measurement (ADM-10). Hidden when collapsed. */}
        {!collapsed && <div className="px-2 pb-2"><ReadinessStrip /></div>}
        {visibleSections.map((section) => {
          const sectionFolded = !collapsed && !!collapsedSections[section.label];
          const containsActive = section.items.some(
            (i) => navHomeFor(location) === i.href || location.startsWith(i.href + "/"),
          );
          return (
          <div key={section.label}>
            {!collapsed && (
              <button
                type="button"
                onClick={() => toggleSection(section.label)}
                aria-expanded={!sectionFolded}
                className={cn(
                  "w-full flex items-center gap-1 px-3 pt-3 pb-1",
                  "text-[9px] font-semibold tracking-[0.12em] uppercase select-none",
                  "transition-colors duration-100 hover:text-slate-200",
                  // A folded section still betrays where you are.
                  sectionFolded && containsActive ? "text-sky-400" : "text-slate-400",
                )}
              >
                <ChevronDown className={cn(
                  "h-2.5 w-2.5 shrink-0 transition-transform duration-100",
                  sectionFolded && "-rotate-90",
                )} />
                <span className="truncate">{section.label}</span>
              </button>
            )}
            {collapsed && <div className="my-1 mx-2 border-t border-sidebar-border" />}
            {!sectionFolded && section.items.map((item) => {
              const isActive = navHomeFor(location) === item.href || location.startsWith(item.href + "/");
              const isCriticalBadge = item.badge === "critical";
              const showBadge = isCriticalBadge && criticalCount > 0;
              const badgeTitle = `${criticalCount} critical active offense${criticalCount === 1 ? "" : "s"} — open the critical queue`;
              return (
                <div key={`${section.label}-${item.href}`} className={cn("relative", collapsed && "w-9 mx-auto")}>
                  <Link href={item.href}>
                    <a
                      className={cn(
                        "relative flex items-center gap-2.5 mx-1.5 rounded",
                        "text-xs font-medium transition-colors duration-100",
                        collapsed ? "justify-center h-9 w-9 mx-auto" : "h-8 px-2.5",
                        !collapsed && showBadge && "pr-10",
                        isActive
                          ? "bg-sky-500/10 text-sky-400"
                          : "text-slate-400 hover:bg-sidebar-accent hover:text-slate-200",
                      )}
                      title={collapsed ? item.label : undefined}
                    >
                      <item.icon className={cn("shrink-0", collapsed ? "h-4 w-4" : "h-3.5 w-3.5")} />
                      {!collapsed && (
                        <span className="flex-1 truncate">{item.label}</span>
                      )}
                    </a>
                  </Link>
                  {/* The badge is its own link — the critical queue, not the
                      page the row opens — placed beside the row rather than
                      nested in it (an anchor inside an anchor is not HTML). */}
                  {showBadge && (
                    <Link href={offenseQueueHref("critical")}>
                      <a
                        className={cn(
                          "absolute",
                          collapsed
                            ? "-top-0.5 -right-0.5 h-2 w-2 rounded-full bg-red-500"
                            : "right-3 top-1/2 -translate-y-1/2 rounded px-1.5 py-0.5 text-[9px] font-bold bg-red-500/20 text-red-400 font-mono hover:bg-red-500/40",
                        )}
                        title={badgeTitle}
                        aria-label={badgeTitle}
                        data-testid="sidebar-critical-badge"
                      >
                        {!collapsed && (criticalCount > 99 ? "99+" : criticalCount)}
                      </a>
                    </Link>
                  )}
                </div>
              );
            })}
          </div>
          );
        })}
      </div>

      {/* Live EPS indicator (expanded sidebar only) */}
      {!collapsed && (
        <div className="px-2 pb-3 pt-1 shrink-0">
          <Suspense fallback={null}><LiveEpsWidget compact /></Suspense>
        </div>
      )}

      {/* "Powered by ExSIEM" — always, outside every condition: branded or not,
          any role, rail or expanded. A tenant's logo and name above are
          co-branding; this is the mark they sit beside. Tenant CSS that hides
          or covers it is removed (useTenantBranding → lib/attributionGuard). */}
      <PoweredByExsiem collapsed={collapsed} surface="dark" />
    </nav>
  );
}

/**
 * At phone width with the sidebar collapsed the sidebar is not rendered at all
 * (EXSIEM-110-R05: it must not take layout width), and with it went the two
 * things its header and foot carry: the tenant's logo and the "Powered by
 * ExSIEM" mark — which must be on every page, sidebar expanded or collapsed
 * (components/PoweredByExsiem). This is the same pair, in the top bar, as a
 * <nav> like the sidebar it stands in for, so the attribution guard and the
 * tenant CSS it judges see the same structure in every presentation.
 *
 * It clips its overflow, as the sidebar <nav> does (overflow-x-hidden). Without
 * that, tenant CSS that squeezes every nav to nothing (`nav { width: 0 }`) left
 * this pair spilling out of a zero-width box, the mark slid 28 px left, and the
 * squeezed page title beside it painted over the mark's edge: changed, and not
 * catchable, because nothing clipped it. Clipped, the same CSS hides the mark
 * outright, the guard sees an ancestor clipping it, and the CSS is removed, as
 * it is at desktop width.
 */
function PhoneBrand({ branding }: { branding?: BrandingConfig }) {
  return (
    <nav aria-label="Brand" data-testid="phone-brand" className="flex items-center gap-2 shrink-0 overflow-hidden">
      {branding?.logoUrl ? (
        <img src={branding.logoUrl} alt={branding.companyName ?? "ExSIEM"} className="h-7 w-7 object-contain shrink-0" />
      ) : (
        <Shield className="h-5 w-5 text-sky-400 shrink-0" />
      )}
      <PoweredByExsiem collapsed surface="dark" />
    </nav>
  );
}

/* ─── Top bar ───────────────────────────────────────────────── */
interface TopBarProps {
  collapsed: boolean;
  toggle: () => void;
  isRefreshing: boolean;
  onRefresh: () => void;
  /** What stands in for the sidebar's header and foot when it is not on screen (phone width, collapsed). */
  brand?: React.ReactNode;
}

interface SystemStatus {
  threatScore: number;
  systemStatus: string;
  /** Active offenses (open / new / investigating) — what the bell counts. */
  recentAlerts: number;
  /** The most severe ACTIVE offense; the light reads this, not an average. */
  topActiveSeverity?: "critical" | "high" | "medium" | "low" | null;
  riskLevel?: "high" | "elevated" | "nominal";
}

/**
 * Where the top-bar risk light and the sidebar badge send a click: the offense
 * queue narrowed to the severity that lit them. The queue's URL state
 * (OFFENSE_QUEUE_SPEC) takes one `severity`; its bare path is every active
 * status, so no `status` key is needed to mean "the active queue".
 */
export function offenseQueueHref(severity?: string | null): string {
  return severity === "critical" || severity === "high" ? `/offenses?severity=${severity}` : "/offenses";
}

// Superadmin-only tenant view switcher. Lets a superadmin scope the whole app
// to a specific tenant, to their own tenant ("My tenant" — the default), or to
// an aggregate "All tenants" view. The choice is persisted and sent as a header
// on every request (see queryClient.withTenantHeader + enforceTenantIsolation).
// MSSP tenant switcher — for non-superadmins who can work in other tenants:
// every tenant BELOW their home tenant in the tenant hierarchy (shown with the
// path to it), plus any tenant their account holds a grant for. Same header
// channel as the superadmin switcher; the isolation middleware decides every
// request server-side (hierarchy links, then grants), so this control is
// convenience, not authority. It never lists the home tenant's parent or a
// sibling — the server does not send them. Renders nothing for an account with
// neither descendants nor grants.
const SWITCHER_FILTER_AT = 12;
function GrantedTenantSwitcher() {
  const [selected, setSelected] = useState<string>(() => getSelectedTenant());
  const [filter, setFilter] = useState("");
  const { data } = useQuery<{ homeTenantId: string; grants: Array<{ tenantId: string; tenantName: string }> }>({
    queryKey: ["/api/users/me/tenant-grants"],
    staleTime: 300_000,
    retry: false,
  });
  const { data: tree } = useQuery<{
    homeTenantName: string | null;
    descendants: Array<{ tenantId: string; tenantName: string; depth: number; path: string[]; access: "manage" | "triage" }>;
  }>({
    queryKey: ["/api/tenant-hierarchy/switchable"],
    staleTime: 300_000,
    retry: false,
  });
  const descendants = Array.isArray(tree?.descendants) ? tree.descendants : [];
  const below = new Set(descendants.map((d) => d.tenantId));
  // A tenant reachable both ways is listed once, under the hierarchy.
  const grants = (data?.grants ?? []).filter((g) => !below.has(g.tenantId));
  if (grants.length === 0 && descendants.length === 0) return null;

  const apply = (value: string) => {
    setSelected(value);
    setSelectedTenant(value); // persists + invalidates all queries (refetch under new scope)
  };
  const homeLabel = tree?.homeTenantName ? `${tree.homeTenantName} (my tenant)` : "My tenant";
  const label = selected === ""
    ? (tree?.homeTenantName ?? "My tenant")
    : (descendants.find((d) => d.tenantId === selected)?.tenantName
      ?? grants.find((g) => g.tenantId === selected)?.tenantName ?? "My tenant");
  const q = filter.trim().toLowerCase();
  const shownDescendants = q ? descendants.filter((d) => d.path.join(" ").toLowerCase().includes(q)) : descendants;
  const shownGrants = q ? grants.filter((g) => g.tenantName.toLowerCase().includes(q)) : grants;

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button
          variant="ghost"
          size="sm"
          className="h-7 gap-1.5 px-2 text-xs text-muted-foreground hover:text-foreground max-w-[180px]"
          title="Tenant view"
          data-testid="granted-tenant-switcher"
        >
          <Building2 className="h-3.5 w-3.5 shrink-0" />
          <span className="truncate">{label}</span>
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-72 max-h-96 overflow-y-auto">
        <div className="px-2 py-1.5 text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
          Tenant view
        </div>
        {descendants.length + grants.length > SWITCHER_FILTER_AT && (
          <div className="px-2 pb-1.5">
            <input
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              // The menu's type-ahead would otherwise take every keystroke.
              onKeyDown={(e) => e.stopPropagation()}
              placeholder="Find a tenant…"
              aria-label="Find a tenant"
              className="h-7 w-full rounded border border-border bg-background px-2 text-xs"
              data-testid="tenant-switcher-filter"
            />
          </div>
        )}
        <DropdownMenuItem onSelect={(e) => { e.preventDefault(); apply(""); }}>
          <Building2 className="h-3.5 w-3.5 mr-2" />
          <span className="flex-1 truncate">{homeLabel}</span>
          {selected === "" && <Check className="h-3.5 w-3.5" />}
        </DropdownMenuItem>
        {shownDescendants.map((d) => (
          <DropdownMenuItem key={d.tenantId} onSelect={(e) => { e.preventDefault(); apply(d.tenantId); }}
            data-testid={`tenant-switcher-descendant-${d.tenantId}`}>
            <span style={{ paddingLeft: `${Math.min(d.depth, 6) * 10}px` }} className="flex min-w-0 flex-1 flex-col">
              <span className="truncate">{d.tenantName}{d.access === "triage" ? " · triage" : ""}</span>
              {d.path.length > 1 && <span className="truncate text-[10px] text-muted-foreground">{d.path.join(" › ")}</span>}
            </span>
            {selected === d.tenantId && <Check className="h-3.5 w-3.5" />}
          </DropdownMenuItem>
        ))}
        {shownGrants.length > 0 && <DropdownMenuSeparator />}
        {shownGrants.length > 0 && (
          <div className="px-2 py-1 text-[10px] font-medium uppercase tracking-wider text-muted-foreground">Granted</div>
        )}
        {shownGrants.map((g) => (
          <DropdownMenuItem key={g.tenantId} onSelect={(e) => { e.preventDefault(); apply(g.tenantId); }}>
            <Building2 className="h-3.5 w-3.5 mr-2" />
            <span className="flex-1 truncate">{g.tenantName}</span>
            {selected === g.tenantId && <Check className="h-3.5 w-3.5" />}
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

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
          className="h-7 gap-1.5 px-2 text-xs text-muted-foreground hover:text-foreground max-w-[180px]"
          title="Tenant view (superadmin)"
        >
          <Building2 className="h-3.5 w-3.5 shrink-0" />
          <span className="truncate">{label}</span>
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-56 max-h-80 overflow-y-auto">
        <div className="px-2 py-1.5 text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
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

function TopBar({ collapsed, toggle, isRefreshing, onRefresh, brand }: TopBarProps) {
  const { data: shape } = useQuery<{ shape: "single_org" | "mssp" | "unset"; tenantCount: number }>({
    queryKey: ["/api/deployment-shape"], staleTime: 5 * 60_000,
  });
  const { user } = useAuth();
  const { roleLabel, role } = useRole();
  const { theme, toggleTheme } = useTheme();
  const { clock, setClock } = useClockPreference();
  const [location] = useLocation();

  const { data: systemStatus } = useQuery<SystemStatus>({
    queryKey: ["/api/system-status"],
    refetchInterval: 300_000,
    staleTime: 300_000,
    retry: false,
  });

  // The light is the MOST SEVERE active offense, read off the server's
  // `riskLevel`. It used to scale an AVERAGE severity weight (×10, >70 high,
  // >40 elevated), so one critical among twenty lows read NOMINAL and every
  // low offense that arrived lowered the light.
  const topSeverity = systemStatus?.topActiveSeverity ?? null;
  const riskLevel = systemStatus?.riskLevel ?? "nominal";
  const threat =
    riskLevel === "high" ? { dot: "bg-red-500",   text: "text-red-700 dark:text-red-400",   label: "HIGH RISK" }
    : riskLevel === "elevated" ? { dot: "bg-amber-500", text: "text-amber-700 dark:text-amber-400", label: "ELEVATED" }
    : { dot: "bg-green-500", text: "text-green-700 dark:text-green-400", label: "NOMINAL" };
  const threatTitle =
    topSeverity === "critical" ? "A critical offense is active — open the critical queue"
    : topSeverity === "high" ? "A high offense is active — open the high queue"
    : topSeverity ? `Highest active offense severity: ${topSeverity}`
    : "No active offenses";

  const initials = (() => {
    const u = user as { firstName?: string; lastName?: string; email?: string } | undefined;
    if (!u) return null;
    if (u.firstName && u.lastName) return `${u.firstName[0]}${u.lastName[0]}`.toUpperCase();
    if (u.firstName) return u.firstName[0].toUpperCase();
    if (u.email) return u.email[0].toUpperCase();
    return null;
  })();

  // Capitalising the first letter of every word turned the console's own
  // acronyms into words — "Ai Task Assignments", "Exql", "Ueba", "Soar
  // Playbooks", "Siem Alerts", "Mitre Coverage" — on 21 routes, each one
  // directly above a page header that spelled the same name correctly.
  const pageLabel = titleCaseRoute(location);

  // The browser tab follows the route — "Cases · 9f3c1a2b · ExSIEM" — from
  // the same title helper as the header above, so the two cannot disagree.
  // Nothing in the client ever set document.title before: every tab, history
  // entry and bookmark read index.html's one static title.
  useEffect(() => {
    document.title = documentTitleFor(location);
  }, [location]);

  return (
    <header className="flex h-12 shrink-0 items-center gap-3 px-3 bg-background border-b border-border">
      {/* Sidebar toggle */}
      <Button
        variant="ghost"
        size="icon-sm"
        onClick={toggle}
        aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
        className="text-muted-foreground hover:text-foreground shrink-0"
      >
        {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronLeft className="h-4 w-4" />}
      </Button>

      {brand}

      {/* Page label */}
      <span className="text-sm font-semibold text-foreground/80 tracking-wide truncate">
        {pageLabel}
      </span>

      {/* Global search — opens the ⌘K palette over every page in the app */}
      <GlobalSearch />

      <div className="ml-auto flex items-center gap-3">
        {/* Tenant view switcher (superadmin only) */}
        {/* A single-organisation install with one tenant has nothing to switch
            between; the MSSP control is noise there (ADM-07). */}
        {!(shape?.shape === "single_org" && (shape?.tenantCount ?? 1) <= 1) && (
          <>
            {role === "superadmin" ? <TenantSwitcher /> : <GrantedTenantSwitcher />}
            {/* "This tenant" / "This tenant + N aggregated" — only where something
                aggregates to the tenant being read (tenant hierarchy, phase 3). */}
            <TenantScopeToggle />
          </>
        )}

        {/* Threat level — a link into the queue that lit it */}
        <Link
          href={offenseQueueHref(topSeverity)}
          className="flex items-center gap-1.5 rounded px-1 hover:bg-muted/60"
          title={threatTitle}
          aria-label={`${threat.label} — ${threatTitle}`}
          data-testid="risk-light"
        >
          <span className={cn("h-1.5 w-1.5 rounded-full shrink-0", threat.dot)} />
          <span className={cn("text-[10px] font-semibold uppercase tracking-wider hidden sm:block", threat.text)}>
            {threat.label}
          </span>
        </Link>

        {/* Refresh */}
        <Button
          variant="ghost"
          size="icon-sm"
          onClick={onRefresh}
          aria-label="Refresh all data"
          className="text-muted-foreground hover:text-foreground"
        >
          <RefreshCw className={cn("h-3.5 w-3.5", isRefreshing && "animate-spin")} />
        </Button>

        {/* The bell is the caller's personal inbox (InboxBell): unread count,
            the latest notifications with their links, mark-read, mark-all.
            `recentAlerts` — the server's count of OFFENSES still in the queue
            (open / new / investigating) — is what the bell alone used to show;
            it is the menu's last row now, and the amber dot when nothing is
            unread, so the tenant-wide signal is kept beside the personal one. */}
        <InboxBell activeOffenses={systemStatus?.recentAlerts ?? 0} offenseQueueHref={offenseQueueHref(null)} />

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
              <p className="text-xs font-medium text-foreground truncate">
                {(user as { email?: string } | undefined)?.email ?? "User"}
              </p>
              <p className="text-xs text-muted-foreground capitalize">{roleLabel}</p>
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
            {/* The clock preference: every timestamp in the UI is rendered in this
                zone and hour cycle, with the zone named on the value. Per browser
                (localStorage), applied to every open page at once. */}
            <DropdownMenuItem
              className="flex items-center gap-2 cursor-pointer"
              onSelect={(e) => { e.preventDefault(); setClock({ zone: clock.zone === "utc" ? "local" : "utc" }); }}
              title={`Timestamps are shown in ${clock.zone === "utc" ? "UTC" : `your browser's zone (${zoneLabel(undefined, clock)})`} — select to switch`}
              data-testid="clock-zone-item"
            >
              <Clock className="h-3.5 w-3.5" />
              {clock.zone === "utc" ? `Show times in local (${zoneLabel(undefined, { zone: "local", hour12: clock.hour12 })})` : "Show times in UTC"}
            </DropdownMenuItem>
            <DropdownMenuItem
              className="flex items-center gap-2 cursor-pointer"
              onSelect={(e) => { e.preventDefault(); setClock({ hour12: !clock.hour12 }); }}
              title={`Timestamps use the ${clock.hour12 ? "12-hour" : "24-hour"} clock — select to switch`}
              data-testid="clock-hour-cycle-item"
            >
              <Clock className="h-3.5 w-3.5" />
              {clock.hour12 ? "Use 24-hour clock" : "Use 12-hour clock"}
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem
              className="text-red-600 dark:text-red-400 focus:text-red-700 dark:focus:text-red-300 cursor-pointer"
              onClick={async () => {
                await fetch("/api/auth/logout", { method: "POST" }).catch(() => {});
                clearSelectedTenant();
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
  // Never toggled on this device: collapsed to the icon rail at phone width,
  // so a page opened from the phone app's tabs gets the screen instead of a
  // 224-pixel sidebar (client/src/lib/phoneShell.ts).
  const [collapsed, setCollapsed] = useState<boolean>(() => {
    let stored: string | null;
    try { stored = localStorage.getItem("sidebar-collapsed"); } catch { stored = null; }
    return defaultSidebarCollapsed(stored, isPhoneWidth());
  });
  const [isRefreshing, setIsRefreshing] = useState(false);
  const queryClient = useQueryClient();
  // R05: follow the viewport, not just the first render. Entering phone width
  // collapses the sidebar (not persisted); leaving it restores the stored choice.
  const [narrow, setNarrow] = useState<boolean>(() => isPhoneWidth());
  useEffect(() => {
    if (typeof window === "undefined" || !window.matchMedia) return;
    const mq = window.matchMedia(PHONE_MAX_WIDTH_QUERY);
    const onChange = () => {
      setNarrow(mq.matches);
      let stored: string | null;
      try { stored = localStorage.getItem("sidebar-collapsed"); } catch { stored = null; }
      setCollapsed(mq.matches ? true : defaultSidebarCollapsed(stored, false));
    };
    mq.addEventListener?.("change", onChange);
    return () => mq.removeEventListener?.("change", onChange);
  }, []);
  const presentation = sidebarPresentation(narrow, collapsed);

  const { data: branding } = useQuery<BrandingConfig>({
    queryKey: ["/api/branding"],
    staleTime: 10 * 60 * 1000,
    retry: false,
  });

  // Colours and custom CSS, applied while the shell is mounted and removed when
  // it unmounts (the <style> used to outlive the shell and style the sign-in
  // page); custom CSS that hides the "Powered by ExSIEM" mark is not applied.
  const { theme } = useTheme();
  const [location] = useLocation();
  const { isAdmin } = useRole();
  const cssRejection = useTenantBranding(branding, { location, collapsed, theme });
  const [dismissedCss, setDismissedCss] = useState<string | null>(null);

  // Sidebar critical badge — read the server-computed count, NOT the full offense
  // list. Fetching up to 500 offenses on every page just to count criticals was
  // wasteful app-wide AND wrong (the client tally over the capped page
  // under-reported on busy tenants). `/api/offenses/counts` aggregates in SQL.
  //
  // It is the CRITICAL badge (navigation.ts: `badge: "critical"`, rendered red),
  // so it counts critical active offenses — `activeBySeverity.critical`, not
  // `activeCritical`, which folds high in — and its click opens the queue
  // narrowed to exactly that. The shell's default is refetchOnWindowFocus:false
  // with no interval, so without the interval below the number was whatever it
  // read when the tab was opened, for the whole shift.
  const { data: offenseCounts } = useQuery<{ activeCritical?: number; activeBySeverity?: { critical?: number } }>({
    queryKey: ["/api/offenses/counts"],
    staleTime: 60_000,
    refetchInterval: 60_000,
    retry: false,
  });

  const criticalCount = offenseCounts?.activeBySeverity?.critical ?? 0;

  const toggle = () => {
    setCollapsed((prev) => {
      const next = !prev;
      // Opening the phone-width overlay is not a desktop preference.
      if (!narrow) { try { localStorage.setItem("sidebar-collapsed", String(next)); } catch {} }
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
      <div className="flex h-screen w-full overflow-hidden bg-background">
        {(presentation === "full" || presentation === "rail") && <Sidebar collapsed={collapsed} criticalCount={criticalCount} branding={branding} />}
        {presentation === "overlay" && (
          <div className="fixed inset-0 z-40 flex" data-testid="sidebar-overlay">
            <Sidebar collapsed={false} criticalCount={criticalCount} branding={branding} />
            <button type="button" aria-label="Close navigation" className="flex-1 bg-black/40" onClick={toggle} />
          </div>
        )}
        <div className="flex flex-col flex-1 min-w-0">
          <TopBar
            collapsed={collapsed}
            toggle={toggle}
            isRefreshing={isRefreshing}
            onRefresh={handleRefresh}
            brand={presentation === "hidden" ? <PhoneBrand branding={branding} /> : undefined}
          />
          {/* Why the tenant's custom CSS is not in effect — for the people who
              can change it. Everyone else gets the shell without it. */}
          {cssRejection && isAdmin && dismissedCss !== cssRejection.css && (
            <div
              role="alert"
              data-testid="tenant-css-rejected"
              className="flex items-start gap-2 shrink-0 border-b border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-300"
            >
              <AlertTriangle className="h-3.5 w-3.5 shrink-0 mt-0.5" />
              <p className="flex-1">
                {cssRejection.sentence} Your logo, name and colours are still applied.{" "}
                <Link href="/branding"><a className="font-medium underline">Edit branding</a></Link>
              </p>
              <button
                type="button"
                aria-label="Dismiss"
                onClick={() => setDismissedCss(cssRejection.css)}
                className="shrink-0 rounded p-0.5 hover:bg-amber-500/20"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          )}
          {/* No section tab strip: the sidebar is the one list of a section's
              pages. A dashboard tab strip here repeated the DASHBOARD HUB
              section on every dashboard (tests/hub-buttons-appear-once.test.ts). */}
          <main className="flex-1 overflow-y-auto bg-background">
            {children}
          </main>
        </div>
      </div>
    </ShellContext.Provider>
  );
}

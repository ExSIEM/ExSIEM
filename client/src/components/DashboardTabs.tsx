import { Link, useLocation } from "wouter";
import { cn } from "@/lib/utils";
import { useRole } from "@/hooks/useRole";
import { DASHBOARD_TABS } from "@/lib/navigation";

/**
 * One tab per dashboard, rendered by AppShell across the top of every
 * dashboard route — the Dashboard Hub first, then each built-in view. The
 * sidebar's DASHBOARDS section says where the dashboards live; this strip is
 * how you move between them without going back to it. On any other route the
 * component renders nothing.
 */

// Tab labels are display-only shortenings of the catalog labels: inside a
// strip that is entirely dashboards, the word "Dashboard" carries no
// information ("Security Dashboard" → "Security"), and the main "/dashboard"
// view needs a name that isn't the bare category word.
function tabLabel(label: string): string {
  if (label === "Dashboard") return "Overview";
  if (label === "Dashboard Hub") return "Hub";
  return label.replace(/ Dashboard$/, "");
}

export function DashboardTabs() {
  const [location] = useLocation();
  const { canAccess, role } = useRole();

  // Same visibility contract as the sidebar (AppShell): gate each tab on the
  // strictest role that can actually open its page, with viewer exempt for the
  // same reason the sidebar exempts them (see the comment on gateOnPageGuard).
  const tabs = DASHBOARD_TABS.filter((t) => {
    const gate = role !== "viewer" ? t.effectiveRole : t.minRole;
    return !gate || canAccess(gate);
  });

  const isActive = (href: string) =>
    location === href ||
    location.startsWith(href + "/") ||
    // The hub answers on /dashboards too (the memorable alias route).
    (href === "/custom-dashboards" && location === "/dashboards");

  if (!tabs.some((t) => isActive(t.href))) return null;

  return (
    <nav
      aria-label="Dashboards"
      className={cn(
        "flex items-center gap-1 px-3 h-10 shrink-0 overflow-x-auto",
        "bg-white dark:bg-[#0a1020] border-b border-gray-200 dark:border-white/[0.07]",
      )}
    >
      {tabs.map((t) => {
        const active = isActive(t.href);
        return (
          <Link key={t.href} href={t.href}>
            <a
              aria-current={active ? "page" : undefined}
              className={cn(
                "flex items-center gap-1.5 h-7 px-2.5 rounded whitespace-nowrap",
                "text-xs font-medium transition-colors duration-100",
                active
                  ? "bg-sky-500/10 text-sky-600 dark:text-sky-400"
                  : "text-gray-500 dark:text-slate-400 hover:bg-gray-100 dark:hover:bg-white/[0.04] hover:text-gray-900 dark:hover:text-slate-200",
              )}
              data-testid={`tab-dashboard${t.href.replace(/\//g, "-")}`}
            >
              <t.icon className="h-3.5 w-3.5 shrink-0" />
              {tabLabel(t.label)}
            </a>
          </Link>
        );
      })}
    </nav>
  );
}

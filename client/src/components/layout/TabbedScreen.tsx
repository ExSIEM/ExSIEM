/**
 * One screen made of the real screens that used to be separate sidebar entries.
 *
 * An analyst used to choose between four ways to search, and a content
 * developer between six kinds of rule page, before doing anything. Each of
 * those was a whole sidebar entry. A TabbedScreen is one entry: its tabs ARE
 * the existing screens, rendered `embedded` (no page header of their own) —
 * never a second implementation of them
 * (tests/one-screen-per-job.test.ts).
 *
 * The address is the tab. Each tab keeps the address its screen always had
 * (/saved-searches, /sigma-rules …), so bookmarks, links from other pages and
 * the search palette land on the right tab, and the tab is read FROM the
 * address rather than held in state — a link to another tab of the screen you
 * are already on has to switch it.
 */
import { Suspense, type ComponentType, type LazyExoticComponent, type ReactNode } from "react";
import { useLocation, useSearch } from "wouter";
import SIEMNavigation from "@/components/SIEMNavigation";
import { useRole, type Role } from "@/hooks/useRole";

type Screen = ComponentType<{ embedded?: boolean }> | LazyExoticComponent<ComponentType<{ embedded?: boolean }>>;

export interface ScreenTab {
  id: string;
  label: string;
  /** The tab's address — the first path segment decides the tab. */
  path: string;
  /** Further addresses that open this tab (a detail route, an older alias). */
  alsoAt?: string[];
  icon?: ComponentType<{ className?: string }>;
  /** Tabs the signed-in role may not use are not shown. */
  minRole?: Role;
  /** One line under the tab strip saying what this tab is for. */
  hint?: string;
  screen: Screen;
}

const head = (p: string) => p.replace(/^\/+/, "").split(/[/?#]/)[0];

/**
 * The tab an address opens. The longest matching path wins, so /tenants/overview
 * is the Overview tab and not the tab at /tenants; an address under no tab's
 * path falls back to its first segment (a detail route), and otherwise to none.
 */
export function tabForPath<T extends { id: string; path: string; alsoAt?: string[] }>(tabs: readonly T[], pathname: string): T | undefined {
  const at = pathname.split(/[?#]/)[0].replace(/\/+$/, "") || "/";
  let best: T | undefined, bestLen = -1;
  for (const t of tabs) {
    for (const p of [t.path, ...(t.alsoAt ?? [])]) {
      const base = p.split(/[?#]/)[0];
      if ((at === base || at.startsWith(base + "/")) && base.length > bestLen) { best = t; bestLen = base.length; }
    }
  }
  if (best) return best;
  const h = head(pathname);
  return tabs.find((t) => head(t.path) === h || (t.alsoAt ?? []).some((a) => head(a) === h));
}

/**
 * Read the open tab from the address; change it by navigating (replacing, so
 * Back leaves the screen instead of walking the tabs). `?tab=` picks a tab that
 * has no path of its own.
 */
export function useAddressTab<T extends { id: string; path: string; alsoAt?: string[] }>(tabs: readonly T[], fallbackId: string): [string, (id: string) => void] {
  const [location, navigate] = useLocation();
  const search = useSearch();
  const asked = new URLSearchParams(search).get("tab");
  const byQuery = asked ? tabs.find((t) => t.id === asked) : undefined;
  const active = (byQuery ?? tabForPath(tabs, location))?.id ?? fallbackId;
  const go = (id: string) => {
    const t = tabs.find((x) => x.id === id);
    if (t) navigate(t.path, { replace: true });
  };
  return [active, go];
}

export function TabbedScreen({ title, icon, tabs, actions }: {
  title: string; icon?: ComponentType<{ className?: string }>; tabs: readonly ScreenTab[]; actions?: ReactNode;
}) {
  const { canAccess } = useRole();
  const allowed = tabs.filter((t) => !t.minRole || canAccess(t.minRole));
  const [activeId, go] = useAddressTab(allowed, allowed[0]?.id ?? "");
  const active = allowed.find((t) => t.id === activeId) ?? allowed[0];
  // The address names a tab this role may not use: the screen under it draws
  // its own "access restricted" page, which is the honest answer.
  const [location] = useLocation();
  const requested = tabForPath(tabs, location);
  const shown = requested && !allowed.includes(requested) ? requested : active;
  const Screen = shown?.screen;

  return (
    <div>
      <SIEMNavigation title={title} icon={icon}>{actions}</SIEMNavigation>
      <div className="border-b border-border px-4 md:px-6" data-testid="screen-tabs">
        <div role="tablist" aria-label={`${title} sections`} className="-mb-px flex gap-1 overflow-x-auto">
          {allowed.map((t) => {
            const on = t.id === shown?.id;
            const Icon = t.icon;
            return (
              <button
                key={t.id} type="button" role="tab" aria-selected={on} data-state={on ? "active" : "inactive"} data-testid={`screen-tab-${t.id}`}
                onClick={() => go(t.id)}
                className={`flex min-h-11 shrink-0 items-center gap-2 whitespace-nowrap border-b-2 px-3 py-2 text-sm transition-colors ${on ? "border-primary font-medium text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}`}
              >
                {Icon && <Icon className="h-4 w-4" />}
                {t.label}
              </button>
            );
          })}
        </div>
      </div>
      {shown?.hint && <p className="px-4 pt-3 text-xs text-muted-foreground md:px-6" data-testid="screen-tab-hint">{shown.hint}</p>}
      <div role="tabpanel" data-testid={`screen-panel-${shown?.id ?? "none"}`}>
        <Suspense fallback={<p className="p-6 text-sm text-muted-foreground">Loading…</p>}>
          {Screen ? <Screen embedded /> : <p className="p-6 text-sm text-muted-foreground">Nothing here is available to your role.</p>}
        </Suspense>
      </div>
    </div>
  );
}

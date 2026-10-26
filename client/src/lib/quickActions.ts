/**
 * The navigation quick actions — the home page's "Quick Actions" card, the SOC
 * dashboard's sidebar and the phone dashboard's grid — in one list, each with
 * the least role that can open the page it leads to.
 *
 * WHY THIS EXISTS. Each surface hard-coded its own `navigate("/…")` buttons
 * and showed every one of them to every role. The pages behind them are
 * role-gated, so the buttons were dead for whoever the gate turned away:
 * an analyst on the dashboard pressed Export Data or Configure Models (both
 * admin pages) and landed on "Access Restricted"; an analyst on the phone
 * pressed Run Playbook (a content-developer page) and got the same; a viewer
 * on the home page had six quick actions and five of them refused them. A
 * surface now renders `visibleQuickActions(surface, canAccess)`, so a
 * shortcut is shown only to a role its page admits.
 *
 * THE OTHER HALF. Three labels promised an action and only navigated: Create
 * Offense opened the offense list, Acknowledge Alert the whole alert queue,
 * Generate Report a dashboard. Each now carries a query parameter its page
 * reads with `quickActionParam` — the Create Offense dialog opens, the queue
 * opens on alerts still waiting for an acknowledgement, the board report
 * opens — so the button does what it says.
 *
 * `minimum` must equal the page-level RoleGuard of the route `href` names
 * (or the surface's own, when that is higher). tests/quick-actions-work.test.ts
 * reads both from source, so neither can drift without the gate going red.
 */
import type { Role } from "@/hooks/useRole";

export type QuickActionSurface = "home" | "dashboard" | "mobile";

export interface QuickAction {
  /** Stable key; the surface maps it to an icon. */
  id: string;
  label: string;
  /** A route registered in App.tsx, optionally with a parameter from QUICK_ACTION_PARAMS. */
  href: string;
  /** The least role the page at `href` admits. */
  minimum: Role;
}

export const QUICK_ACTIONS: Record<QuickActionSurface, readonly QuickAction[]> = {
  home: [
    { id: "hunt", label: "Hunt for threats", href: "/threat-hunting", minimum: "analyst" },
    { id: "chains", label: "View attack chains", href: "/attack-chains", minimum: "analyst" },
    { id: "purple", label: "Run purple team sim", href: "/purple-team", minimum: "analyst" },
    { id: "mitre", label: "Check MITRE coverage", href: "/mitre-coverage", minimum: "analyst" },
    { id: "sources", label: "Manage log sources", href: "/log-sources", minimum: "analyst" },
    { id: "ueba", label: "Review user activity", href: "/ueba", minimum: "viewer" },
  ],
  dashboard: [
    { id: "report", label: "Generate Report", href: "/executive-dashboard?report=1", minimum: "analyst" },
    { id: "export", label: "Export Data", href: "/data-export", minimum: "admin" },
    { id: "models", label: "Configure Models", href: "/ai-models", minimum: "admin" },
  ],
  mobile: [
    { id: "ack", label: "Acknowledge Alert", href: "/siem-alerts?status=new", minimum: "analyst" },
    { id: "offense", label: "Create Offense", href: "/offenses?new=1", minimum: "analyst" },
    { id: "logs", label: "View Logs", href: "/log-search", minimum: "analyst" },
    { id: "playbook", label: "Run Playbook", href: "/soar-playbooks", minimum: "content_developer" },
  ],
};

/** The quick actions a role can actually use on a surface. */
export function visibleQuickActions(
  surface: QuickActionSurface,
  canAccess: (minimum: Role) => boolean,
): QuickAction[] {
  return QUICK_ACTIONS[surface].filter((a) => canAccess(a.minimum));
}

/**
 * The parameters a quick action may put on its link, and the route that reads
 * each one. A parameter no page reads would be a button that silently does
 * less than its label, so the gate refuses any other.
 */
export const QUICK_ACTION_PARAMS = {
  /** `/offenses?new=1` — open the Create Offense dialog. */
  new: "/offenses",
  /** `/siem-alerts?status=<status>` — open the queue on that status. */
  status: "/siem-alerts",
  /** `/executive-dashboard?report=1` — open the board report. */
  report: "/executive-dashboard",
} as const;

export type QuickActionParam = keyof typeof QUICK_ACTION_PARAMS;

/** Read a quick-action parameter from a query string (with or without its "?"). */
export function quickActionParam(search: string, key: QuickActionParam): string | null {
  const v = new URLSearchParams(search.startsWith("?") ? search.slice(1) : search).get(key);
  return v === null || v.trim() === "" ? null : v.trim();
}

/**
 * Dashboard Hub — the dashboards you build, and the built-in views an analyst watches during a shift.
 * They were four sidebar entries of eleven in this section.
 *
 * Each tab is the screen it always was, at the address it always had
 * (components/layout/TabbedScreen.tsx) — never a second implementation of it
 * (tests/one-screen-per-job.test.ts).
 */
import { LayoutDashboard, PanelTop, Radio, ShieldHalf } from "lucide-react";
import { lazyWithReload } from "@/lib/lazyWithReload";
import { TabbedScreen, type ScreenTab } from "@/components/layout/TabbedScreen";

export const TABS: readonly ScreenTab[] = [
  { id: "mine", label: "My dashboards", path: "/custom-dashboards", alsoAt: ["/dashboards"], icon: PanelTop, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/custom-dashboards")) },
  { id: "overview", label: "Threat analytics", path: "/dashboard", icon: LayoutDashboard, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/dashboard")) },
  { id: "soc", label: "SOC command center", path: "/soc-command-center", icon: Radio, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/soc-command-center")) },
  { id: "security", label: "Platform security", path: "/security-dashboard", icon: ShieldHalf, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/security-dashboard")) },
];

export default function DashboardsHub() {
  return <TabbedScreen title="Dashboard Hub" icon={PanelTop} tabs={TABS} />;
}

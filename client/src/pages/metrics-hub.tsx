/**
 * Executive & Metrics — how the SOC is doing, for the people it reports to: the executive summary,
 * analyst metrics and the return on the platform. Three sidebar entries for one audience.
 *
 * Each tab is the screen it always was, at the address it always had
 * (components/layout/TabbedScreen.tsx) — never a second implementation of it
 * (tests/one-screen-per-job.test.ts).
 */
import { BarChart3, DollarSign, TrendingUp } from "lucide-react";
import { lazyWithReload } from "@/lib/lazyWithReload";
import { TabbedScreen, type ScreenTab } from "@/components/layout/TabbedScreen";

export const TABS: readonly ScreenTab[] = [
  { id: "executive", label: "Executive", path: "/executive-dashboard", icon: TrendingUp, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/executive-dashboard")) },
  { id: "soc-metrics", label: "SOC metrics", path: "/soc-metrics", icon: BarChart3, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/soc-metrics")) },
  { id: "roi", label: "ROI", path: "/roi-dashboard", icon: DollarSign, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/roi-dashboard")) },
];

export default function MetricsHub() {
  return <TabbedScreen title="Executive & Metrics" icon={TrendingUp} tabs={TABS} />;
}

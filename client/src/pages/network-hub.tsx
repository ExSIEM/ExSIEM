/**
 * Network Activity — what is flowing, and what normal looks like to compare it with.
 *
 * Each tab is the screen it always was, at the address it always had
 * (components/layout/TabbedScreen.tsx) — never a second implementation of it
 * (tests/one-screen-per-job.test.ts).
 */
import { Activity, Network } from "lucide-react";
import { lazyWithReload } from "@/lib/lazyWithReload";
import { TabbedScreen, type ScreenTab } from "@/components/layout/TabbedScreen";

export const TABS: readonly ScreenTab[] = [
  { id: "flow", label: "Flows", path: "/network-flow", icon: Network, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/network-flow")) },
  { id: "baseline", label: "Baseline", path: "/network-baseline", icon: Activity, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/network-baseline")) },
];

export default function NetworkHub() {
  return <TabbedScreen title="Network Activity" icon={Network} tabs={TABS} />;
}

/**
 * Agents — ExSIEM's own endpoint agents: the fleet, its groups, identity, queries, health and on-host rules. Seven sidebar entries for one fleet.
 *
 * Each tab is the screen it always was, at the address it always had
 * (components/layout/TabbedScreen.tsx) — never a second implementation of it
 * (tests/one-screen-per-job.test.ts).
 */
import { Boxes, Cpu, Fingerprint, HeartPulse, LayoutDashboard, ShieldAlert, Terminal } from "lucide-react";
import { lazyWithReload } from "@/lib/lazyWithReload";
import { TabbedScreen, type ScreenTab } from "@/components/layout/TabbedScreen";

export const TABS: readonly ScreenTab[] = [
  { id: "overview", label: "Overview", path: "/agent-hub", icon: LayoutDashboard, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/agent-hub")) },
  { id: "agents", label: "Agents", path: "/agents", icon: Cpu, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/agents")) },
  { id: "groups", label: "Groups", path: "/agent-groups", icon: Boxes, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/agent-groups")) },
  { id: "identity", label: "Identity", path: "/agent-identity", icon: Fingerprint, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/agent-identity")) },
  { id: "query", label: "Fleet query", path: "/fleet-query", icon: Terminal, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/fleet-query")) },
  { id: "health", label: "Health", path: "/fleet-health", icon: HeartPulse, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/fleet-health")) },
  { id: "rules", label: "Detection rules", path: "/agent-detection-rules",
    hint: "Rules the agent applies on the host itself.", icon: ShieldAlert, minRole: "content_developer",
    screen: lazyWithReload(() => import("@/pages/agent-detection-rules")) },
];

export default function AgentsHub() {
  return <TabbedScreen title="Agent Hub" icon={Cpu} tabs={TABS} />;
}

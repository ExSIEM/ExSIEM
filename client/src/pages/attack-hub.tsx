/**
 * Attack Analysis — where an intrusion is heading (chains) and how it could reach what matters (paths).
 *
 * Each tab is the screen it always was, at the address it always had
 * (components/layout/TabbedScreen.tsx) — never a second implementation of it
 * (tests/one-screen-per-job.test.ts).
 */
import { GitBranch, Route } from "lucide-react";
import { lazyWithReload } from "@/lib/lazyWithReload";
import { TabbedScreen, type ScreenTab } from "@/components/layout/TabbedScreen";

export const TABS: readonly ScreenTab[] = [
  { id: "chains", label: "Attack chains", path: "/attack-chains", icon: GitBranch, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/attack-chains")) },
  { id: "paths", label: "Attack paths", path: "/attack-path", icon: Route, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/attack-path")) },
];

export default function AttackHub() {
  return <TabbedScreen title="Attack Analysis" icon={GitBranch} tabs={TABS} />;
}

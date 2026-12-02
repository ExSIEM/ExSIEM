/**
 * Threat Hunting — plan a hunt and run it. The hunt plan and the workbench were two sidebar entries for one activity.
 *
 * Each tab is the screen it always was, at the address it always had
 * (components/layout/TabbedScreen.tsx) — never a second implementation of it
 * (tests/one-screen-per-job.test.ts).
 */
import { BookOpen, Crosshair, Telescope } from "lucide-react";
import { lazyWithReload } from "@/lib/lazyWithReload";
import { TabbedScreen, type ScreenTab } from "@/components/layout/TabbedScreen";

export const TABS: readonly ScreenTab[] = [
  { id: "hunts", label: "Hunts", path: "/threat-hunting", icon: Crosshair, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/threat-hunting")) },
  { id: "workbench", label: "Workbench", path: "/hunt-workbench", icon: Telescope, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/hunt-workbench")) },
  { id: "notebooks", label: "Notebooks", path: "/notebooks", icon: BookOpen, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/notebooks")) },
];

export default function HuntingHub() {
  return <TabbedScreen title="Threat Hunting" icon={Crosshair} tabs={TABS} />;
}

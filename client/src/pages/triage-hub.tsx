/**
 * Offenses & Alerts — the analyst's queue: the offenses to work, and the alerts stitched into them.
 *
 * These were two sidebar entries for one question ("what do I work next?").
 *
 * Each tab is the screen it always was, at the address it always had
 * (components/layout/TabbedScreen.tsx) — never a second implementation of it
 * (tests/one-screen-per-job.test.ts).
 */
import { Bell, Shield } from "lucide-react";
import { lazyWithReload } from "@/lib/lazyWithReload";
import { TabbedScreen, type ScreenTab } from "@/components/layout/TabbedScreen";

export const TABS: readonly ScreenTab[] = [
  { id: "offenses", label: "Offenses", path: "/offenses",
    hint: "What to work next: related alerts stitched into one offense each.", icon: Shield, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/offenses")) },
  { id: "alerts", label: "Alerts", path: "/siem-alerts",
    hint: "Every alert on its own, including those already inside an offense.", icon: Bell, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/siem-alerts")) },
];

export default function TriageHub() {
  return <TabbedScreen title="Offenses & Alerts" icon={Shield} tabs={TABS} />;
}

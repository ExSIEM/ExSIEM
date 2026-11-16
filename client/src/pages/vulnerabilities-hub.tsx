/**
 * Vulnerabilities — the findings, and the estate-wide picture they add up to. They were the only two entries
 * of a sidebar section of their own.
 *
 * Each tab is the screen it always was, at the address it always had
 * (components/layout/TabbedScreen.tsx) — never a second implementation of it
 * (tests/one-screen-per-job.test.ts).
 */
import { ListChecks, ShieldAlert } from "lucide-react";
import { lazyWithReload } from "@/lib/lazyWithReload";
import { TabbedScreen, type ScreenTab } from "@/components/layout/TabbedScreen";

export const TABS: readonly ScreenTab[] = [
  { id: "findings", label: "Findings", path: "/vulnerabilities", icon: ListChecks, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/vulnerabilities")) },
  { id: "overview", label: "Overview", path: "/vulnerability-overview", icon: ShieldAlert, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/vulnerability-overview")) },
];

export default function VulnerabilitiesHub() {
  return <TabbedScreen title="Vulnerabilities" icon={ShieldAlert} tabs={TABS} />;
}

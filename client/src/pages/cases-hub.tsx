/**
 * Case Management — the cases you are working and the evidence collected for them. Artifacts were a
 * separate sidebar entry for what a case holds.
 *
 * Each tab is the screen it always was, at the address it always had
 * (components/layout/TabbedScreen.tsx) — never a second implementation of it
 * (tests/one-screen-per-job.test.ts).
 */
import { FileBox, FolderOpen } from "lucide-react";
import { lazyWithReload } from "@/lib/lazyWithReload";
import { TabbedScreen, type ScreenTab } from "@/components/layout/TabbedScreen";

export const TABS: readonly ScreenTab[] = [
  { id: "cases", label: "Cases", path: "/cases", icon: FolderOpen, minRole: "analyst",
    hint: "Open, assign and close cases; each keeps its timeline, notes and SLA.",
    screen: lazyWithReload(() => import("@/pages/cases")) },
  { id: "artifacts", label: "Evidence", path: "/artifacts", icon: FileBox, minRole: "analyst",
    hint: "Files, memory captures and other artifacts collected across offenses and cases.",
    screen: lazyWithReload(() => import("@/pages/artifacts")) },
];

export default function CasesHub() {
  return <TabbedScreen title="Case Management" icon={FolderOpen} tabs={TABS} />;
}

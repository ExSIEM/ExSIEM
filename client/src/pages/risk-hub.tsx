/**
 * Risk & Compliance — the frameworks you report against, your zero-trust posture, and what a breach
 * would cost. Three sidebar entries for the same reader.
 *
 * Each tab is the screen it always was, at the address it always had
 * (components/layout/TabbedScreen.tsx) — never a second implementation of it
 * (tests/one-screen-per-job.test.ts).
 */
import { Calculator, ClipboardCheck, Lock } from "lucide-react";
import { lazyWithReload } from "@/lib/lazyWithReload";
import { TabbedScreen, type ScreenTab } from "@/components/layout/TabbedScreen";

export const TABS: readonly ScreenTab[] = [
  { id: "compliance", label: "Compliance", path: "/compliance", icon: ClipboardCheck, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/compliance")) },
  { id: "zero-trust", label: "Zero trust", path: "/zero-trust", icon: Lock, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/zero-trust")) },
  { id: "breach", label: "Breach calculator", path: "/breach-calculator", icon: Calculator, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/breach-calculator")) },
];

export default function RiskHub() {
  return <TabbedScreen title="Risk & Compliance" icon={ClipboardCheck} tabs={TABS} />;
}

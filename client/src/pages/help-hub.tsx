/**
 * Help & Support — how to get help, and the API reference. Two entries at the foot of the sidebar
 * for one question: where do I look this up? (The phone app keeps its own entry: it is a screen of
 * the phone frame, drawn without this app's sidebar — lib/phoneShell.ts.)
 *
 * Each tab is the screen it always was, at the address it always had
 * (components/layout/TabbedScreen.tsx) — never a second implementation of it
 * (tests/one-screen-per-job.test.ts).
 */
import { BookOpen, LifeBuoy } from "lucide-react";
import { lazyWithReload } from "@/lib/lazyWithReload";
import { TabbedScreen, type ScreenTab } from "@/components/layout/TabbedScreen";

export const TABS: readonly ScreenTab[] = [
  { id: "support", label: "Support", path: "/support", icon: LifeBuoy, minRole: "viewer",
    hint: "Diagnostics, a logs bundle, and how to reach support.",
    screen: lazyWithReload(() => import("@/pages/support")) },
  { id: "api", label: "API reference", path: "/api-documentation", icon: BookOpen, minRole: "analyst",
    hint: "Every endpoint, with examples.",
    screen: lazyWithReload(() => import("@/pages/api-documentation")) },
];

export default function HelpHub() {
  return <TabbedScreen title="Help & Support" icon={LifeBuoy} tabs={TABS} />;
}

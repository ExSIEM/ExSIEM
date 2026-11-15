/**
 * AI — which models ExSIEM may use, which task uses which, and the harness that tests them.
 *
 * Each tab is the screen it always was, at the address it always had
 * (components/layout/TabbedScreen.tsx) — never a second implementation of it
 * (tests/one-screen-per-job.test.ts).
 */
import { Bot, Brain, ListChecks } from "lucide-react";
import { lazyWithReload } from "@/lib/lazyWithReload";
import { TabbedScreen, type ScreenTab } from "@/components/layout/TabbedScreen";

export const TABS: readonly ScreenTab[] = [
  { id: "models", label: "Models", path: "/ai-models", icon: Brain, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/ai-models")) },
  { id: "tasks", label: "Tasks", path: "/ai-task-assignments", icon: ListChecks, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/ai-task-assignments")) },
  { id: "harness", label: "Harness", path: "/ai-harness", icon: Bot, minRole: "content_developer",
    screen: lazyWithReload(() => import("@/pages/ai-harness")) },
];

export default function AiSettingsHub() {
  return <TabbedScreen title="AI" icon={Brain} tabs={TABS} />;
}

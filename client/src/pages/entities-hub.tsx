/**
 * Entities & UEBA — one user or host in depth, and the users and hosts behaving unlike themselves.
 *
 * Each tab is the screen it always was, at the address it always had
 * (components/layout/TabbedScreen.tsx) — never a second implementation of it
 * (tests/one-screen-per-job.test.ts).
 */
import { UserCheck, UserSearch } from "lucide-react";
import { lazyWithReload } from "@/lib/lazyWithReload";
import { TabbedScreen, type ScreenTab } from "@/components/layout/TabbedScreen";

export const TABS: readonly ScreenTab[] = [
  { id: "profiles", label: "Entity profiles", path: "/entity-profiling", icon: UserSearch, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/entity-profiling")) },
  { id: "ueba", label: "Behavior (UEBA)", path: "/ueba", icon: UserCheck, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/ueba")) },
];

export default function EntitiesHub() {
  return <TabbedScreen title="Entities & UEBA" icon={UserSearch} tabs={TABS} />;
}

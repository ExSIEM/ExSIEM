/**
 * Investigate — the six views an analyst pivots through once something looks wrong: who or what it is,
 * whether it is behaving unlike itself, where the attack is heading, and what the network shows.
 * They were six sidebar entries, then three; a new analyst had to know which to open first.
 *
 * Each tab is the screen it always was, at the address it always had
 * (components/layout/TabbedScreen.tsx) — never a second implementation of it
 * (tests/one-screen-per-job.test.ts).
 */
import { Activity, GitBranch, Network, Route, UserCheck, UserSearch } from "lucide-react";
import { lazyWithReload } from "@/lib/lazyWithReload";
import { TabbedScreen, type ScreenTab } from "@/components/layout/TabbedScreen";

export const TABS: readonly ScreenTab[] = [
  { id: "profiles", label: "Entity", path: "/entity-profiling", icon: UserSearch, minRole: "analyst",
    hint: "Start here: everything known about one user, host or IP.",
    screen: lazyWithReload(() => import("@/pages/entity-profiling")) },
  { id: "ueba", label: "Behavior", path: "/ueba", icon: UserCheck, minRole: "analyst",
    hint: "Users and hosts behaving unlike their own baseline (UEBA).",
    screen: lazyWithReload(() => import("@/pages/ueba")) },
  { id: "chains", label: "Attack chains", path: "/attack-chains", icon: GitBranch, minRole: "analyst",
    hint: "Linked activity forming a multi-stage attack, and where it is likely to go next.",
    screen: lazyWithReload(() => import("@/pages/attack-chains")) },
  { id: "paths", label: "Attack paths", path: "/attack-path", icon: Route, minRole: "analyst",
    hint: "How an attacker could reach what matters from where they are.",
    screen: lazyWithReload(() => import("@/pages/attack-path")) },
  { id: "flow", label: "Network flows", path: "/network-flow", icon: Network, minRole: "analyst",
    hint: "Who is talking to whom, and how much.",
    screen: lazyWithReload(() => import("@/pages/network-flow")) },
  { id: "baseline", label: "Network baseline", path: "/network-baseline", icon: Activity, minRole: "analyst",
    hint: "What normal traffic looks like, to compare against.",
    screen: lazyWithReload(() => import("@/pages/network-baseline")) },
];

export default function InvestigateHub() {
  return <TabbedScreen title="Investigate" icon={UserSearch} tabs={TABS} />;
}

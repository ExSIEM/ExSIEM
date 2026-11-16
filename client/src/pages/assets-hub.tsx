/**
 * Assets & Network — what is on the network and how the network is laid out. The hierarchy screen
 * already created assets; they were two entries in the sidebar.
 *
 * Each tab is the screen it always was, at the address it always had
 * (components/layout/TabbedScreen.tsx) — never a second implementation of it
 * (tests/one-screen-per-job.test.ts).
 */
import { Server, Waypoints } from "lucide-react";
import { lazyWithReload } from "@/lib/lazyWithReload";
import { TabbedScreen, type ScreenTab } from "@/components/layout/TabbedScreen";

export const TABS: readonly ScreenTab[] = [
  { id: "assets", label: "Assets", path: "/assets", icon: Server, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/assets")) },
  { id: "hierarchy", label: "Network hierarchy", path: "/network-hierarchy", icon: Waypoints, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/network-hierarchy")) },
];

export default function AssetsHub() {
  return <TabbedScreen title="Assets & Network" icon={Server} tabs={TABS} />;
}

/**
 * Storage & Retention — how long data is kept, where it lives, the cluster that holds it and where copies are sent.
 *
 * Each tab is the screen it always was, at the address it always had
 * (components/layout/TabbedScreen.tsx) — never a second implementation of it
 * (tests/one-screen-per-job.test.ts).
 */
import { Clock, HardDrive, Layers, Share2 } from "lucide-react";
import { lazyWithReload } from "@/lib/lazyWithReload";
import { TabbedScreen, type ScreenTab } from "@/components/layout/TabbedScreen";

export const TABS: readonly ScreenTab[] = [
  { id: "retention", label: "Retention", path: "/retention-settings", icon: Clock, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/retention-settings")) },
  { id: "storage", label: "Storage", path: "/storage-settings", icon: HardDrive, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/storage-settings")) },
  { id: "cluster", label: "Cluster", path: "/cluster-management", icon: Layers, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/cluster-management")) },
  { id: "export", label: "Data export", path: "/data-export", icon: Share2, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/data-export")) },
];

export default function StorageHub() {
  return <TabbedScreen title="Storage & Retention" icon={HardDrive} tabs={TABS} />;
}

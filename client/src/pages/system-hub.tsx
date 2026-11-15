/**
 * System — is this deployment healthy, is it up to date, and who from support may look at it.
 *
 * Each tab is the screen it always was, at the address it always had
 * (components/layout/TabbedScreen.tsx) — never a second implementation of it
 * (tests/one-screen-per-job.test.ts).
 */
import { Activity, DownloadCloud, LifeBuoy } from "lucide-react";
import { lazyWithReload } from "@/lib/lazyWithReload";
import { TabbedScreen, type ScreenTab } from "@/components/layout/TabbedScreen";

export const TABS: readonly ScreenTab[] = [
  { id: "health", label: "Health", path: "/system-health", icon: Activity, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/system-health")) },
  { id: "updates", label: "Updates", path: "/update-center", icon: DownloadCloud, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/update-center")) },
  { id: "support", label: "Support access", path: "/license", icon: LifeBuoy, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/license")) },
];

export default function SystemHub() {
  return <TabbedScreen title="System" icon={Activity} tabs={TABS} />;
}

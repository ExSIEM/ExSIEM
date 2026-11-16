/**
 * Operations — is the platform itself healthy: the pipeline, its telemetry, the fleet of instances and
 * the backups. Four sidebar entries for one question.
 *
 * Each tab is the screen it always was, at the address it always had
 * (components/layout/TabbedScreen.tsx) — never a second implementation of it
 * (tests/one-screen-per-job.test.ts).
 */
import { DatabaseBackup, Radar, SlidersHorizontal, Telescope } from "lucide-react";
import { lazyWithReload } from "@/lib/lazyWithReload";
import { TabbedScreen, type ScreenTab } from "@/components/layout/TabbedScreen";

export const TABS: readonly ScreenTab[] = [
  { id: "operations", label: "Pipeline", path: "/operations", icon: SlidersHorizontal, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/operations-dashboard")) },
  { id: "observability", label: "Observability", path: "/observability", icon: Telescope, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/observability")) },
  { id: "fleet", label: "Fleet", path: "/fleet-dashboard", icon: Radar, minRole: "superadmin",
    screen: lazyWithReload(() => import("@/pages/fleet-dashboard")) },
  { id: "backup", label: "Backup", path: "/backup-dashboard", icon: DatabaseBackup, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/backup-dashboard")) },
];

export default function OperationsHub() {
  return <TabbedScreen title="Operations" icon={SlidersHorizontal} tabs={TABS} />;
}

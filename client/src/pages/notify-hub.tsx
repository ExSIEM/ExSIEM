/**
 * Notifications & Integrations — where ExSIEM sends things: alert channels, scheduled reports and the outside systems it is connected to.
 *
 * Each tab is the screen it always was, at the address it always had
 * (components/layout/TabbedScreen.tsx) — never a second implementation of it
 * (tests/one-screen-per-job.test.ts).
 */
import { BellRing, CalendarClock, Plug } from "lucide-react";
import { lazyWithReload } from "@/lib/lazyWithReload";
import { TabbedScreen, type ScreenTab } from "@/components/layout/TabbedScreen";

export const TABS: readonly ScreenTab[] = [
  { id: "channels", label: "Notifications", path: "/notifications", icon: BellRing, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/notifications")) },
  { id: "reports", label: "Scheduled reports", path: "/scheduled-reports", icon: CalendarClock, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/scheduled-reports")) },
  { id: "integrations", label: "Integrations", path: "/integrations", icon: Plug, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/integrations")) },
];

export default function NotifyHub() {
  return <TabbedScreen title="Notifications & Integrations" icon={BellRing} tabs={TABS} />;
}

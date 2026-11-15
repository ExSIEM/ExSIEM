/**
 * Threat Intel — feeds, indicators, enrichment and the community network. Four sidebar entries for one job.
 *
 * Each tab is the screen it always was, at the address it always had
 * (components/layout/TabbedScreen.tsx) — never a second implementation of it
 * (tests/one-screen-per-job.test.ts).
 */
import { FileSearch, Globe, Handshake, Target } from "lucide-react";
import { lazyWithReload } from "@/lib/lazyWithReload";
import { TabbedScreen, type ScreenTab } from "@/components/layout/TabbedScreen";

export const TABS: readonly ScreenTab[] = [
  { id: "feeds", label: "Feeds", path: "/threat-intel", icon: Globe, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/threat-intel")) },
  { id: "iocs", label: "Indicators", path: "/ioc-management", alsoAt: ["/reference-sets"], icon: Target, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/ioc-management")) },
  { id: "enrichment", label: "Enrichment", path: "/ioc-enrichment", icon: FileSearch, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/ioc-enrichment")) },
  { id: "community", label: "Community", path: "/community-intel", icon: Handshake, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/community-intel")) },
];

export default function IntelHub() {
  return <TabbedScreen title="Threat Intel" icon={Globe} tabs={TABS} />;
}

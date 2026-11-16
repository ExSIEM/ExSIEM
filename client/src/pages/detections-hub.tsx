/**
 * Detections — one screen for everything that decides what becomes an alert.
 *
 * These were six sidebar entries, and their names did not say which of them
 * actually fires: "Detection Rules" are drafts no engine evaluates, while
 * "Correlation Rules" are the live ones. The tabs say it instead — and each tab
 * is the screen it always was (components/layout/TabbedScreen.tsx), at the
 * address it always had.
 *
 * Not here on purpose: Agent Detection Rules stay with the agents (AGENT HUB),
 * and Log Pipeline is about shaping events in flight, not detecting.
 */
import { lazyWithReload } from "@/lib/lazyWithReload";
import { BookOpen, FileCode2, Filter, Fingerprint, Map as MapIcon, ShieldAlert, Zap } from "lucide-react";
import { TabbedScreen, type ScreenTab } from "@/components/layout/TabbedScreen";

export const DETECTION_TABS: readonly ScreenTab[] = [
  { id: "live", label: "Live rules", path: "/correlation-rules", icon: Zap, minRole: "content_developer",
    hint: "Correlation rules — the ones the pipeline evaluates. These create alerts and offenses.",
    screen: lazyWithReload(() => import("@/pages/correlation-rules")) },
  { id: "suppression", label: "Suppression", path: "/suppression-rules", icon: Filter, minRole: "analyst",
    hint: "Mute known-benign matches without losing the data.",
    screen: lazyWithReload(() => import("@/pages/suppression-rules")) },
  { id: "coverage", label: "ATT&CK coverage", path: "/mitre-coverage", icon: MapIcon, minRole: "analyst",
    hint: "Which techniques the live rules cover, and where the gaps are.",
    screen: lazyWithReload(() => import("@/pages/mitre-coverage")) },
  { id: "drafts", label: "Drafts & templates", path: "/detection-rules", icon: ShieldAlert, minRole: "content_developer",
    hint: "Not evaluated by the pipeline. Open one in the rule builder to make it a live rule.",
    screen: lazyWithReload(() => import("@/pages/detection-rules")) },
  { id: "sigma", label: "Sigma", path: "/sigma-rules", icon: FileCode2, minRole: "content_developer",
    hint: "Import and convert Sigma rules into live rules.",
    screen: lazyWithReload(() => import("@/pages/sigma-rules")) },
  { id: "threat-scan", label: "Endpoint scan", path: "/threat-rules", icon: Fingerprint, minRole: "content_developer",
    hint: "Rules the endpoint threat scanner applies on hosts.",
    screen: lazyWithReload(() => import("@/pages/threat-rules")) },
  { id: "feeds", label: "Rule feeds", path: "/detection-content", icon: BookOpen, minRole: "admin",
    hint: "Public rule repositories ExSIEM can pull detection content from.",
    screen: lazyWithReload(() => import("@/pages/detection-content")) },
];

export default function DetectionsHub() {
  return <TabbedScreen title="Detections" icon={Zap} tabs={DETECTION_TABS} />;
}

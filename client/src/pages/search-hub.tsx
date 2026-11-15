/**
 * Log Search — one screen for searching logs: run a search, reopen a saved
 * one, watch the live stream, or search other ExSIEM instances.
 *
 * These were four sidebar entries, so an analyst chose between four ways to
 * search before typing anything. Each tab is the screen it always was
 * (components/layout/TabbedScreen.tsx), at the address it always had.
 */
import { lazyWithReload } from "@/lib/lazyWithReload";
import { Bookmark, Globe, Radio, Search } from "lucide-react";
import { TabbedScreen, type ScreenTab } from "@/components/layout/TabbedScreen";

export const SEARCH_TABS: readonly ScreenTab[] = [
  { id: "search", label: "Search", path: "/log-search", icon: Search, screen: lazyWithReload(() => import("@/pages/log-search")) },
  { id: "saved", label: "Saved", path: "/saved-searches", icon: Bookmark, screen: lazyWithReload(() => import("@/pages/saved-searches")) },
  { id: "live", label: "Live", path: "/live-logs", icon: Radio, screen: lazyWithReload(() => import("@/pages/live-logs")) },
  { id: "federated", label: "Other instances", path: "/federated-search", icon: Globe, screen: lazyWithReload(() => import("@/pages/federated-search")) },
];

export default function SearchHub() {
  return <TabbedScreen title="Log Search" icon={Search} tabs={SEARCH_TABS} />;
}

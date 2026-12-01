/**
 * Sign-in & Access — how people and programs get in: single sign-on, API keys, and which addresses may connect.
 *
 * Each tab is the screen it always was, at the address it always had
 * (components/layout/TabbedScreen.tsx) — never a second implementation of it
 * (tests/one-screen-per-job.test.ts).
 */
import { Key, KeyRound, Lock } from "lucide-react";
import { lazyWithReload } from "@/lib/lazyWithReload";
import { TabbedScreen, type ScreenTab } from "@/components/layout/TabbedScreen";

export const TABS: readonly ScreenTab[] = [
  { id: "sso", label: "Single sign-on", path: "/sso-config", icon: Key, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/sso-config")) },
  { id: "api-keys", label: "API keys", path: "/api-keys", icon: KeyRound, minRole: "analyst",
    screen: lazyWithReload(() => import("@/pages/api-keys")) },
  { id: "ip", label: "IP access rules", path: "/ip-access-rules", icon: Lock, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/ip-access-rules")) },
];

export default function AccessHub() {
  return <TabbedScreen title="Sign-in & Access" icon={KeyRound} tabs={TABS} />;
}

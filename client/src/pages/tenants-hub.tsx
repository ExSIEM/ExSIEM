/**
 * Tenants — the organizations this deployment serves: the list, how each is doing, what each is billed, how it looks to them and the SLAs promised.
 *
 * Each tab is the screen it always was, at the address it always had
 * (components/layout/TabbedScreen.tsx) — never a second implementation of it
 * (tests/one-screen-per-job.test.ts).
 */
import { Building2, Clock, CreditCard, Gauge, Paintbrush } from "lucide-react";
import { lazyWithReload } from "@/lib/lazyWithReload";
import { TabbedScreen, type ScreenTab } from "@/components/layout/TabbedScreen";

export const TABS: readonly ScreenTab[] = [
  { id: "tenants", label: "Tenants", path: "/tenants", icon: Building2, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/tenants")) },
  { id: "overview", label: "Overview", path: "/tenants/overview", icon: Gauge, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/tenant-overview")) },
  { id: "billing", label: "Billing", path: "/billing", icon: CreditCard, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/billing-dashboard")) },
  { id: "branding", label: "Branding", path: "/branding", icon: Paintbrush, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/branding")) },
  { id: "sla", label: "SLAs", path: "/sla-config", icon: Clock, minRole: "admin",
    screen: lazyWithReload(() => import("@/pages/sla-config")) },
];

export default function TenantsHub() {
  return <TabbedScreen title="Tenants" icon={Building2} tabs={TABS} />;
}

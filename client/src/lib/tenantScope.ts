/**
 * The aggregated tenant view on the client (tenant hierarchy, phase 3).
 *
 * What the server answers for GET /api/tenant-hierarchy/aggregation-scope —
 * whether this user's home tenant has anything aggregating to it, and which
 * tenants those are — and the browser-local choice to read in that view
 * (client/src/lib/queryClient.ts sends it as X-Tenant-Scope: aggregated on
 * every request). The top-bar toggle, the per-row tenant badges and the
 * tenant facets of the aggregated lists all read these two things.
 */
import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { AGGREGATED_SCOPE, getTenantScope, setTenantScope } from "./queryClient";

export interface AggregationScopeTenant {
  tenantId: string;
  tenantName: string;
  /** 1 for a direct child of the home tenant. */
  depth: number;
  access: "manage" | "triage";
}

export interface AggregationScopeInfo {
  /** Something aggregates to the tenant this user reads from. */
  available: boolean;
  /** This request itself was answered in the aggregated view. */
  active: boolean;
  reason?: "switched" | "all_tenants";
  homeTenantId: string | null;
  homeTenantName: string | null;
  /** The aggregating tenants, home excluded — never one below a link with aggregation off. */
  tenants: AggregationScopeTenant[];
}

export const AGGREGATION_SCOPE_QUERY_KEY = ["/api/tenant-hierarchy/aggregation-scope"];

/**
 * The scope, through the app's own query function (tenant headers included).
 * With the aggregated view on, this call carries the header like every other:
 * if the server refuses it (nothing aggregates any more, the estate changed),
 * queryClient.ts leaves the view and the refetch runs without it — so the
 * answer is always the single-tenant truth: available or not, and who.
 */
export function useAggregationScope(enabled = true) {
  return useQuery<AggregationScopeInfo>({
    queryKey: AGGREGATION_SCOPE_QUERY_KEY,
    staleTime: 60_000,
    retry: false,
    enabled,
  });
}

/** The browser-local choice, kept in sync across the components that show it. */
export function useTenantScopeMode(): ["" | typeof AGGREGATED_SCOPE, (mode: "" | typeof AGGREGATED_SCOPE) => void] {
  const [mode, setMode] = useState<"" | typeof AGGREGATED_SCOPE>(() => getTenantScope());
  useEffect(() => {
    const sync = () => setMode(getTenantScope());
    window.addEventListener("exsiem:tenant-scope", sync);
    window.addEventListener("storage", sync);
    return () => { window.removeEventListener("exsiem:tenant-scope", sync); window.removeEventListener("storage", sync); };
  }, []);
  return [mode, (m) => { setTenantScope(m); setMode(m); }];
}

/** True while the aggregated view is on AND the server says it is available here. */
export function useAggregatedView(): { on: boolean; scope: AggregationScopeInfo | undefined } {
  const [mode] = useTenantScopeMode();
  const { data } = useAggregationScope();
  return { on: mode === AGGREGATED_SCOPE && !!data?.available, scope: data };
}

/** The `?scopeTenant=` value for a list narrowed to one tenant of the set ("" = the whole set). */
export function scopeTenantParam(value: string): string {
  return value && value !== "all" ? value : "";
}

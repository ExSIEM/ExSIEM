/**
 * CC-03 (Hotfix Bug Assessment, 2026-10-01, severity Medium) — which tenant
 * the ai-search-available check should ask about.
 *
 * performAiLogSearch's sweep branch (server/routes.ts) resolves natural-
 * language translation ONCE, against `(req as any).tenantId ?? validTenants[0].id`
 * — the request's own tenant (from the global X-Selected-Tenant view), or,
 * only when that's null (a superadmin viewing the cross-tenant aggregate),
 * the FIRST tenant in the page's own custom sweep selection. The
 * availability check must ask about that same tenant, or it answers a
 * different tenant's question: a superadmin viewing "All tenants" while
 * sweeping specific tenants could see "AI unavailable" (no platform-wide
 * model) while the sweep itself would actually run translation against the
 * first swept tenant's own configured model, or the reverse.
 *
 * The global tenant-view header already governs every other case — and a
 * switch there drops the whole query cache (see queryClient.setSelectedTenant),
 * so a plain tenant-view change needs no special handling here. This hint
 * only matters for the one case the header alone can't name: aggregate view
 * plus a page-local custom sweep.
 */
export function aiAvailabilityTenantHint(opts: {
  isSuperAdmin: boolean;
  viewingAllTenants: boolean;
  tenantScope: "current" | "all" | "custom";
  selectedTenants: Iterable<string>;
}): string | undefined {
  if (!opts.isSuperAdmin || !opts.viewingAllTenants || opts.tenantScope !== "custom") return undefined;
  const first = Array.from(opts.selectedTenants)[0];
  return first || undefined;
}

/**
 * The request headers useAiSearchAvailable actually sends: a hint (when
 * given by aiAvailabilityTenantHint above) overrides the globally selected
 * tenant for just this one check, otherwise the normal global scope applies
 * — pulled out as its own pure function so the override can be proven
 * directly, not just inferred from a passing live HTTP call.
 */
export function aiAvailabilityHeaders(tenantHint: string | undefined, globallySelectedTenant: string): Record<string, string> {
  const sel = tenantHint || globallySelectedTenant;
  const headers: Record<string, string> = { "X-Requested-With": "XMLHttpRequest" };
  if (sel) headers["X-Selected-Tenant"] = sel;
  return headers;
}

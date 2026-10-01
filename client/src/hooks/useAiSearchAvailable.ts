/**
 * Is AI-assisted log search actually usable for this tenant/user right now?
 *
 * Log Search's "Ask AI" natural-language box used to always render, whether
 * or not a model was configured — a query typed there silently fell back to
 * a keyword heuristic and only told the analyst AFTER the search ran (an
 * amber "AI model unavailable" banner). Backed by GET
 * /api/logs/ai-search-available, which resolves the SAME client
 * aiModelProvider.getClientForTask would pick for a "log_search" call
 * (task assignment, per-user ACL, env-key fallback all included) AND the
 * same monthly token budget aiModelProvider.chat() enforces on every real
 * call, so the answer here matches what a real search would actually do.
 *
 * CC-03 (Hotfix Bug Assessment, 2026-10-01, severity Medium) — scope: an
 * optional `tenantHint` overrides which tenant the check asks about, for the
 * one case the global tenant-view header can't name on its own (a
 * superadmin viewing the cross-tenant aggregate while running a page-local
 * custom sweep — see lib/aiSearchTenantScope.ts). Passing a different hint
 * changes the cache key, so switching the hint always refetches instead of
 * serving a stale answer for the wrong tenant.
 */
import { useQuery } from "@tanstack/react-query";
import { fetchWithTimeout, getSelectedTenant } from "@/lib/queryClient";
import { aiAvailabilityHeaders } from "@/lib/aiSearchTenantScope";

const AI_AVAILABILITY_TIMEOUT_MS = 15_000;

export function useAiSearchAvailable(tenantHint?: string) {
  const { data, isLoading } = useQuery<{ available: boolean }>({
    queryKey: ["/api/logs/ai-search-available", tenantHint ?? null],
    queryFn: async ({ signal }) => {
      const res = await fetchWithTimeout(
        "/api/logs/ai-search-available",
        { headers: aiAvailabilityHeaders(tenantHint, getSelectedTenant()), credentials: "include" },
        AI_AVAILABILITY_TIMEOUT_MS,
        signal,
      );
      if (!res.ok) return { available: false };
      const contentType = res.headers.get("content-type");
      if (!contentType?.includes("application/json")) return { available: false };
      return res.json();
    },
    staleTime: 60_000,
  });
  return { available: data?.available ?? false, loading: isLoading };
}

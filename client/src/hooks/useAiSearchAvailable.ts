/**
 * Is AI-assisted log search actually usable for this tenant/user right now?
 *
 * Log Search's "Ask AI" natural-language box used to always render, whether
 * or not a model was configured — a query typed there silently fell back to
 * a keyword heuristic and only told the analyst AFTER the search ran (an
 * amber "AI model unavailable" banner). Backed by GET
 * /api/logs/ai-search-available, which resolves the SAME client
 * aiModelProvider.getClientForTask would pick for a "log_search" call
 * (task assignment, per-user ACL, env-key fallback all included), so the
 * answer here matches what a real search would actually do.
 */
import { useQuery } from "@tanstack/react-query";

export function useAiSearchAvailable() {
  const { data, isLoading } = useQuery<{ available: boolean }>({
    queryKey: ["/api/logs/ai-search-available"],
    staleTime: 60_000,
  });
  return { available: data?.available ?? false, loading: isLoading };
}

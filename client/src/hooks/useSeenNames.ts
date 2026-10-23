/**
 * The host or user names this tenant has seen that contain what was typed —
 * for Log Search's dropdowns (GET /api/logs/suggest, server/observedValues.ts).
 * Debounced, so a fast typist asks once per pause rather than once per key, and
 * cached briefly per prefix by the query client.
 */
import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { suggestUrl, type SeenName, type ValueKind } from "@/lib/searchSuggestions";

export const SEEN_NAMES_DEBOUNCE_MS = 150;

export function useSeenNames(kind: ValueKind | null, partial: string, enabled: boolean, limit = 8): SeenName[] {
  const [debounced, setDebounced] = useState(partial);
  useEffect(() => {
    const t = setTimeout(() => setDebounced(partial), SEEN_NAMES_DEBOUNCE_MS);
    return () => clearTimeout(t);
  }, [partial]);
  const { data } = useQuery<{ suggestions: SeenName[] }>({
    queryKey: [suggestUrl(kind ?? "host", debounced, limit)],
    enabled: enabled && kind !== null,
    staleTime: 15_000,
    retry: false,
  });
  const names = data?.suggestions ?? [];
  // The answer may be for a prefix a keystroke behind; never offer a name
  // that no longer contains what is typed now.
  const now = partial.toLowerCase();
  return enabled && kind ? names.filter((n) => n.value.toLowerCase().includes(now)) : [];
}

/**
 * Display masking for AI model rows.
 *
 * A model's custom `headers` is an operator-supplied bag spread into the outbound
 * request, so it routinely carries credentials (Authorization, X-Api-Key,
 * bearer/gateway tokens) alongside the dedicated `apiKey` column. Every route that
 * returns a model row to a browser must mask BOTH, and every PATCH that accepts a
 * masked value back must restore the stored secret rather than overwrite it with
 * the placeholder. This lived inline in routes.ts while the /api/siem/ai-models
 * duplicate in productionSiem.ts masked apiKey only — one shared helper, so the
 * two surfaces cannot disagree again.
 */
export const AI_MODEL_MASK = "***hidden***";

export function maskModelHeaders(h: unknown): unknown {
  return h && typeof h === "object" && !Array.isArray(h)
    ? Object.fromEntries(Object.entries(h as Record<string, unknown>).map(([k, v]) => [k, v != null && v !== "" ? AI_MODEL_MASK : v]))
    : h;
}

export function maskModel<T extends { apiKey?: unknown; headers?: unknown }>(m: T): T {
  return {
    ...m,
    apiKey: m?.apiKey ? AI_MODEL_MASK : (m?.apiKey ?? null),
    headers: m?.headers ? maskModelHeaders(m.headers) : m?.headers,
  };
}

/** Replace round-tripped placeholders in `incoming` with the stored values. */
export function unmaskModelHeadersInto(incoming: unknown, stored: unknown): void {
  if (incoming && typeof incoming === "object" && !Array.isArray(incoming)) {
    const s = (stored && typeof stored === "object" ? stored : {}) as Record<string, unknown>;
    const inc = incoming as Record<string, unknown>;
    for (const k of Object.keys(inc)) {
      if (inc[k] === AI_MODEL_MASK) inc[k] = s[k];
    }
  }
}

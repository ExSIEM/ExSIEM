/**
 * Agent config resolution — pure, dependency-free deep-merge of a group
 * config TEMPLATE with an agent's own config OVERRIDES.
 *
 * An agent may belong to an agent group. The group carries a partial
 * agent-config template (shared fleet-wide defaults); the agent row carries
 * its own partial config. The EFFECTIVE config the agent pulls is the group
 * template deep-merged with the agent's overrides, where the agent-specific
 * value always wins on a conflict.
 *
 * Merge semantics (deliberate, and unit-tested in tests/agent-config-resolve):
 *   - Plain objects are merged key-by-key, recursively.
 *   - Arrays are REPLACED wholesale, never element-merged or concatenated
 *     (e.g. an agent that sets fimPaths overrides the group's fimPaths list
 *     entirely — half-inheriting a path list would be surprising and unsafe).
 *   - Scalars (string/number/boolean/null) are replaced.
 *   - An override value of `undefined` is ignored so it can't erase a
 *     group-provided value (JSON never round-trips `undefined` anyway).
 *
 * Kept pure so the machine config-pull route and the tests share exactly the
 * same code.
 *
 * #StumpIndustriesLLC;)
 */

function isPlainObject(v: any): v is Record<string, any> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function deepMerge(base: any, override: any): any {
  // Only plain objects merge; anything else means the override (when defined)
  // replaces the base outright.
  if (!isPlainObject(base) || !isPlainObject(override)) {
    return override === undefined ? base : override;
  }
  const out: Record<string, any> = { ...base };
  for (const key of Object.keys(override)) {
    const ov = override[key];
    if (ov === undefined) continue; // never erase a base value with undefined
    const bv = base[key];
    out[key] = isPlainObject(bv) && isPlainObject(ov) ? deepMerge(bv, ov) : ov;
  }
  return out;
}

/**
 * Resolve an agent's effective config: the group template deep-merged with the
 * agent's own overrides (agent wins). Either side may be null/undefined/empty.
 */
export function resolveAgentConfig(
  groupConfig: Record<string, any> | null | undefined,
  agentConfig: Record<string, any> | null | undefined,
): Record<string, any> {
  const base = isPlainObject(groupConfig) ? groupConfig : {};
  const over = isPlainObject(agentConfig) ? agentConfig : {};
  return deepMerge(base, over);
}

/**
 * The effective configUpdatedAt an agent compares against to decide whether to
 * re-pull: the MAX of its own configUpdatedAt and its group's (if any). Bumping
 * either the agent config or the group template therefore triggers a re-pull.
 * Returns an ISO string, or null when neither is set.
 */
export function effectiveConfigUpdatedAt(
  agentUpdatedAt: Date | string | null | undefined,
  groupUpdatedAt: Date | string | null | undefined,
): string | null {
  const toMs = (v: Date | string | null | undefined): number => {
    if (v == null) return NaN;
    const t = v instanceof Date ? v.getTime() : new Date(v).getTime();
    return Number.isFinite(t) ? t : NaN;
  };
  const a = toMs(agentUpdatedAt);
  const g = toMs(groupUpdatedAt);
  if (Number.isNaN(a) && Number.isNaN(g)) return null;
  const maxMs = Math.max(Number.isNaN(a) ? -Infinity : a, Number.isNaN(g) ? -Infinity : g);
  return new Date(maxMs).toISOString();
}

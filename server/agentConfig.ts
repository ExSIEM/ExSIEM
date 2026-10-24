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
 * SIGNING. The resolved document is the one instruction the server sends an
 * agent on EVERY heartbeat, and it carried nothing the agent could check: a
 * pinned agent verified every manifest and action and then applied whatever
 * GET /api/agents/config returned. signAgentConfig() puts the same Ed25519
 * signature on it (server/agentSigning.ts) over
 *
 *     agentId | config | sha256(canonical JSON of the document) | configUpdatedAtMs
 *
 * where the canonical JSON has keys sorted at every depth and no whitespace —
 * the form docs/AGENT_IDENTITY_SERVICE.md documents and canonicalParamsJson()
 * in server/agentIdentityService.ts implements; canonicalConfigJson() below
 * mirrors it byte for byte (that module imports the database, this one must
 * stay importable without it). The agent rebuilds the string from the wire
 * body with its OWN id and canonicalConfigJson in agent/exsiem-actions.js, so
 * a document signed for another agent, altered in flight or re-stamped with a
 * different configUpdatedAt does not verify there.
 *
 * #StumpIndustriesLLC;)
 */

import { createHash } from "crypto";
import { agentSigningKeyId, signAgentPayload, verifyAgentPayload } from "./agentSigning";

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
 * What every agent runs with unless its group or its own config says
 * otherwise — the layer under both.
 *
 * enableInventory: the asset inventory is what the server matches against
 * vulnerability data (server/vulnScanner.ts). It was off unless someone found
 * the switch, so an installed agent never reported a single vulnerability. An
 * agent from before this default existed also defaulted it off locally; this
 * layer is how such an agent hears the new default — the config document it
 * pulls now says so — and how the Agent Hub counts it the way it will run.
 * An explicit false, on the group or the agent, still wins.
 */
export const AGENT_FLEET_DEFAULTS: Readonly<Record<string, unknown>> = Object.freeze({
  enableInventory: true,
});

/**
 * Resolve an agent's effective config: the fleet defaults, under the group
 * template, under the agent's own overrides (agent wins). Either side may be
 * null/undefined/empty.
 */
export function resolveAgentConfig(
  groupConfig: Record<string, any> | null | undefined,
  agentConfig: Record<string, any> | null | undefined,
): Record<string, any> {
  const base = isPlainObject(groupConfig) ? groupConfig : {};
  const over = isPlainObject(agentConfig) ? agentConfig : {};
  return deepMerge(deepMerge({ ...AGENT_FLEET_DEFAULTS }, base), over);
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

/**
 * Is the endpoint's live-query worker actually armed? (B56-AGENT-002)
 *
 * The agent arms its query poll loop only when the effective config says so —
 * `if (config.enableLiveQuery) setManagedInterval("livequery", …)` — and the
 * capability is `defaultOn: false` (shared/agentCapabilities.ts). So an agent
 * that has never been configured does NOT collect queries, and a query queued
 * for it sits pending until it expires. The Agents page offered "View Activity"
 * for every active agent and reported "the agent will answer on its next poll",
 * which is a promise the endpoint had not been asked to keep.
 *
 * Resolved from the same group-template + agent-override merge the agent itself
 * pulls, so a group that enables live query counts for its members — the check
 * must never be made against the agent's own partial config alone.
 */
export function isLiveQueryEnabled(
  groupConfig: Record<string, any> | null | undefined,
  agentConfig: Record<string, any> | null | undefined,
): boolean {
  return resolveAgentConfig(groupConfig, agentConfig).enableLiveQuery === true;
}

// ── Signed config document ───────────────────────────────────────────────────

/**
 * Canonical JSON: keys sorted at every depth (plain `.sort()`, UTF-16 code unit
 * order), no whitespace, arrays in order, `undefined` members dropped, a value
 * with toJSON() (a Date) serialised through it. MUST stay byte-identical to
 * canonicalParamsJson() in server/agentIdentityService.ts and to
 * canonicalConfigJson() in agent/exsiem-actions.js — the gate holds all three
 * to one fixture.
 */
export function canonicalConfigJson(value: unknown): string {
  if (value !== null && typeof value === "object" && typeof (value as any).toJSON === "function") {
    return canonicalConfigJson((value as any).toJSON());
  }
  if (value === null || typeof value !== "object") {
    const scalar = JSON.stringify(value);
    return scalar === undefined ? "null" : scalar;
  }
  if (Array.isArray(value)) return `[${value.map(canonicalConfigJson).join(",")}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalConfigJson(obj[k])}`).join(",")}}`;
}

/** sha256 (hex) of the canonical JSON of a config document. */
export function configDocumentHash(config: Record<string, any> | null | undefined): string {
  return createHash("sha256").update(canonicalConfigJson(config ?? {}), "utf8").digest("hex");
}

/**
 * configUpdatedAt as integer milliseconds, or null when there is none. The
 * signature binds the INSTANT, not the spelling: the server holds a Date, the
 * agent receives the ISO string res.json made of it, and both resolve to the
 * same number.
 */
export function configUpdatedAtMs(value: Date | string | number | null | undefined): number | null {
  if (value == null || value === "") return null;
  const t = value instanceof Date ? value.getTime() : typeof value === "number" ? value : new Date(value).getTime();
  return Number.isFinite(t) ? t : null;
}

export interface AgentConfigSignatureInput {
  agentId: string;
  config: Record<string, any> | null | undefined;
  configUpdatedAt: Date | string | number | null | undefined;
}

/** The string the config-document signature covers. */
export function canonicalAgentConfigPayload(input: AgentConfigSignatureInput): string {
  const ms = configUpdatedAtMs(input.configUpdatedAt);
  return [String(input.agentId), "config", configDocumentHash(input.config), ms === null ? "none" : String(ms)].join("|");
}

/**
 * What GET /api/agents/config attaches beside the untouched `config` and
 * `configUpdatedAt` fields: the Ed25519 signature and the id of the key that
 * made it, so an agent pinning another key can say which one signed.
 */
export function signAgentConfig(input: AgentConfigSignatureInput): { sigEd25519: string; signingKeyId: string } {
  return { sigEd25519: signAgentPayload(canonicalAgentConfigPayload(input)), signingKeyId: agentSigningKeyId() };
}

/** Server-side check of a config-document signature (the gate's oracle; the agent has its own). */
export function verifyAgentConfigSignature(input: AgentConfigSignatureInput, sigEd25519: string | null | undefined, publicKeyBase64?: string): boolean {
  return verifyAgentPayload(canonicalAgentConfigPayload(input), sigEd25519, publicKeyBase64);
}

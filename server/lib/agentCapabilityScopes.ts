/**
 * API-key scopes for the AI agent's side-effecting capabilities (AC-02).
 * Dependency-free: imported by server/aiAgentIdentity.ts (grant resolution) and
 * server/mcpServer.ts (which tools an MCP client is offered).
 * aiAgentIdentity's catalogue-coverage test keeps this table's keys in step
 * with SIDE_EFFECT_CAPABILITIES.
 */
/**
 * The API-key action scope each capability needs (AC-02). A key's role bounds
 * what it may do; its explicit scope list narrows that further, and the agent
 * and MCP surfaces must honour it exactly as the direct REST routes do:
 *   • containment (block_ip, isolate_host) and running a playbook are the
 *     /api/block-ip, /api/isolate-host and SOAR-execute boundary —
 *     respond:actions or manage:soar;
 *   • drafting a playbook is authoring — manage:soar (respond:actions may
 *     trigger a playbook but never author one);
 *   • opening a ticket creates an offense — write:offenses;
 *   • an agent live query is POST /api/agents/:id/queries, which a key reaches
 *     only with an /api/agents read scope (read:agents | manage:config) AND a
 *     write-capable scope — manage:config is the one scope that is both.
 * A use:ai / manage:ai key reaches the AI endpoints; it does not by itself carry
 * the authority to act. A capability missing from this table is refused to
 * every restricted key (fail closed).
 */
export const CAPABILITY_API_KEY_SCOPES: Readonly<Record<string, readonly string[]>> = {
  block_ip: ["respond:actions", "manage:soar"],
  isolate_host: ["respond:actions", "manage:soar"],
  run_playbook: ["respond:actions", "manage:soar"],
  draft_response_playbook: ["manage:soar"],
  create_ticket: ["write:offenses"],
  agent_live_query: ["manage:config"],
};

/**
 * May a caller holding `apiKeyScopes` exercise `capability`? `null`/`undefined`
 * = not an API-key caller (session or playbook — role governs); an empty list or
 * one holding `admin` = an unrestricted key (keyHasScope semantics).
 */
export function apiKeyScopesPermitCapability(capability: string, apiKeyScopes: readonly string[] | null | undefined): boolean {
  if (apiKeyScopes == null) return true;
  if (apiKeyScopes.length === 0 || apiKeyScopes.includes("admin")) return true;
  const needed = Object.prototype.hasOwnProperty.call(CAPABILITY_API_KEY_SCOPES, capability) ? CAPABILITY_API_KEY_SCOPES[capability] : undefined;
  if (!needed || needed.length === 0) return false;
  return needed.some((s) => apiKeyScopes.includes(s));
}

/**
 * Version 2 of the signature on what the server tells an agent to DO — an
 * active-response action or a live query.
 *
 * Version 1 (`sigEd25519`, server/activeResponse.ts canonicalActionPayload and
 * server/liveQuery.ts canonicalQueryPayload) signs
 *
 *     agentId | type | sorted params | createdAt | ttlSecs
 *
 * and nothing else. The command's own ID is not in it. A signed command
 * captured once could therefore be presented again under ANOTHER id — run a
 * second time on the same endpoint inside its TTL, or have its result reported
 * against a different action or query — and the signature still verified.
 *
 * Version 2 (`sigEd25519V2`) signs
 *
 *     "exsiem-agent-command-v2\n" + canonical JSON of
 *       { kind, id, agentId, type, params, createdAt, ttlSecs, expiresAt }
 *
 * with createdAt/expiresAt as integer milliseconds and the JSON canonical at
 * every depth (canonicalConfigJson — the form the signed config document uses).
 * `kind` ("action" | "query") keeps a signature for one channel from being
 * presented on the other. `expiresAt` is sent beside it on the wire, so the
 * agent checks an expiry the server signed rather than one it worked out.
 * There are no separators to shift: the JSON is unambiguous.
 *
 * ROLLOUT. Agents already installed in the field verify only `sigEd25519` (v1)
 * and ignore fields they do not know, so the server sends BOTH on every
 * command: v1 keeps old agents working, v2 is what a current agent requires.
 * A current agent never falls back to v1 — a command without `sigEd25519V2` is
 * refused — so a captured v1 signature is useless against it. The mirror of
 * this module on the agent is canonicalCommandPayloadV2 / verifyCommandV2 in
 * agent/exsiem-actions.js; agent/README.md ("Command signatures v2") has the operator view and the rollout.
 *
 * #StumpIndustriesLLC;)
 */

import { canonicalConfigJson } from "./agentConfig";
import { signAgentPayload, verifyAgentPayload } from "./agentSigning";

export const AGENT_COMMAND_SIG_V2 = "exsiem-agent-command-v2";

export type AgentCommandKind = "action" | "query";

export interface AgentCommandV2Input {
  kind: AgentCommandKind;
  id: string;
  agentId: string;
  /** actionType or queryType */
  type: string;
  params: Record<string, any> | null | undefined;
  createdAt: Date | string;
  ttlSecs: number;
}

function toMs(value: Date | string): number {
  const t = value instanceof Date ? value.getTime() : new Date(value).getTime();
  if (!Number.isFinite(t)) throw new Error("agent command has no valid createdAt to sign");
  return t;
}

/** The instant the command stops being valid: createdAt + ttlSecs, in ms. */
export function agentCommandExpiresAtMs(createdAt: Date | string, ttlSecs: number): number {
  return toMs(createdAt) + Number(ttlSecs) * 1000;
}

/** The exact string the v2 signature covers. */
export function canonicalAgentCommandV2(input: AgentCommandV2Input): string {
  const createdAt = toMs(input.createdAt);
  const ttlSecs = Number(input.ttlSecs);
  return `${AGENT_COMMAND_SIG_V2}\n${canonicalConfigJson({
    kind: input.kind,
    id: String(input.id),
    agentId: String(input.agentId),
    type: String(input.type),
    params: input.params ?? {},
    createdAt,
    ttlSecs,
    expiresAt: createdAt + ttlSecs * 1000,
  })}`;
}

/**
 * The fields a pending command carries for v2, added beside the v1 ones:
 * `expiresAt` (ISO) and `sigEd25519V2`. Deterministic over the stored row, so
 * a redelivery carries the same values.
 */
export function signAgentCommandV2(input: AgentCommandV2Input): { expiresAt?: string; sigEd25519V2?: string } {
  // A row with no usable createdAt/ttlSecs gets no v2 fields: a current agent
  // then refuses THAT command and reports why, instead of the whole poll
  // failing for every command queued behind it.
  const expires = (() => { try { return agentCommandExpiresAtMs(input.createdAt, input.ttlSecs); } catch { return NaN; } })();
  if (!Number.isFinite(expires) || !(Number(input.ttlSecs) > 0)) return {};
  return {
    expiresAt: new Date(expires).toISOString(),
    sigEd25519V2: signAgentPayload(canonicalAgentCommandV2(input)),
  };
}

/** Server-side check of a v2 signature (tests; defaults to this server's key). */
export function verifyAgentCommandV2(input: AgentCommandV2Input, sigEd25519V2: string | null | undefined, publicKeyBase64?: string): boolean {
  try {
    return verifyAgentPayload(canonicalAgentCommandV2(input), sigEd25519V2, publicKeyBase64);
  } catch {
    return false;
  }
}

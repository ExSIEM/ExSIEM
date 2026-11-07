/**
 * ExSIEM — identity, least privilege and provenance for the AI investigator.
 *
 * `agenticAI.investigate()` runs an LLM planner over a 20-action catalogue.
 * Four of those actions change the world: block_ip, isolate_host, create_ticket,
 * run_playbook. The whole authorization boundary for all four was one flag:
 *
 *     if (action.sideEffect && !context.allowResponseActions) { …propose only… }
 *
 * set once per request as `req.body.allowResponseActions === true && role >= admin`.
 * That is AMBIENT authority: an admin who opts in so the agent can open a ticket
 * has, in the same breath, authorised it to isolate a host — off a plan produced
 * by a model that can be steered by attacker-authored text pasted into the query.
 * The existing guard is fail-closed and correct as far as it goes; what it lacks
 * is granularity and any record of who granted what to which run.
 *
 * This module supplies three things, in the vocabulary of the agent-identity
 * model this platform is adopting:
 *
 *   IDENTITY      Every investigate() call gets an instance identity — a run id,
 *                 the agent type + platform version, the model actually used, the
 *                 accountable principal (user, role, tenant), and an expiry.
 *   AUTHORIZATION Capabilities are granted PER ACTION and explicitly, never
 *                 ambiently. A grant covers exactly the action names asked for,
 *                 is bounded by the caller's role, and dies with the run.
 *   PROVENANCE    Every side-effecting attempt — permitted AND refused — is bound
 *                 to a signed record naming the run, the principal, the capability
 *                 grant and a hash of the parameters.
 *
 * ── What the signature does and does not prove ──────────────────────────────
 *
 * The HMAC uses the SERVER's secret (the same trust anchor as active-response
 * signatures — one server secret, one signing path), not a key held by the agent.
 * So it makes the provenance record TAMPER-EVIDENT and binds action → run →
 * principal → grant. It does NOT attest the model runtime: anything executing
 * inside this process could produce the same signature. Genuine runtime
 * attestation needs a key the server side cannot mint, which is an open problem
 * when the agent shares an address space with its verifier. Claiming otherwise
 * would be exactly the kind of unearned assurance this codebase keeps removing,
 * so the scope is stated here rather than implied.
 */
import { randomUUID, createHash, timingSafeEqual } from "crypto";
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { agentSecretHmac, canonicalizeParams } from "./activeResponse";
import { CAPABILITY_API_KEY_SCOPES, apiKeyScopesPermitCapability } from "./lib/agentCapabilityScopes";

/** Agent type identity — the "what is this thing" layer. Stable per deployment. */
export const AI_AGENT_TYPE = "exsiem-investigator";

function readPlatformVersion(): string {
  try {
    const here = dirname(fileURLToPath(import.meta.url));
    return readFileSync(join(here, "..", "VERSION"), "utf8").trim() || "unknown";
  } catch {
    return "unknown";
  }
}
export const AI_AGENT_VERSION = readPlatformVersion();

/**
 * The state-changing actions in the catalogue. Kept here as the authorization
 * vocabulary; `assertCatalogueCoverage` (below) is called by the test to prove
 * this list still matches every `sideEffect: true` action in agenticAI, so a new
 * side-effecting action cannot be added and silently fall outside the model.
 */
export const SIDE_EFFECT_CAPABILITIES = [
  "block_ip",
  "isolate_host",
  "create_ticket",
  "run_playbook",
  "draft_response_playbook",
  "agent_live_query",
] as const;
export type SideEffectCapability = (typeof SIDE_EFFECT_CAPABILITIES)[number];

/**
 * Minimum role per capability. Opening a ticket is ordinary analyst work;
 * cutting a host off the network is not. The old single boolean forced both to
 * the same bar, which meant the cautious choice (admin) for everything and, once
 * granted, no distinction at all.
 */
const CAPABILITY_MIN_ROLE: Record<SideEffectCapability, "analyst" | "admin"> = {
  create_ticket: "analyst",
  block_ip: "admin",
  isolate_host: "admin",
  run_playbook: "admin",
  // Drafting writes a playbook row, but the artifact is inert by construction:
  // saved disabled, ai-generated tagged, containment steps forced to require
  // approval, and a human must enable it. Same blast radius as create_ticket.
  draft_response_playbook: "analyst",
  // Asking a host a live question reads privileged state off an endpoint
  // (process list, connections, files) through the same channel the Fleet Query
  // page uses — admin there, admin here.
  agent_live_query: "admin",
};

/** The minimum role a capability needs, or null for a name that is not grantable. */
export function capabilityMinRole(name: string): "analyst" | "admin" | null {
  return (SIDE_EFFECT_CAPABILITIES as readonly string[]).includes(name) ? CAPABILITY_MIN_ROLE[name as SideEffectCapability] : null;
}

// The API-key action scope each capability needs (AC-02) lives in a
// dependency-free module so the MCP protocol layer can apply it at offer time.
export { CAPABILITY_API_KEY_SCOPES, apiKeyScopesPermitCapability } from "./lib/agentCapabilityScopes";

const ROLE_RANK: Record<string, number> = {
  viewer: 0, readonly: 0, user: 1, analyst: 2, admin: 3, superadmin: 4,
};
function roleAtLeast(role: string | null | undefined, min: string): boolean {
  return (ROLE_RANK[String(role ?? "").toLowerCase()] ?? -1) >= (ROLE_RANK[min] ?? 99);
}

/** How long a run's capability grant stays valid. Short by design — a grant is
 *  for one investigation, not a standing permission. */
export const RUN_TTL_SECS = 600;

export interface AgentPrincipal {
  userId: string | null;
  role: string | null;
  tenantId: string;
}

export interface AgentRunIdentity {
  runId: string;
  agentType: string;
  agentVersion: string;
  /** The model that actually produced the plan; null until planning resolves it. */
  modelId: string | null;
  principal: AgentPrincipal;
  /** Exactly the capabilities this run may exercise. Empty = read-only. */
  granted: SideEffectCapability[];
  /** Hash of the granted set — the "policy hash" the provenance record binds to. */
  policyHash: string;
  issuedAt: string;
  expiresAt: string;
}

export interface GrantResolution {
  granted: SideEffectCapability[];
  /** Asked for but refused, with the reason — surfaced so a denial is never silent. */
  refused: Array<{ capability: string; reason: string }>;
}

/**
 * Resolve what a request may actually grant.
 *
 * Accepts an explicit `grantedActions: string[]`. The legacy
 * `allowResponseActions: true` is deliberately NOT honoured as a blanket grant —
 * that flag was the ambient authority being removed. It is accepted only as an
 * intent signal alongside an explicit list; on its own it grants nothing.
 */
export function resolveGrantedCapabilities(body: any, role: string | null | undefined, apiKeyScopes?: readonly string[] | null): GrantResolution {
  const granted: SideEffectCapability[] = [];
  const refused: Array<{ capability: string; reason: string }> = [];

  const raw = body?.grantedActions;
  const asked: string[] = Array.isArray(raw)
    ? raw.filter((x: any) => typeof x === "string").map((x: string) => x.trim())
    : [];

  const seen = new Set<string>();
  for (const name of asked) {
    if (!name || seen.has(name)) continue;
    seen.add(name);
    if (!(SIDE_EFFECT_CAPABILITIES as readonly string[]).includes(name)) {
      refused.push({ capability: name, reason: "not a grantable side-effecting action" });
      continue;
    }
    const cap = name as SideEffectCapability;
    const min = CAPABILITY_MIN_ROLE[cap];
    if (!roleAtLeast(role, min)) {
      refused.push({ capability: cap, reason: `requires role ${min}` });
      continue;
    }
    if (!apiKeyScopesPermitCapability(cap, apiKeyScopes)) {
      refused.push({ capability: cap, reason: `API key scope does not cover it — needs one of ${CAPABILITY_API_KEY_SCOPES[cap].join(", ")}` });
      continue;
    }
    granted.push(cap);
  }

  // Legacy callers: an `allowResponseActions: true` with no explicit list used to
  // authorise everything. Refuse it, and say why, rather than silently doing
  // nothing — a caller that quietly stops working is its own kind of defect.
  if (body?.allowResponseActions === true && asked.length === 0) {
    for (const cap of SIDE_EFFECT_CAPABILITIES) {
      refused.push({
        capability: cap,
        reason: "allowResponseActions no longer grants actions on its own — list them in grantedActions",
      });
    }
  }

  return { granted, refused };
}

/** Stable hash of the granted capability set — the run's policy identity. */
export function computePolicyHash(granted: readonly string[]): string {
  const canonical = [...granted].map((c) => String(c)).sort().join(",");
  return createHash("sha256").update(`${AI_AGENT_TYPE}|${AI_AGENT_VERSION}|${canonical}`, "utf8").digest("hex");
}

/** Mint the instance identity for one investigate() call. */
export function newAgentRun(principal: AgentPrincipal, granted: SideEffectCapability[], now: Date = new Date()): AgentRunIdentity {
  const uniq = Array.from(new Set(granted));
  return {
    runId: randomUUID(),
    agentType: AI_AGENT_TYPE,
    agentVersion: AI_AGENT_VERSION,
    modelId: null,
    principal,
    granted: uniq,
    policyHash: computePolicyHash(uniq),
    issuedAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + RUN_TTL_SECS * 1000).toISOString(),
  };
}

export type CapabilityDecision =
  | { allowed: true }
  | { allowed: false; reason: string };

/**
 * The authorization decision for ONE action in ONE run. Fail-closed on every
 * path: an unknown action, a missing identity, an expired run and an ungranted
 * capability all deny.
 */
export function checkCapability(
  identity: AgentRunIdentity | null | undefined,
  action: string,
  now: Date = new Date(),
): CapabilityDecision {
  if (!identity) return { allowed: false, reason: "no agent run identity" };
  if (!(SIDE_EFFECT_CAPABILITIES as readonly string[]).includes(action)) {
    return { allowed: false, reason: `"${action}" is not a grantable side-effecting action` };
  }
  const expires = Date.parse(identity.expiresAt);
  if (!Number.isFinite(expires) || now.getTime() > expires) {
    return { allowed: false, reason: "agent run grant has expired" };
  }
  if (computePolicyHash(identity.granted) !== identity.policyHash) {
    // The grant was mutated after issue — treat as forged, never as authority.
    return { allowed: false, reason: "capability grant does not match its policy hash" };
  }
  if (!identity.granted.includes(action as SideEffectCapability)) {
    return { allowed: false, reason: `capability "${action}" was not granted to this run` };
  }
  return { allowed: true };
}

export interface ActionProvenance {
  runId: string;
  agentType: string;
  agentVersion: string;
  modelId: string | null;
  tenantId: string;
  userId: string | null;
  role: string | null;
  action: string;
  paramsHash: string;
  policyHash: string;
  granted: string[];
  decision: "allowed" | "refused";
  reason?: string;
  at: string;
  signature: string;
}

/** Canonical string the provenance HMAC covers. Field order is part of the contract. */
export function canonicalProvenancePayload(p: Omit<ActionProvenance, "signature">): string {
  return [
    p.runId, p.agentType, p.agentVersion, p.modelId ?? "",
    p.tenantId, p.userId ?? "", p.role ?? "",
    p.action, p.paramsHash, p.policyHash, [...p.granted].sort().join(","),
    p.decision, p.reason ?? "", p.at,
  ].join("|");
}

/**
 * Build the signed provenance record for one action attempt. Params are hashed,
 * never embedded — a params blob can carry a hostname, an IP, or free text an
 * attacker authored, and the audit record must be safe to store and display.
 */
export function buildActionProvenance(
  identity: AgentRunIdentity,
  action: string,
  params: Record<string, any>,
  decision: "allowed" | "refused",
  reason?: string,
  now: Date = new Date(),
): ActionProvenance {
  const base: Omit<ActionProvenance, "signature"> = {
    runId: identity.runId,
    agentType: identity.agentType,
    agentVersion: identity.agentVersion,
    modelId: identity.modelId,
    tenantId: identity.principal.tenantId,
    userId: identity.principal.userId,
    role: identity.principal.role,
    action,
    paramsHash: createHash("sha256").update(canonicalizeParams(params || {}), "utf8").digest("hex"),
    policyHash: identity.policyHash,
    granted: identity.granted,
    decision,
    ...(reason ? { reason } : {}),
    at: now.toISOString(),
  };
  return { ...base, signature: agentSecretHmac(canonicalProvenancePayload(base)) };
}

/** Constant-time verification of a stored provenance record. */
export function verifyActionProvenance(record: ActionProvenance | null | undefined): boolean {
  if (!record?.signature) return false;
  let expected: string;
  try {
    const { signature, ...rest } = record;
    expected = agentSecretHmac(canonicalProvenancePayload(rest));
  } catch {
    return false;
  }
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(String(record.signature), "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/**
 * Test hook: the capability vocabulary must stay in step with the catalogue.
 * Returns the side-effecting action names declared in agenticAI's source that are
 * NOT covered here — a non-empty result means a new world-changing action was
 * added outside the authorization model.
 */
export function uncoveredSideEffectActions(agenticSource: string): string[] {
  const out: string[] = [];
  // Each catalogue entry is `reg({ name: "x", … sideEffect: true …})`.
  for (const m of agenticSource.matchAll(/name:\s*"([a-z_]+)"[\s\S]{0,600}?sideEffect:\s*true/g)) {
    const name = m[1];
    if (!(SIDE_EFFECT_CAPABILITIES as readonly string[]).includes(name) && !out.includes(name)) out.push(name);
  }
  return out;
}

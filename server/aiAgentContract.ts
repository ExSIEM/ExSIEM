/**
 * ExSIEM — Agent Identity System: the shared contract.
 *
 * This file is types and constants ONLY. It is the coordination point between the
 * modules that implement the identity system, so each can be built and reviewed
 * independently without drifting from the others:
 *
 *   aiAgentKeys.ts      instance key pairs (Ed25519), signing, verification
 *   aiAgentPolicy.ts    declarative policy engine (type/owner/context → actions)
 *   aiAgentService.ts   the AIS: registration, attestation tokens, status
 *   aiAgentGateway.ts   the zero-trust verification flow for every action
 *   aiAgentBehavior.ts  continuous verification from the action stream
 *
 * Already shipped and NOT redefined here:
 *   aiAgentIdentity.ts    run identity, per-action capabilities, signed provenance
 *   aiAgentRevocation.ts  containment: revoke a run, a principal, or the type
 *
 * ── THE FOUR IDENTITY LAYERS ────────────────────────────────────────────────
 * The identity presented at any moment is a BINDING of four layers, not one id:
 *   1. Agent type      what kind of thing this is — model family, version,
 *                      configuration hash. Shared by every instance of that build.
 *   2. Instance        one running agent — uuid + its own key pair, short-lived.
 *   3. Principal       the human/org accountable for having spawned it.
 *   4. Session         the goal it is currently pursuing.
 * `bindingHash()` below is what makes it a binding rather than four loose fields:
 * every attestation and every signed action commits to all four at once, so a
 * token minted for one session cannot be replayed under another.
 *
 * ── WHAT THE CRYPTOGRAPHY BUYS, AND WHAT IT DOES NOT ────────────────────────
 * Instance key pairs are Ed25519, generated at spawn. The private key never
 * leaves the process that owns the instance; the AIS stores only the public key.
 * That gives real, checkable properties:
 *   • Non-repudiation across a boundary — a verifier holding only the public key
 *     can confirm an action came from THAT instance and was not forged by another
 *     component, another tenant's agent, or a replayed request.
 *   • A genuine lifecycle — registration, expiry, re-attestation, revocation.
 *   • Binding — a signature commits to the action, its arguments, the policy in
 *     force, and all four identity layers.
 *
 * It does NOT provide runtime attestation. If the agent runtime is itself
 * compromised, whatever runs there can sign with the key it holds. Detecting that
 * a model is no longer behaving like the expected agent is a genuinely open
 * problem, and `aiAgentBehavior.ts` addresses a bounded, deterministic slice of
 * it (action-pattern anomalies), not the semantic version. Nothing in this system
 * should be described as proving the runtime is authentic — see
 * ATTESTATION_SCOPE below, which the regression gate pins verbatim.
 */
import { createHash } from "crypto";

// ── Constants ───────────────────────────────────────────────────────────────

/** Honest, machine-readable scope statement. Pinned by the regression gate so it
 *  cannot quietly become an attestation claim. */
export const ATTESTATION_SCOPE = {
  proves: [
    "the action was signed by the private key of a registered instance",
    "the action, its arguments, and all four identity layers are bound into that signature",
    "the attestation token was issued by this AIS, is unexpired, and matches the policy in force",
    "the instance, its principal, and its agent type were not revoked at decision time",
  ],
  doesNotProve: [
    "that the agent runtime holding the private key is uncompromised",
    "that the model reasoning inside that runtime is the expected one",
    "that the agent has not been prompt-injected into choosing this action",
  ],
} as const;

/** Attestation tokens are deliberately short-lived; re-attestation is silent. */
export const ATTESTATION_TTL_SECS = 300;      // 5 minutes
/** An instance registration outlives several tokens but is still bounded. */
export const INSTANCE_TTL_SECS = 3600;        // 1 hour
/** Clock skew tolerated when validating token windows. */
export const CLOCK_SKEW_SECS = 30;

// ── Layer 1: agent type ─────────────────────────────────────────────────────

export interface AgentTypeIdentity {
  /** Stable family name, e.g. "exsiem-investigator". */
  family: string;
  /** Platform/build version this instance runs. */
  version: string;
  /** Model actually backing it, when known at registration. */
  modelId: string | null;
  /**
   * Hash over the configuration that determines how it behaves — the action
   * catalogue, the system prompt identity, the policy set. Two instances with
   * different configHash are different agent TYPES even at the same version, and
   * a policy may be written against one and not the other.
   */
  configHash: string;
}

// ── Layer 2: instance ───────────────────────────────────────────────────────

export interface InstanceIdentity {
  instanceId: string;
  /** Ed25519 public key, base64url SPKI. The private half never leaves the owner. */
  publicKey: string;
  spawnedAt: string;
  expiresAt: string;
}

// ── Layer 3: principal ──────────────────────────────────────────────────────

export interface PrincipalIdentity {
  userId: string | null;
  role: string | null;
  tenantId: string;
}

// ── Layer 4: session / task ─────────────────────────────────────────────────

export interface SessionContext {
  sessionId: string;
  /** What the agent was asked to do. Hashed, never stored raw — it can contain
   *  attacker-authored text pasted into a query. */
  goalHash: string;
  /** Optional correlation to the work item this serves. */
  offenseId?: string | null;
  caseId?: string | null;
}

// ── The binding ─────────────────────────────────────────────────────────────

export interface LayeredAgentIdentity {
  type: AgentTypeIdentity;
  instance: InstanceIdentity;
  principal: PrincipalIdentity;
  session: SessionContext;
}

/**
 * The single hash that makes four layers ONE identity.
 *
 * Every attestation token and every signed action commits to this value, so a
 * token minted for (type A, instance B, principal C, session D) cannot be
 * presented for any other combination — including the same instance under a
 * different session, which is the replay a long-lived ambient token would allow.
 */
export function bindingHash(id: LayeredAgentIdentity): string {
  return createHash("sha256").update([
    id.type.family, id.type.version, id.type.modelId ?? "", id.type.configHash,
    id.instance.instanceId, id.instance.publicKey,
    id.principal.tenantId, id.principal.userId ?? "", id.principal.role ?? "",
    id.session.sessionId, id.session.goalHash,
  ].join("|"), "utf8").digest("hex");
}

// ── Attestation ─────────────────────────────────────────────────────────────

export interface AttestationToken {
  tokenId: string;
  instanceId: string;
  /** Commits to all four layers — see bindingHash. */
  binding: string;
  /** The policy this token authorises against; a policy change invalidates it. */
  policyHash: string;
  /** Capabilities in force for the token's lifetime. */
  capabilities: string[];
  issuedAt: string;
  expiresAt: string;
  /** AIS signature over the canonical token payload. */
  signature: string;
}

export type AttestationFailure =
  | "unknown_instance" | "expired" | "not_yet_valid" | "binding_mismatch"
  | "policy_mismatch" | "revoked" | "bad_signature" | "malformed";

export interface AttestationVerdict {
  valid: boolean;
  failure?: AttestationFailure;
  detail?: string;
  token?: AttestationToken;
}

// ── Policy ──────────────────────────────────────────────────────────────────

export type PolicyEffect = "allow" | "deny" | "escalate";

/**
 * A declarative rule. Absent fields mean "any". `deny` always beats `allow`, and
 * the default with no matching rule is DENY — least privilege is the floor, not
 * something a rule set has to remember to state.
 */
export interface PolicyRule {
  id: string;
  description?: string;
  /** Match on agent type family; omit for any. */
  agentFamily?: string;
  /** Match on the caller's role, as a minimum rank. */
  minRole?: string;
  /** Actions this rule speaks to. Omit for any. */
  actions?: string[];
  /** Tenant this rule is scoped to. Omit for platform-wide. */
  tenantId?: string | null;
  /** Argument constraints, evaluated against the action's params. */
  constraints?: PolicyConstraint[];
  effect: PolicyEffect;
  /** Higher wins among same-effect matches; deny still beats allow outright. */
  priority?: number;
}

export interface PolicyConstraint {
  /** Dot path into the action params, e.g. "hostname". */
  field: string;
  op: "equals" | "not_equals" | "in" | "not_in" | "matches" | "not_matches"
    | "cidr_in" | "cidr_not_in" | "max_length";
  value: any;
}

export interface PolicyDecision {
  effect: PolicyEffect;
  /** The rule that decided it, for the audit trail. */
  ruleId: string | null;
  reason: string;
}

// ── The verification flow ───────────────────────────────────────────────────

export interface VerificationRequest {
  identity: LayeredAgentIdentity;
  token: AttestationToken;
  action: string;
  params: Record<string, any>;
  /** Ed25519 signature by the instance private key over canonicalRequest(). */
  signature: string;
  /** Anti-replay: must be unique per instance within the token window. */
  nonce: string;
  requestedAt: string;
}

export type VerificationStage =
  | "present" | "verify_signature" | "check_attestation"
  | "policy" | "behavior" | "decide";

export interface VerificationResult {
  decision: "allow" | "deny" | "escalate";
  /** The stage that produced the outcome — precise, for the audit record. */
  stage: VerificationStage;
  reason: string;
  /** Populated on every path, allow or deny, so provenance is never optional. */
  binding: string;
  policyRuleId?: string | null;
  behaviorScore?: number;
}

/**
 * The exact bytes an instance signs. Field order is part of the wire contract —
 * changing it invalidates every signature, which is why it lives in the shared
 * file rather than in whichever module happens to sign first.
 */
export function canonicalRequest(req: Omit<VerificationRequest, "signature">): string {
  const sortedParams = JSON.stringify(
    Object.keys(req.params || {}).sort().reduce((o: Record<string, any>, k) => {
      o[k] = (req.params as any)[k]; return o;
    }, {}),
  );
  return [
    bindingHash(req.identity),
    req.token.tokenId,
    req.action,
    createHash("sha256").update(sortedParams, "utf8").digest("hex"),
    req.nonce,
    req.requestedAt,
  ].join("|");
}

/** The exact bytes the AIS signs when issuing a token. */
export function canonicalToken(t: Omit<AttestationToken, "signature">): string {
  return [
    t.tokenId, t.instanceId, t.binding, t.policyHash,
    [...t.capabilities].sort().join(","), t.issuedAt, t.expiresAt,
  ].join("|");
}

// ── Continuous verification ─────────────────────────────────────────────────

export type BehaviorSignalKind =
  | "refusal_burst"        // many denied actions in a short window
  | "destructive_velocity" // destructive actions far above this agent's norm
  | "novel_destructive"    // a destructive action this principal has never taken
  | "policy_probing"       // repeated attempts across distinct denied actions
  | "off_hours";           // destructive action outside the principal's pattern

export interface BehaviorSignal {
  kind: BehaviorSignalKind;
  weight: number;
  detail: string;
}

export interface BehaviorVerdict {
  /** 0 = nominal, 100 = certainly anomalous. */
  score: number;
  signals: BehaviorSignal[];
  /** Above this the gateway escalates rather than allowing. */
  escalate: boolean;
  /** Above this the gateway denies and auto-contains. */
  contain: boolean;
}

export const BEHAVIOR_ESCALATE_SCORE = 50;
export const BEHAVIOR_CONTAIN_SCORE = 80;

// ── Audit ───────────────────────────────────────────────────────────────────

export interface AgentDecisionRecord {
  decisionId: string;
  binding: string;
  instanceId: string;
  agentFamily: string;
  agentVersion: string;
  modelId: string | null;
  tenantId: string;
  userId: string | null;
  sessionId: string;
  action: string;
  paramsHash: string;
  decision: "allow" | "deny" | "escalate";
  stage: VerificationStage;
  reason: string;
  policyRuleId: string | null;
  behaviorScore: number | null;
  at: string;
  /** HMAC over the record with the server secret — tamper-evidence for the log. */
  signature: string;
}

/**
 * ExSIEM — the zero-trust verification flow for every AI-agent action.
 *
 * `aiAgentIdentity.ts` gave the investigator an identity and per-action
 * capabilities; `aiAgentRevocation.ts` gave us a way to stop one. What was still
 * missing is the thing that stands between an agent's intent and the world: a
 * single choke point that re-verifies EVERY action from scratch, trusts nothing
 * it was handed, and leaves a record whichever way it decides.
 *
 * ── ONE FUNCTION, SIX STAGES ────────────────────────────────────────────────
 * `verifyAgentAction()` is deliberately the only export that decides anything.
 * The six stages of `VerificationStage` run IN ORDER inside it:
 *
 *   1. present            identity, token, signature and nonce present and
 *                         well-formed, request fresh, params serialisable
 *   2. verify_signature   Ed25519 over canonicalRequest(), checked against the
 *                         key the AIS REGISTERED for that instance — never the
 *                         key carried in the request
 *   3. check_attestation  revocation, then validateAttestation(), then a
 *                         single-use nonce
 *   4. policy             evaluatePolicy() against the set in force
 *   5. behavior           evaluateBehavior() over this principal's recent stream
 *   6. decide             allow
 *
 * There is no exported path that reaches stage 4 without stages 1–3, which is
 * the point: a caller cannot "just check the policy". Everything a later stage
 * needs is derived from what an earlier stage authenticated — after stage 2 the
 * authoritative agent family, role and tenant come from the REGISTERED instance
 * row, not from the request body.
 *
 * ── FAIL CLOSED ─────────────────────────────────────────────────────────────
 * Every stage is wrapped: a thrown error, an unreadable dependency, an
 * unparseable field and an unavailable database all produce `deny`, tagged with
 * the stage that threw. There is no branch on which an exception becomes an
 * allow. Stage 4 (policy) is the one stage whose non-deny outcome is carried
 * forward rather than short-circuiting: a policy `escalate` still runs the
 * behaviour stage, because a run that has earned containment must be contained
 * even when the policy was only going to ask a human. Severity never decreases
 * as stages progress.
 *
 * ── NOTHING UNAUTHENTICATED STEERS ANYTHING ─────────────────────────────────
 * A `deny` is cheap to produce: a request body alone earns one. So the two side
 * effects a decision has — the row in `ai_agent_decisions` and the entry in the
 * behaviour window — are taken ONLY from outcomes that survived stage 2, and the
 * behaviour window additionally only from outcomes that judged the ACTION rather
 * than the caller's identity or this node's ability to reach its dependencies.
 * Otherwise the two sharpest tools here point the wrong way: an unauthenticated
 * body would file signed rows under a tenant it merely claimed, and a database
 * blip — which denies every action — would read as a fleet-wide behavioural
 * anomaly and auto-contain healthy agents. See emitRecord() for both, in full.
 *
 * ── WHAT THIS PROVIDES, AND WHAT IT DOES NOT ────────────────────────────────
 * Provides: authentication of the acting instance, binding of the action to all
 * four identity layers, bounded replay resistance, tenant-scoped decisions,
 * enforcement of revocation ahead of any valid token, and a tamper-evident
 * decision record for allows and denies alike.
 *
 * Does NOT provide: runtime attestation (see ATTESTATION_SCOPE in the
 * contract — anything running in the agent's process can sign with its key);
 * cross-node replay protection beyond the token TTL (the nonce store is
 * per-process, stated in aiAgentService); a durable trail of refusals that never
 * authenticated (they reach `onDecision` and the log, not the table — see
 * emitRecord); or any guarantee that the decision record reached durable
 * storage — the write is best-effort by design, so a database outage cannot
 * become an availability failure of the security decision. A failed write is
 * logged as an error, never swallowed.
 */
import { randomUUID, createHash, timingSafeEqual } from "crypto";
import { sql } from "drizzle-orm";
import { db } from "./db";
import { createChildLogger } from "./logger";
import {
  type AgentDecisionRecord,
  type AttestationToken,
  type BehaviorVerdict,
  type LayeredAgentIdentity,
  type PolicyDecision,
  type VerificationRequest,
  type VerificationResult,
  type VerificationStage,
  ATTESTATION_TTL_SECS,
  CLOCK_SKEW_SECS,
  bindingHash,
} from "./aiAgentContract";
import { agentSecretHmac, canonicalizeParams } from "./activeResponse";
import { verifyVerificationRequest } from "./aiAgentKeys";
import {
  type StoredInstance,
  getInstance,
  validateAttestation,
  consumeNonce,
} from "./aiAgentService";
import {
  type PolicyContext,
  evaluateActivePolicy,
  getActivePolicyHash,
} from "./aiAgentPolicy";
import { isRevoked, revokeAgent } from "./aiAgentRevocation";
import { evaluateBehavior, recordDecision, isDestructiveAction } from "./aiAgentBehavior";
import { computePolicyHash, type AgentRunIdentity } from "./aiAgentIdentity";

const log = createChildLogger("ai-agent-gateway");

// ── Input bounds ────────────────────────────────────────────────────────────
// Every field below is read off a request body. The caps exist so a malformed or
// hostile request is rejected in stage 1 at constant cost, before anything
// hashes, verifies or queries.

export const MAX_ACTION_LENGTH = 200;
/** Must not exceed aiAgentService's MAX_NONCE_LEN (128): a longer nonce is refused
 *  by consumeNonce() anyway, and letting it through stage 1 spends a database read,
 *  an Ed25519 verification and a full attestation validation before saying so — and
 *  then says it with the wrong reason ("already used, unusable, or could not be
 *  recorded") about a nonce that was simply too long. */
export const MAX_NONCE_LENGTH = 128;
export const MAX_SIGNATURE_LENGTH = 1024;
export const MAX_ID_LENGTH = 200;
/** How far in the past or future a `requestedAt` may sit. The token window is
 *  the real bound; this rejects obvious staleness before any crypto runs. */
export const MAX_REQUEST_AGE_MS = (ATTESTATION_TTL_SECS + CLOCK_SKEW_SECS) * 1000;
/** Reader cap for listDecisions(). */
export const MAX_DECISION_PAGE = 500;
export const DEFAULT_DECISION_PAGE = 100;

// ── Text hygiene ────────────────────────────────────────────────────────────

/**
 * Reason strings reach the audit log and operator UIs. Action names arrive in the
 * request body and are therefore attacker-INFLUENCED (an injected plan chooses
 * them), so anything quoted into a reason is stripped of control characters and
 * capped. Params are never quoted at all — they are hashed.
 */
function safeText(value: unknown, max = 120): string {
  const s = String(value ?? "").replace(/[^\x20-\x7e]/g, "?");
  return s.length > max ? `${s.slice(0, max - 3)}...` : s;
}

function isNonEmptyString(v: unknown, max: number): v is string {
  return typeof v === "string" && v.trim().length > 0 && v.length <= max;
}

/**
 * Hash of the action arguments. Params can carry a hostname, an IP, or free text
 * an attacker authored, so the audit record stores this and never the blob.
 *
 * A params object that cannot be serialised (a cycle, a throwing getter) yields a
 * fixed sentinel hash rather than an exception: this helper is also used on the
 * deny path, where refusing to produce a record would mean losing the evidence of
 * the refusal. Stage 1 rejects such requests outright, so the sentinel only ever
 * appears on records built by a caller outside the flow.
 */
export const UNHASHABLE_PARAMS_SENTINEL = "\u0000unserialisable-params";

export function hashParams(params: Record<string, any> | null | undefined): string {
  let canonical: string;
  try {
    canonical = canonicalizeParams(params || {});
  } catch {
    canonical = UNHASHABLE_PARAMS_SENTINEL;
  }
  return createHash("sha256").update(canonical, "utf8").digest("hex");
}

// ── Decision records ────────────────────────────────────────────────────────

/**
 * Canonical string the decision HMAC covers. Field order is part of the contract
 * for this record — changing it invalidates every stored signature, so it lives
 * next to the builder and the verifier and nowhere else.
 *
 * Every field is LENGTH-PREFIXED rather than joined on a bare separator, and the
 * reason is not cosmetic. Several of these fields are free text that arrives from
 * a request body: `action` is `req.action.trim()`, checked only for length, and
 * `reason` quotes a `safeText()` rendering of it — safeText strips control
 * characters but NOT "|". Under a bare "|" join, the field lists
 * (action "isolate_host|a1b2", paramsHash "c3d4") and
 * (action "isolate_host",      paramsHash "a1b2|c3d4")
 * produce the SAME canonical string and therefore the SAME HMAC. An edit in the
 * database that only moves a separator between two adjacent columns — rewriting
 * which action the record says was attempted — would then still verify, which is
 * exactly the thing the tamper-evidence claim below promises to catch. A length
 * prefix makes each field self-delimiting, so the mapping from record to bytes is
 * injective and no re-partitioning is possible.
 */
const DECISION_PAYLOAD_VERSION = "aiAgentGateway.decision.v2";

/** `<byte-length-in-UTF-16-units>:<value>` — self-delimiting, so no value can
 *  impersonate the boundary that follows it. */
function lenPrefixed(value: unknown): string {
  const s = String(value ?? "");
  return `${s.length}:${s}`;
}

export function canonicalDecisionPayload(r: Omit<AgentDecisionRecord, "signature">): string {
  return [
    DECISION_PAYLOAD_VERSION,
    r.decisionId, r.binding, r.instanceId,
    r.agentFamily, r.agentVersion, r.modelId ?? "",
    r.tenantId, r.userId ?? "", r.sessionId,
    r.action, r.paramsHash,
    r.decision, r.stage, r.reason,
    r.policyRuleId ?? "",
    r.behaviorScore === null || r.behaviorScore === undefined ? "" : String(r.behaviorScore),
    r.at,
  ].map(lenPrefixed).join("|");
}

export interface DecisionRecordInput {
  binding: string;
  instanceId: string;
  agentFamily: string;
  agentVersion: string;
  modelId: string | null;
  tenantId: string;
  userId: string | null;
  sessionId: string;
  action: string;
  params: Record<string, any>;
  decision: "allow" | "deny" | "escalate";
  stage: VerificationStage;
  reason: string;
  policyRuleId: string | null;
  behaviorScore: number | null;
}

/**
 * Build the signed record for ONE outcome — allow and deny alike. The HMAC uses
 * the server secret (the same trust anchor as active-response and provenance
 * signatures: one server secret, one signing path), so the record is
 * TAMPER-EVIDENT: an edit in the database is detectable. It is not proof of
 * origin against this server itself — anything executing in this process could
 * mint the same signature. That limit is inherent to a verifier sharing an
 * address space with the thing it verifies, and is stated rather than implied.
 */
export function buildDecisionRecord(
  input: DecisionRecordInput,
  now: Date = new Date(),
): AgentDecisionRecord {
  const base: Omit<AgentDecisionRecord, "signature"> = {
    decisionId: randomUUID(),
    binding: input.binding,
    instanceId: input.instanceId,
    agentFamily: input.agentFamily,
    agentVersion: input.agentVersion,
    modelId: input.modelId,
    tenantId: input.tenantId,
    userId: input.userId,
    sessionId: input.sessionId,
    action: input.action,
    paramsHash: hashParams(input.params),
    decision: input.decision,
    stage: input.stage,
    reason: input.reason,
    policyRuleId: input.policyRuleId,
    behaviorScore: input.behaviorScore,
    at: now.toISOString(),
  };
  return { ...base, signature: agentSecretHmac(canonicalDecisionPayload(base)) };
}

/**
 * Constant-time verification of a stored decision record. Returns false — never
 * throws — on a missing record, a missing signature, or an unavailable server
 * secret: being unable to check tamper-evidence is not evidence of integrity.
 */
export function verifyDecisionRecord(record: AgentDecisionRecord | null | undefined): boolean {
  if (!record?.signature || typeof record.signature !== "string") return false;
  let expected: string;
  try {
    const { signature, ...rest } = record;
    expected = agentSecretHmac(canonicalDecisionPayload(rest));
  } catch {
    return false;
  }
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(record.signature, "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

// ── Durable audit trail ─────────────────────────────────────────────────────
// Self-creating, in the style of ai_agent_revocations: this table carries no
// drizzle schema and therefore needs no migration to land.

const ENSURE_TABLE = sql`
  CREATE TABLE IF NOT EXISTS ai_agent_decisions (
    decision_id TEXT PRIMARY KEY,
    binding TEXT NOT NULL,
    instance_id TEXT NOT NULL,
    agent_family TEXT NOT NULL,
    agent_version TEXT NOT NULL,
    model_id TEXT,
    tenant_id TEXT NOT NULL,
    user_id TEXT,
    session_id TEXT NOT NULL,
    action TEXT NOT NULL,
    params_hash TEXT NOT NULL,
    decision TEXT NOT NULL,
    stage TEXT NOT NULL,
    reason TEXT NOT NULL,
    policy_rule_id TEXT,
    behavior_score DOUBLE PRECISION,
    at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    signature TEXT NOT NULL
  )
`;
const ENSURE_INDEX = sql`
  CREATE INDEX IF NOT EXISTS idx_ai_agent_decisions_tenant_at
    ON ai_agent_decisions (tenant_id, at DESC)
`;

export async function ensureDecisionTable(): Promise<void> {
  await db.execute(ENSURE_TABLE);
  // The index is an optimisation for the reader; correctness never depends on it.
  await db.execute(ENSURE_INDEX).catch((err: any) => {
    log.warn(`ai_agent_decisions index creation skipped: ${err?.message ?? String(err)}`);
  });
}

/** Memoised so the write path issues DDL once, not once per decision. Cleared on
 *  failure so a transient database outage does not permanently wedge the writer. */
let tableReady: Promise<void> | null = null;
function decisionTableReady(): Promise<void> {
  if (!tableReady) {
    tableReady = ensureDecisionTable().catch((err) => { tableReady = null; throw err; });
  }
  return tableReady;
}

/** Test sink: when set, records go here instead of the database. */
let testSink: AgentDecisionRecord[] | null = null;

/**
 * Persist one record. Best-effort by contract: returns false and logs on failure
 * rather than throwing, because the security decision has already been made and
 * an audit-write outage must not turn into a denial of service. The error IS
 * logged at error level — a silently dropped audit record is its own defect.
 */
export async function persistDecision(record: AgentDecisionRecord): Promise<boolean> {
  if (testSink) { testSink.push(record); return true; }
  try {
    await decisionTableReady();
    await db.execute(sql`
      INSERT INTO ai_agent_decisions (
        decision_id, binding, instance_id, agent_family, agent_version, model_id,
        tenant_id, user_id, session_id, action, params_hash,
        decision, stage, reason, policy_rule_id, behavior_score, at, signature
      ) VALUES (
        ${record.decisionId}, ${record.binding}, ${record.instanceId},
        ${record.agentFamily}, ${record.agentVersion}, ${record.modelId},
        ${record.tenantId}, ${record.userId}, ${record.sessionId},
        ${record.action}, ${record.paramsHash},
        ${record.decision}, ${record.stage}, ${record.reason},
        ${record.policyRuleId}, ${record.behaviorScore}, ${record.at}, ${record.signature}
      )
      ON CONFLICT (decision_id) DO NOTHING
    `);
    return true;
  } catch (err: any) {
    log.error(`agent decision record write failed: ${err?.message ?? String(err)}`, {
      decisionId: record.decisionId, decision: record.decision, stage: record.stage,
    });
    return false;
  }
}

/**
 * Read the decision trail for ONE tenant. Refuses to run without a tenant, so
 * there is no call shape that reads across tenants, and the page size is capped
 * so a caller cannot ask for the whole table.
 */
export async function listDecisions(
  tenantId: string,
  limit: number = DEFAULT_DECISION_PAGE,
): Promise<AgentDecisionRecord[]> {
  const tid = typeof tenantId === "string" ? tenantId.trim() : "";
  if (!tid) throw new Error("listDecisions requires a tenantId");
  const n = Number.isFinite(limit) ? Math.min(Math.max(Math.floor(limit), 1), MAX_DECISION_PAGE) : DEFAULT_DECISION_PAGE;

  if (testSink) {
    return testSink.filter((r) => r.tenantId === tid).slice(-n).reverse();
  }
  await decisionTableReady();
  const res: any = await db.execute(sql`
    SELECT decision_id, binding, instance_id, agent_family, agent_version, model_id,
           tenant_id, user_id, session_id, action, params_hash,
           decision, stage, reason, policy_rule_id, behavior_score, at, signature
    FROM ai_agent_decisions
    WHERE tenant_id = ${tid}
    ORDER BY at DESC
    LIMIT ${n}
  `);
  return ((res.rows ?? res ?? []) as any[]).map((r) => ({
    decisionId: String(r.decision_id),
    binding: String(r.binding),
    instanceId: String(r.instance_id),
    agentFamily: String(r.agent_family),
    agentVersion: String(r.agent_version),
    modelId: r.model_id ?? null,
    tenantId: String(r.tenant_id),
    userId: r.user_id ?? null,
    sessionId: String(r.session_id),
    action: String(r.action),
    paramsHash: String(r.params_hash),
    decision: r.decision as AgentDecisionRecord["decision"],
    stage: r.stage as VerificationStage,
    reason: String(r.reason),
    policyRuleId: r.policy_rule_id ?? null,
    behaviorScore: r.behavior_score === null || r.behavior_score === undefined ? null : Number(r.behavior_score),
    at: new Date(r.at).toISOString(),
    signature: String(r.signature),
  }));
}

// ── The flow ────────────────────────────────────────────────────────────────

export interface VerifyOptions {
  /** Injectable clock. */
  now?: Date;
  /** Attribution written onto an auto-containment revocation. */
  containedBy?: string | null;
  /** Write the decision record durably. Default true; the write never blocks the
   *  returned decision unless `awaitPersist` is also set. */
  persist?: boolean;
  /** Await the audit write before returning. Off by default — a test wants
   *  determinism, a request path does not want to wait on the audit table. */
  awaitPersist?: boolean;
  /** Synchronous hook receiving the signed record for every outcome. Errors it
   *  throws are swallowed: an audit consumer cannot veto a decision. */
  onDecision?: (record: AgentDecisionRecord) => void;
}

/** What each stage carries forward once it has authenticated something. */
interface FlowState {
  binding: string;
  instanceId: string;
  tenantId: string;
  userId: string | null;
  sessionId: string;
  agentFamily: string;
  agentVersion: string;
  modelId: string | null;
  action: string;
  params: Record<string, any>;
  policyRuleId: string | null;
  behaviorScore: number | null;
  /**
   * Stage 2 verified the signature against the REGISTERED key, so tenantId,
   * userId, agentFamily and agentVersion are now the row's rather than the request
   * body's claims. Until this is true every one of those fields is attacker-chosen
   * and must not be written into a tenant-scoped table or used as a window key.
   */
  authenticated: boolean;
  /**
   * The outcome is a judgement about the ACTION an authenticated instance asked
   * for, rather than about whether it is who it says it is or whether this node
   * could reach its dependencies. Only these outcomes are behavioural evidence —
   * see emitRecord() for the two failure modes that gate exists to stop.
   */
  evidential: boolean;
}

/**
 * Revocation subject for a registered instance. Mirrors what aiAgentService uses
 * so `run` scope keys on the instance id in both places — a revocation written by
 * this module's containment path is the same key the AIS checks at attestation.
 */
function revocationSubject(row: StoredInstance): AgentRunIdentity {
  return {
    runId: row.instanceId,
    agentType: row.agentFamily,
    agentVersion: row.agentVersion,
    modelId: row.modelId,
    principal: { userId: row.userId, role: row.role, tenantId: row.tenantId },
    granted: [],
    policyHash: computePolicyHash([]),
    issuedAt: row.spawnedAt,
    expiresAt: row.expiresAt,
  };
}

/**
 * The behaviour module keys its windows on the PRINCIPAL, not the run — a per-run
 * key would make every investigation a cold start, which is the same as switching
 * detection off. Unattended agents have no user id, so they fall back to a key
 * that is stable for the agent family; it is still tenant-scoped, because the
 * behaviour module namespaces every window by tenant.
 */
function principalKey(userId: string | null, agentFamily: string): string {
  return userId && userId.trim() ? userId.trim() : `agent:${agentFamily}`;
}

/** Read and write sides must agree exactly, or the gateway scores one window and
 *  fills another and every principal looks permanently cold. One function. */
function principalKeyFor(row: StoredInstance): string {
  return principalKey(row.userId, row.agentFamily);
}

/**
 * THE zero-trust verification flow. Six stages, in order, short-circuiting on the
 * first failure and naming the stage that produced the outcome.
 *
 * Exported as one function on purpose: there is no way to reach the policy stage
 * without having passed presence, signature and attestation, and no way to skip
 * the decision record.
 */
export async function verifyAgentAction(
  req: VerificationRequest,
  opts: VerifyOptions = {},
): Promise<VerificationResult> {
  const now = opts.now instanceof Date && Number.isFinite(opts.now.getTime()) ? opts.now : new Date();

  // Populated as stages authenticate things. Until stage 2 every value here is
  // still only CLAIMED, which is why nothing before then is used for a decision.
  const state: FlowState = {
    binding: "", instanceId: "", tenantId: "", userId: null, sessionId: "",
    agentFamily: "", agentVersion: "", modelId: null,
    action: "", params: {}, policyRuleId: null, behaviorScore: null,
    authenticated: false, evidential: false,
  };

  const finish = (
    decision: "allow" | "deny" | "escalate",
    stage: VerificationStage,
    reason: string,
  ): VerificationResult => {
    const result: VerificationResult = {
      decision, stage, reason,
      binding: state.binding,
      policyRuleId: state.policyRuleId,
      behaviorScore: state.behaviorScore ?? undefined,
    };
    emitRecord(state, result, now, opts);
    return result;
  };

  // ── Stage 1: present ──────────────────────────────────────────────────────
  try {
    if (!req || typeof req !== "object") return finish("deny", "present", "no verification request");

    const id = req.identity as LayeredAgentIdentity | undefined;
    if (!id || typeof id !== "object") return finish("deny", "present", "request carries no identity");
    if (!id.type || !id.instance || !id.principal || !id.session) {
      return finish("deny", "present", "identity is missing one of the four layers");
    }
    if (!isNonEmptyString(id.instance.instanceId, MAX_ID_LENGTH)) {
      return finish("deny", "present", "identity has no usable instance id");
    }
    if (!isNonEmptyString(id.instance.publicKey, MAX_SIGNATURE_LENGTH)) {
      return finish("deny", "present", "identity has no usable public key");
    }
    if (!isNonEmptyString(id.principal.tenantId, MAX_ID_LENGTH)) {
      // Every decision below this point is tenant-scoped; a request with no
      // tenant has nothing to scope to and cannot be evaluated safely.
      return finish("deny", "present", "identity has no tenant scope");
    }
    if (!isNonEmptyString(id.session.sessionId, MAX_ID_LENGTH)) {
      return finish("deny", "present", "identity has no session id");
    }
    if (!isNonEmptyString(id.type.family, MAX_ID_LENGTH)) {
      return finish("deny", "present", "identity has no agent family");
    }

    const token = req.token as AttestationToken | undefined;
    if (!token || typeof token !== "object" || !isNonEmptyString(token.tokenId, MAX_ID_LENGTH)) {
      return finish("deny", "present", "request carries no attestation token");
    }
    if (!isNonEmptyString(req.signature, MAX_SIGNATURE_LENGTH)) {
      return finish("deny", "present", "request is unsigned");
    }
    if (!isNonEmptyString(req.nonce, MAX_NONCE_LENGTH)) {
      return finish("deny", "present", "request carries no usable nonce");
    }
    if (!isNonEmptyString(req.action, MAX_ACTION_LENGTH)) {
      return finish("deny", "present", "request names no action");
    }
    if (req.params === null || req.params === undefined || typeof req.params !== "object" || Array.isArray(req.params)) {
      return finish("deny", "present", "request params are not an object");
    }

    const requestedAt = Date.parse(String(req.requestedAt));
    if (!Number.isFinite(requestedAt)) {
      return finish("deny", "present", "requestedAt is unparseable");
    }
    if (Math.abs(now.getTime() - requestedAt) > MAX_REQUEST_AGE_MS) {
      // Bounds the replay window before any crypto or database work. The token
      // window is the authoritative bound; this is the cheap outer one.
      return finish("deny", "present", "requestedAt is outside the acceptable window");
    }

    // The signed bytes hash the params, so an unserialisable blob means the
    // signature can never have been computed over it. Reject here rather than
    // letting stage 2 report it as a signature failure.
    try {
      canonicalizeParams(req.params);
    } catch {
      return finish("deny", "present", "request params are not serialisable");
    }

    state.binding = bindingHash(id);
    state.instanceId = id.instance.instanceId.trim();
    state.tenantId = id.principal.tenantId.trim();
    state.userId = typeof id.principal.userId === "string" ? id.principal.userId : null;
    state.sessionId = id.session.sessionId.trim();
    // Claimed only, until the registered row replaces them in stage 2. Recorded
    // now so a stage-2 failure still produces a record naming what was claimed.
    state.agentFamily = id.type.family.trim();
    state.agentVersion = typeof id.type.version === "string" ? id.type.version : "";
    state.modelId = typeof id.type.modelId === "string" ? id.type.modelId : null;
    state.action = req.action.trim();
    state.params = req.params;
  } catch (err: any) {
    return finish("deny", "present", `presence check failed: ${safeText(err?.message ?? err)}`);
  }

  // ── Stage 2: verify_signature ─────────────────────────────────────────────
  let row: StoredInstance;
  try {
    // Tenant-scoped read: the tenant claimed in the identity must be the tenant
    // the instance is registered under, or this resolves to nothing. The binding
    // comparison in stage 3 re-checks the same fact cryptographically; doing it
    // here as well means a cross-tenant instance id never even gets a key lookup.
    const found = await getInstance(state.instanceId, state.tenantId);
    if (!found) {
      return finish("deny", "verify_signature", "no such registered instance for this tenant");
    }
    row = found;

    // The key comes from the AIS registration, never from the request. A request
    // carries its own identity.instance.publicKey and trusting that would let
    // anyone sign with a key of their choosing.
    if (!verifyVerificationRequest(row.publicKey, req)) {
      return finish("deny", "verify_signature", "signature does not verify against the registered instance key");
    }

    // From here on the authoritative facts are the registered row's, not the
    // request's. They are equal by the time stage 3 passes (the binding commits
    // to all of them), but using the row removes any window in which a claimed
    // value could steer a decision.
    state.agentFamily = row.agentFamily;
    state.agentVersion = row.agentVersion;
    state.modelId = row.modelId;
    state.userId = row.userId;
    state.tenantId = row.tenantId;
    // Everything on `state` that identifies WHO is acting is now the registered
    // row's. Only from here is it safe to write a record into a tenant-scoped
    // table under that tenant's name — see emitRecord().
    state.authenticated = true;
  } catch (err: any) {
    return finish("deny", "verify_signature", `signature verification failed: ${safeText(err?.message ?? err)}`);
  }

  // ── Stage 3: check_attestation ────────────────────────────────────────────
  try {
    // Revocation FIRST, before the token is even considered: a revoked instance,
    // principal or agent type is denied regardless of how valid its token is, and
    // the operator reading the trail must see "revoked", not "bad token".
    // isRevoked() itself fails closed while the revocation list has never loaded.
    const rev = isRevoked(revocationSubject(row));
    if (rev.revoked) {
      return finish("deny", "check_attestation", `agent revoked (${rev.scope}): ${safeText(rev.reason ?? "no reason given")}`);
    }

    const policyHash = getActivePolicyHash();
    const verdict = await validateAttestation(req.token, req.identity, policyHash, now);
    if (!verdict.valid) {
      return finish("deny", "check_attestation", `attestation rejected (${verdict.failure ?? "unknown"}): ${safeText(verdict.detail ?? "no detail")}`);
    }

    // The token is scoped to a capability list, and that scope has to bite. A
    // token minted for ["create_ticket"] must not authorise isolate_host merely
    // because policy would permit an admin to isolate hosts — otherwise the
    // narrowest grant the AIS can issue is worth exactly as much as the widest,
    // and per-action capabilities become decoration.
    //
    // Only destructive actions are gated this way: the capability list names
    // side effects, and read-only enrichment is governed by policy alone. An
    // action that IS destructive and is absent from the list is refused here,
    // naming the token rather than the policy, because it is the grant that is
    // too narrow and re-attesting is the fix.
    if (isDestructiveAction(state.action)
        && !(Array.isArray(req.token.capabilities) && req.token.capabilities.includes(state.action))) {
      // Behavioural evidence: the instance authenticated and its token verified;
      // what failed is the ACTION it chose against the grant it holds. An agent
      // walking the boundary of its own capability list is exactly the pattern
      // policy_probing exists to count.
      state.evidential = true;
      return finish("deny", "check_attestation",
        `attestation does not carry the "${safeText(state.action)}" capability`);
    }

    // Nonce last, so an unauthenticated request cannot burn a nonce. Single use
    // per process only — cross-node replay is bounded by the token TTL, not by
    // this store. See aiAgentService's nonce documentation.
    if (!consumeNonce(state.instanceId, req.nonce, req.token.expiresAt, now)) {
      return finish("deny", "check_attestation", "nonce was already used, unusable, or could not be recorded");
    }

    // Authentication is complete. Every outcome from here on is a judgement about
    // the action itself, so every outcome from here on is behavioural evidence.
    state.evidential = true;
  } catch (err: any) {
    return finish("deny", "check_attestation", `attestation check failed: ${safeText(err?.message ?? err)}`);
  }

  // ── Stage 4: policy ───────────────────────────────────────────────────────
  let policy: PolicyDecision;
  try {
    const ctx: PolicyContext = {
      agentFamily: row.agentFamily,
      role: row.role,
      tenantId: row.tenantId,
      action: state.action,
      params: state.params,
    };
    policy = evaluateActivePolicy(ctx);
    state.policyRuleId = policy.ruleId ?? null;
  } catch (err: any) {
    return finish("deny", "policy", `policy evaluation failed: ${safeText(err?.message ?? err)}`);
  }
  if (policy.effect === "deny") {
    return finish("deny", "policy", `policy denied: ${safeText(policy.reason)}`);
  }
  // A policy `escalate` does NOT short-circuit. Containment must still be able to
  // fire on a run whose behaviour has earned it — otherwise the worst-behaved
  // runs, which are the ones policy escalates, are exactly the ones that never
  // get contained. Severity only ever increases from here.

  // ── Stage 5: behavior ─────────────────────────────────────────────────────
  let behavior: BehaviorVerdict;
  try {
    behavior = evaluateBehavior({
      tenantId: row.tenantId,
      principalKey: principalKeyFor(row),
      action: state.action,
    }, now);
    state.behaviorScore = typeof behavior.score === "number" && Number.isFinite(behavior.score)
      ? behavior.score
      : null;
  } catch (err: any) {
    return finish("deny", "behavior", `behaviour evaluation failed: ${safeText(err?.message ?? err)}`);
  }

  if (behavior.contain) {
    // Close the loop from detection to containment: revoke the run so the NEXT
    // action from this instance is refused at stage 3, not re-scored here.
    // Best-effort — a failed containment write must still deny this action, and
    // does, because the deny below is unconditional.
    const kinds = behavior.signals.map((s) => s.kind).sort().join(",") || "unspecified";
    await containRun(row, kinds, behavior.score, opts.containedBy ?? null);
    return finish("deny", "behavior", `behavioural containment: score ${Math.round(behavior.score)} from signals [${safeText(kinds)}]`);
  }
  if (behavior.escalate) {
    const kinds = behavior.signals.map((s) => s.kind).sort().join(",") || "unspecified";
    return finish("escalate", "behavior", `behavioural anomaly: score ${Math.round(behavior.score)} from signals [${safeText(kinds)}]`);
  }
  if (policy.effect === "escalate") {
    // Carried from stage 4. The stage reported is the one that produced the
    // outcome, which is policy — behaviour merely declined to make it worse.
    return finish("escalate", "policy", `policy requires human approval: ${safeText(policy.reason)}`);
  }

  // ── Stage 6: decide ───────────────────────────────────────────────────────
  if (policy.effect !== "allow") {
    // Unreachable given the branches above. Kept because a future edit to the
    // PolicyEffect union must not fall through to allow.
    return finish("deny", "decide", "policy effect is not an allow");
  }
  return finish("allow", "decide", `allowed by policy${policy.ruleId ? ` rule ${safeText(policy.ruleId)}` : ""}`);
}

/**
 * Auto-containment. Writes a `run`-scoped revocation for the instance id — the
 * value aiAgentRevocation.isRevoked() keys `run` on — and, when the session id
 * differs, for that too, because which of the two an execution loop carries as
 * its `runId` depends on the caller and a containment that misses is worthless.
 *
 * Best-effort by design: every failure is logged and swallowed here, and the
 * caller denies the action regardless. It is bounded work (at most two inserts)
 * and only runs on the containment path.
 *
 * Both values come from the REGISTERED row, never from the request body — the
 * binding makes them equal by the time this runs, but reading the row removes the
 * window in which a claimed value could steer what gets revoked.
 *
 * Stated rather than glossed: aiAgentRevocation keys `run` on (scope, value) in a
 * single GLOBAL namespace with no tenant segment, and `session_id` is chosen by
 * whoever registered the instance and is not unique across tenants. So a
 * registration that named another tenant's instance id as its session id would,
 * on containment, revoke that instance too. Closing that needs tenant-scoped
 * revocation keys in aiAgentRevocation, which this module cannot do alone; what
 * it can do is not pretend the hazard is absent.
 */
async function containRun(
  row: StoredInstance,
  signalKinds: string,
  score: number,
  containedBy: string | null,
): Promise<void> {
  const reason = `auto-contained by behavioural verification: score ${Math.round(score)}, signals [${safeText(signalKinds)}]`;
  const sessionId = row.sessionId;
  const values = sessionId && sessionId !== row.instanceId ? [row.instanceId, sessionId] : [row.instanceId];
  for (const value of values) {
    try {
      await revokeAgent({
        scope: "run",
        value,
        reason,
        revokedBy: containedBy ?? "ai-agent-gateway",
        tenantId: row.tenantId,
      });
    } catch (err: any) {
      log.error(`auto-containment write failed for run ${safeText(value)}: ${err?.message ?? String(err)} — the action was still denied`);
    }
  }
}

/**
 * Build, sign, hand to the audit hook, feed to the behaviour windows and persist.
 * Every path through verifyAgentAction() goes through here, so every outcome —
 * allow, deny or escalate — reaches `onDecision`. The one exception is stated
 * where it happens: a record that cannot be SIGNED is logged and dropped, because
 * an unsigned record is worse than none.
 *
 * ── WHAT GETS WRITTEN ───────────────────────────────────────────────────────
 * Only records whose tenant stage 2 AUTHENTICATED. Before that, `state.tenantId`
 * is whatever `identity.principal.tenantId` claimed, and `ai_agent_decisions` is
 * read back per tenant by an operator UI. Writing a pre-authentication record
 * would therefore let any caller insert server-HMAC-signed rows into ANOTHER
 * tenant's decision trail — rows naming an instance id, an agent family and a
 * 200-character action of the caller's choosing, which verifyDecisionRecord()
 * then reports as authentic. Fabricated evidence in an audit trail is worse than
 * a gap in one. The evidence is not lost: the record is still built, still signed
 * and still handed to `onDecision`, and the refusal is logged here.
 *
 * ── WHAT FEEDS THE BEHAVIOUR WINDOWS ────────────────────────────────────────
 * Only `state.evidential` outcomes: a decision this gateway made about the ACTION
 * an authenticated instance asked for. Two classes are deliberately excluded, and
 * each was a live defect rather than a hypothetical one:
 *
 *   • PRE-AUTHENTICATION denials (stage 1, stage 2, and the revocation and
 *     attestation checks at the head of stage 3). Their tenantId, userId and
 *     agentFamily are still the request body's CLAIMED values, and those are the
 *     window key. Recorded, they let any caller drive a window belonging to a
 *     principal it does not control: five well-formed but unsigned requests
 *     naming that principal produce `refusal_burst`, three distinct action names
 *     produce `policy_probing`, and the victim's next genuine destructive action
 *     adds `novel_destructive` and crosses BEHAVIOR_CONTAIN_SCORE — at which
 *     point containRun() writes a durable revocation for a run the caller never
 *     touched, in a tenant it never authenticated to.
 *   • INFRASTRUCTURE refusals. isRevoked() fails closed until the revocation
 *     mirror has loaded, and every outstanding token stops validating for one TTL
 *     after a policy edit, so a database blip or a routine policy change denies
 *     EVERY action from EVERY agent. Counted as refusals those become
 *     refusal_burst + policy_probing + novel_destructive on the fleet's own
 *     healthy agents and end in auto-containment plus an audit record blaming
 *     "behavioural containment" for an outage. aiAgentBehavior's cold-start
 *     floors cannot defend against this — they gate on sample count, and these
 *     samples are real — so it is the gateway that must not present its own
 *     unavailability as the agent's behaviour.
 *
 * The cost, stated rather than hidden: an agent probing beyond the capabilities
 * its token carries IS still counted, because that refusal is about the action it
 * chose. One probing with bad signatures, unknown instance ids or expired tokens
 * is invisible to the behavioural windows. That belongs to a rate limiter on the
 * transport, not to a per-principal window keyed on an unverified principal.
 */
function emitRecord(
  state: FlowState,
  result: VerificationResult,
  now: Date,
  opts: VerifyOptions,
): void {
  let record: AgentDecisionRecord;
  try {
    record = buildDecisionRecord({
      binding: state.binding,
      instanceId: state.instanceId,
      agentFamily: state.agentFamily,
      agentVersion: state.agentVersion,
      modelId: state.modelId,
      tenantId: state.tenantId,
      userId: state.userId,
      sessionId: state.sessionId,
      action: state.action,
      params: state.params,
      decision: result.decision,
      stage: result.stage,
      reason: result.reason,
      policyRuleId: state.policyRuleId,
      behaviorScore: state.behaviorScore,
    }, now);
  } catch (err: any) {
    // Typically a missing server secret, which makes the record unsignable. An
    // unsigned record is worse than none, and this must not change the decision.
    log.error(`agent decision record could not be signed: ${err?.message ?? String(err)}`);
    return;
  }

  if (opts.onDecision) {
    try { opts.onDecision(record); } catch { /* an audit consumer cannot veto a decision */ }
  }

  // Feed the behaviour windows — evidential outcomes only, for the two reasons
  // above. The remaining guards are shape guards: recordDecision() rejects a
  // blank tenant, principal or action and says so.
  if (state.evidential && state.tenantId && state.action && state.instanceId) {
    try {
      const ok = recordDecision({
        tenantId: state.tenantId,
        // Identical to the key evaluateBehavior() was queried under in stage 5.
        principalKey: principalKey(state.userId, state.agentFamily),
        action: state.action,
        decision: result.decision,
        destructive: isDestructiveAction(state.action),
        at: now,
      });
      if (!ok) log.warn("behaviour window rejected a gateway decision entry");
    } catch (err: any) {
      log.warn(`behaviour window update failed: ${err?.message ?? String(err)}`);
    }
  }

  if (opts.persist === false) return;
  if (!state.authenticated || !state.tenantId) {
    // Not silent: an unauthenticated refusal is exactly the thing an operator
    // wants to see a lot of, it just cannot be filed under a tenant nobody
    // verified. onDecision() above already holds the signed record.
    log.warn(
      "agent decision not written — request was refused before its tenant was authenticated "
      + `(stage ${safeText(result.stage, 40)}, decision ${safeText(result.decision, 16)})`,
    );
    return;
  }
  const write = persistDecision(record);
  if (opts.awaitPersist) {
    // Deliberately not awaited by the caller: the decision is already returned.
    // This branch exists so a test can drain the write via drainDecisionWrites().
    pendingWrites.push(write);
    if (pendingWrites.length > MAX_PENDING_WRITES) void pendingWrites.splice(0, pendingWrites.length - MAX_PENDING_WRITES); // evicted promises never reject (see below)
  } else {
    void write;   // persistDecision never rejects; it logs and returns false
  }
}

const MAX_PENDING_WRITES = 256;
let pendingWrites: Array<Promise<boolean>> = [];

/** Await the audit writes started under `awaitPersist`. Bounded: the queue is
 *  capped, so this can never wait on an unbounded backlog. */
export async function drainDecisionWrites(): Promise<number> {
  const batch = pendingWrites;
  pendingWrites = [];
  const results = await Promise.all(batch);
  return results.filter(Boolean).length;
}

// ── Test hooks ──────────────────────────────────────────────────────────────
// The stage logic, the record signing and the reader's tenant scoping are all
// exercisable without a database through these; the peer modules supply their
// own hooks (__setInstancesForTests, __setPolicyRulesForTests,
// __setRevocationsForTests, __setBehaviorHistoryForTests) for the rest.

/** Capture decision records in memory instead of writing them. */
export function __setDecisionSinkForTests(): AgentDecisionRecord[] {
  testSink = [];
  return testSink;
}

export function __resetDecisionSinkForTests(): void {
  testSink = null;
  tableReady = null;
  pendingWrites = [];
}

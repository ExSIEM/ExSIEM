/**
 * Agent Identity Service (AIS) — zero-trust identity, attestation and
 * verification for AI agents.
 *
 * WHAT THIS IS. A registry and verification gateway that answers, for any agent
 * action, the five questions an agent-identity system has to answer continuously:
 *
 *   Who/what is this agent?          → layered identity (type + instance + owner + task)
 *   Is it the authentic instance?    → a request signature verified against the
 *                                       registered public key — a signature ExSIEM
 *                                       can check but never could have forged.
 *   What is it allowed to do NOW?    → least-privilege capabilities bound into a
 *                                       short-lived attestation, checked per action.
 *   Has its integrity changed?       → policy-hash drift here. Behavioural drift
 *                                       is the UEBA agent-divergence detector's
 *                                       job, and this service FEEDS it: every
 *                                       verified action is emitted keyed the way
 *                                       that detector builds its profiles, so an
 *                                       agent's baseline comes from the gateway
 *                                       rather than from self-reported client
 *                                       telemetry. Still a signal, not a proof —
 *                                       a steered model that still holds its key
 *                                       signs perfectly valid requests.
 *   Can we revoke it instantly?      → per-instance and per-type revocation that
 *                                       takes effect on the very next verify.
 *
 * ── WHICH IDENTITY SYSTEM IS THIS? THERE ARE TWO, AND THE SPLIT IS THE POINT ──
 *
 * ExSIEM has two agent identity systems. They are complementary, not duplicative,
 * and the line between them is exactly one question: WHO GENERATED THE PRIVATE
 * KEY.
 *
 *   server/aiAgent{Contract,Keys,Service,Policy,Gateway,Behavior}.ts
 *     For ExSIEM's OWN in-process agents — the AI investigator. ExSIEM mints the
 *     Ed25519 instance key itself and holds the private half in a process-local
 *     map. That gives real non-repudiation across a MODULE boundary, and
 *     aiAgentKeys.ts is admirably plain about the ceiling: "the private key lives
 *     in the SAME Node process as the verifier … Separating those trust domains
 *     needs a key this process cannot mint." Its HTTP surface is /api/ai-agent/*.
 *
 *   THIS FILE
 *     Is that key. It is for EXTERNAL agents — a different process, host, or
 *     organisation's runtime. The agent generates its own key pair at spawn and
 *     registers only the PUBLIC half; ExSIEM never mints it, never receives it,
 *     and could not forge a signature with it. That closes precisely the gap the
 *     in-process system names as out of reach. Its HTTP surface is /api/ais/*.
 *
 * So: a valid request signature here proves possession of a key ExSIEM has never
 * held, which authenticates the INSTANCE rather than merely establishing that
 * something inside this process signed. Neither system attests a runtime; see
 * below, and see ATTESTATION_SCOPE in server/aiAgentContract.ts, which states the
 * same boundary in machine-readable form for the in-process half.
 *
 * WHAT IT DOES NOT PROVE — stated here rather than implied, because unearned
 * assurance is the thing this codebase keeps removing:
 *
 *   · It does not attest the agent's RUNTIME. If the agent's host is compromised
 *     the private key can be stolen and the thief signs valid requests. Secure
 *     key custody in an untrusted runtime is an open problem this does not solve.
 *   · It does not detect a self-modifying agent by its outputs. Policy-hash drift
 *     catches a MUTATED GRANT; it says nothing about a model that still holds its
 *     key but has been steered to misbehave. That is the behavioural detector's
 *     job, and behavioural attestation is a signal, not a proof.
 *   · It is a CENTRALISED AIS. Cross-organisation identity without a single
 *     trusted authority is out of scope here.
 *
 * These map one-to-one onto the "Hard Open Problems" in the design this
 * implements; each is named where it bites rather than papered over.
 *
 * EVERY DECISION IS AUDITED. allow / deny / escalate is emitted as an
 * ai-platform log event, so the AI detection rules and the behavioural detector
 * apply to identity decisions with no extra wiring, and a denied or revoked
 * agent's attempt is itself detectable.
 *
 * ── CONTAINMENT IS SPLIT THE SAME WAY, AND THE SPLIT HAS ONE REAL GAP ────────
 *
 * Revocation here (instance status, plus the agentTypeRevocations table read by
 * livenessDenial) covers EXTERNAL agents only. ExSIEM's own in-process agents
 * are contained by `server/aiAgentRevocation.ts` at /api/ai-agent/revocations,
 * against a different table read by a different verify path. So:
 *
 *   instance         both, independently — correct, the populations differ.
 *   agent_type       BOTH have it, as SEPARATE SWITCHES. Revoking a type here
 *                    does not stop an in-process agent of the same type, and
 *                    vice versa. An incident affecting a type that runs in both
 *                    places needs both levers pulled.
 *   principal        BOTH now, as separate switches like agent_type. This side
 *                    is agent_principal_revocations, checked by livenessDenial()
 *                    ahead of expiry so a responder hears the reason they can
 *                    act on. It is a STANDING record, not a sweep over
 *                    agent_identities: a sweep stops only what exists when it
 *                    runs, so an attacker still holding the account registers a
 *                    fresh agent a second later. This also covers instances
 *                    registered after the revocation lands.
 *
 * Deliberately NOT closed by importing the in-process revocation list: that
 * store fails closed until its mirror first loads, so cross-importing it would
 * make every external agent unverifiable during that window. Availability
 * semantics for external agents belong to this module, and changing them is a
 * decision to take on purpose rather than inherit from an import.
 */

import {
  createPrivateKey,
  createPublicKey,
  createHash,
  sign as edSign,
  verify as edVerify,
  randomUUID,
} from "crypto";
import { db } from "./db";
import { agentIdentities, agentTypeRevocations, agentPrincipalRevocations } from "@shared/schema";
import { and, eq } from "drizzle-orm";
import { batchLogWriter } from "./batchLogWriter";
import { createChildLogger } from "./logger";
import { LOG_CATEGORY } from "@shared/logCategory";

const log = createChildLogger("agent-identity-service");

// ── Capabilities ──────────────────────────────────────────────────────────────
// A capability is an explicitly granted, revocable authority — never ambient.
// Each carries a MINIMUM outcome tier, so policy can allow the routine ones and
// force ESCALATE on the consequential ones rather than a flat allow/deny.
export type CapabilityTier = "allow" | "escalate";

export const KNOWN_CAPABILITIES: Record<string, CapabilityTier> = {
  // Read / retrieval — routine, allowed when granted.
  read_data: "allow",
  search: "allow",
  call_tool: "allow",
  send_message: "allow",
  // Consequential — a valid grant is necessary but the action still steps up to
  // a human/second control. An agent legitimately holding these should still not
  // exercise them silently.
  execute_code: "escalate",
  write_data: "escalate",
  delete_data: "escalate",
  transfer_funds: "escalate",
  modify_policy: "escalate",
  spawn_agent: "escalate",
};

/** How long an issued attestation token is valid. Minutes, by design: a short
 *  token keeps the compromise window small and forces frequent re-attestation. */
export const ATTESTATION_TTL_SECS = 300;

/** Default identity lifetime. The identity outlives a single token but is still
 *  bounded — an agent instance is not a standing service account. */
export const IDENTITY_TTL_SECS = 24 * 3600;

/** How far a request timestamp may sit from the verifier's clock. Signatures
 *  outside this window are rejected outright. Without this the timestamp is
 *  merely SIGNED, not CHECKED, and a captured signature stays replayable for the
 *  whole attestation lifetime. */
export const REQUEST_SKEW_SECS = 120;

const AIS_ISSUER = "exsiem-ais";
const AIS_KEY_HEADER = Buffer.from("302e020100300506032b657004220420", "hex"); // Ed25519 PKCS8 prefix

// ── AIS signing key ─────────────────────────────────────────────────────────
// The AIS signs attestation tokens with its OWN Ed25519 key, DERIVED from the
// server secret rather than stored. This means there is no additional secret to
// manage, the AIS key rotates when the server secret rotates, and any external
// verifier can fetch the AIS public key and check an AIS-issued token
// independently.
function serverSecret(): string {
  const s = process.env.SESSION_SECRET || process.env.FIELD_ENCRYPTION_KEY || "";
  if (!s) {
    // Fail loudly rather than sign with an empty secret — an attacker who can
    // predict the signing seed can mint attestations.
    throw new Error("AIS signing requires SESSION_SECRET (or FIELD_ENCRYPTION_KEY) to be set");
  }
  return s;
}
function aisPrivateKey() {
  const seed = createHash("sha256").update(`${serverSecret()}::exsiem-ais-signing-v1`).digest();
  return createPrivateKey({ key: Buffer.concat([AIS_KEY_HEADER, seed]), format: "der", type: "pkcs8" });
}
/** SPKI base64 of the AIS public key — published so external verifiers can check tokens. */
export function aisPublicKeyBase64(): string {
  return createPublicKey(aisPrivateKey()).export({ type: "spki", format: "der" }).toString("base64");
}

// ── Layered identity ──────────────────────────────────────────────────────────
export interface AgentTypeIdentity {
  agentType: string;                 // model family + version + tool config
  agentConfigHash?: string | null;   // fine-tune / config hash
}
export interface RegisterRequest {
  tenantId: string;
  agentType: string;
  agentConfigHash?: string;
  /** Ed25519 SPKI public key, base64. The agent generated the private half. */
  publicKeyBase64: string;
  ownerUserId?: string;
  ownerPrincipal?: string;
  requestedCapabilities: string[];
  sessionContext?: string;
  identityTtlSecs?: number;
}
export interface RegisterResult {
  ok: boolean;
  instanceId?: string;
  policyHash?: string;
  grantedCapabilities?: string[];
  refusedCapabilities?: Array<{ capability: string; reason: string }>;
  expiresAt?: string;
  error?: string;
}

/** Canonical policy hash — binds type + config + the granted capability set. */
export function computePolicyHash(agentType: string, configHash: string | null | undefined, granted: readonly string[]): string {
  const caps = [...granted].map(String).sort().join(",");
  return createHash("sha256").update(`${agentType}|${configHash ?? ""}|${caps}`, "utf8").digest("hex");
}

function parsePublicKey(b64: string) {
  const der = Buffer.from(b64, "base64");
  // createPublicKey throws on a malformed key; the caller turns that into a
  // clean 400 rather than a 500.
  return createPublicKey({ key: der, format: "der", type: "spki" });
}

/**
 * Register a new agent instance. Least-privilege: only KNOWN capabilities are
 * grantable, and every refusal is returned with a reason — a silently dropped
 * capability is how an agent ends up believing it can do something it cannot.
 */
export async function registerAgent(req: RegisterRequest, now: Date = new Date()): Promise<RegisterResult> {
  if (!req.tenantId || !req.agentType || !req.publicKeyBase64) {
    return { ok: false, error: "tenantId, agentType and publicKeyBase64 are required" };
  }
  try { parsePublicKey(req.publicKeyBase64); }
  catch { return { ok: false, error: "publicKeyBase64 is not a valid Ed25519 SPKI key" }; }

  const granted: string[] = [];
  const refused: Array<{ capability: string; reason: string }> = [];
  const seen = new Set<string>();
  for (const raw of req.requestedCapabilities ?? []) {
    const cap = String(raw ?? "").trim();
    if (!cap || seen.has(cap)) continue;
    seen.add(cap);
    if (!(cap in KNOWN_CAPABILITIES)) { refused.push({ capability: cap, reason: "not a known grantable capability" }); continue; }
    granted.push(cap);
  }

  const instanceId = randomUUID();
  const policyHash = computePolicyHash(req.agentType, req.agentConfigHash, granted);
  const ttl = Math.min(Math.max(req.identityTtlSecs ?? IDENTITY_TTL_SECS, 60), 7 * 24 * 3600);
  const expiresAt = new Date(now.getTime() + ttl * 1000);

  try {
    await db.insert(agentIdentities).values({
      tenantId: req.tenantId,
      agentType: req.agentType,
      agentConfigHash: req.agentConfigHash ?? null,
      instanceId,
      publicKey: req.publicKeyBase64,
      ownerUserId: req.ownerUserId ?? null,
      ownerPrincipal: req.ownerPrincipal ?? null,
      allowedCapabilities: granted,
      policyHash,
      sessionContext: req.sessionContext ?? null,
      status: "active",
      issuedAt: now,
      expiresAt,
    } as any);
  } catch (e: any) {
    return { ok: false, error: `registration failed: ${e?.message ?? String(e)}` };
  }

  emitDecision({
    tenantId: req.tenantId, decision: "register", instanceId, agentType: req.agentType,
    principal: req.ownerPrincipal ?? req.ownerUserId, action: "register",
    reason: `granted ${granted.length} capability(ies)`, level: "info",
  });

  return {
    ok: true, instanceId, policyHash, grantedCapabilities: granted,
    refusedCapabilities: refused, expiresAt: expiresAt.toISOString(),
  };
}

// ── Attestation tokens ────────────────────────────────────────────────────────
// A compact EdDSA token: base64url(payload).base64url(sig). The payload binds the
// instance to its policy hash and a short expiry; the signature is the AIS's.
interface AttestationPayload {
  iss: string; instanceId: string; tenantId: string; agentType: string;
  policyHash: string; capabilities: string[]; iat: number; exp: number;
}
function b64url(buf: Buffer): string { return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }
function b64urlDecode(s: string): Buffer { return Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64"); }

export interface AttestResult { ok: boolean; token?: string; expiresAt?: string; error?: string }

/** Proof that the caller holds the instance's private key. Required on the
 *  network path: an instanceId is not a secret (it is returned at registration
 *  and appears in every audit line), so without proof anyone who reads a log
 *  could mint tokens for that instance. */
export interface AttestProof { timestamp: number; signatureBase64: string }

/**
 * Issue a short-lived attestation for a registered, active instance. Re-issued
 * silently and frequently by design: a short token means a small compromise
 * window, and re-attestation re-checks revocation and expiry each time.
 *
 * `proof` is optional in the signature only so in-process callers that have
 * already authenticated the agent can skip it; the HTTP route always passes it.
 */
export async function issueAttestation(
  tenantId: string, instanceId: string, now: Date = new Date(), proof?: AttestProof,
): Promise<AttestResult> {
  const identity = await loadIdentity(tenantId, instanceId);
  if (!identity) return { ok: false, error: "unknown instance" };
  const live = await livenessDenial(identity, now);
  if (live) return { ok: false, error: live };

  if (proof) {
    const denial = verifyAgentSignature(
      identity.publicKey, instanceId, "attest", paramsHashOf({}),
      proof.timestamp, proof.signatureBase64, now.getTime(),
    );
    if (denial) {
      emitDecision({
        tenantId, decision: "deny", instanceId, agentType: identity.agentType,
        principal: identity.ownerPrincipal, action: "attest", reason: denial, level: "warn",
      });
      return { ok: false, error: denial };
    }
  }

  const iat = Math.floor(now.getTime() / 1000);
  const payload: AttestationPayload = {
    iss: AIS_ISSUER, instanceId, tenantId, agentType: identity.agentType,
    policyHash: identity.policyHash, capabilities: identity.allowedCapabilities as string[],
    iat, exp: iat + ATTESTATION_TTL_SECS,
  };
  const body = b64url(Buffer.from(JSON.stringify(payload), "utf8"));
  const sig = b64url(edSign(null, Buffer.from(body, "utf8"), aisPrivateKey()));
  const token = `${body}.${sig}`;

  await db.update(agentIdentities).set({ lastAttestedAt: now })
    .where(and(eq(agentIdentities.tenantId, tenantId), eq(agentIdentities.instanceId, instanceId)));

  return { ok: true, token, expiresAt: new Date(payload.exp * 1000).toISOString() };
}

/** Verify an attestation token cryptographically, WITHOUT hitting the DB. */
export function verifyAttestationToken(token: string, now: Date = new Date()): { valid: boolean; payload?: AttestationPayload; reason?: string } {
  const dot = token.indexOf(".");
  if (dot <= 0) return { valid: false, reason: "malformed token" };
  const body = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  let okSig = false;
  try { okSig = edVerify(null, Buffer.from(body, "utf8"), createPublicKey(aisPrivateKey()), b64urlDecode(sig)); }
  catch { return { valid: false, reason: "signature check errored" }; }
  if (!okSig) return { valid: false, reason: "attestation signature invalid" };
  let payload: AttestationPayload;
  try { payload = JSON.parse(b64urlDecode(body).toString("utf8")); } catch { return { valid: false, reason: "unparseable payload" }; }
  if (payload.iss !== AIS_ISSUER) return { valid: false, reason: "wrong issuer" };
  if (Math.floor(now.getTime() / 1000) > payload.exp) return { valid: false, reason: "attestation expired" };
  return { valid: true, payload };
}

// ── Verification flow (zero trust) ──────────────────────────────────────────────
export type VerifyOutcome = "allow" | "deny" | "escalate";
export interface VerifyRequest {
  tenantId: string;
  instanceId: string;
  token: string;
  action: string;
  /** The exact params of the action; hashed, not stored raw. */
  params?: Record<string, any>;
  /** Ed25519 signature (base64) the agent produced over the canonical request. */
  requestSignatureBase64: string;
  /** Client-supplied request timestamp (ms epoch), bound into the signed payload. */
  timestamp: number;
  now?: Date;
}
export interface VerifyResult {
  outcome: VerifyOutcome;
  reason: string;
  /** Present on allow/escalate: the identity that was verified. */
  agentType?: string;
  principal?: string | null;
}

/** The canonical string the AGENT signs, and the verifier reconstructs. Field
 *  order is part of the contract; the timestamp defeats naive replay across a
 *  wide window (paired with the token's short expiry). */
export function canonicalRequest(instanceId: string, action: string, paramsHash: string, timestamp: number): string {
  return `${instanceId}|${action}|${paramsHash}|${timestamp}`;
}
export function paramsHashOf(params: Record<string, any> | undefined): string {
  return createHash("sha256").update(JSON.stringify(params ?? {}), "utf8").digest("hex");
}

// ── Replay suppression ────────────────────────────────────────────────────────
// A signature is only meaningful once. The timestamp bounds how long a captured
// signature is even considered; this cache stops it being spent twice INSIDE
// that window.
//
// HONEST LIMIT: this is a per-process cache. ExSIEM runs a cluster of workers
// (see server/cluster.ts), and each worker keeps its own set — so a replay that
// lands on a different worker than the original is not caught here. What still
// bounds it: the ±REQUEST_SKEW_SECS window, the attestation TTL, and the fact
// that every verify is audited, so a duplicated action is visible after the
// fact. A cross-worker guarantee needs a shared store; that is not claimed.
const REPLAY_CACHE_MAX = 20_000;
const replaySeen = new Map<string, number>(); // canonical-signature key → expiry ms

function replayed(key: string, nowMs: number): boolean {
  // Opportunistic sweep — the map is only ever as large as one skew window of
  // traffic, and the cap is a hard backstop against unbounded growth.
  if (replaySeen.size > REPLAY_CACHE_MAX) {
    for (const [k, exp] of replaySeen) {
      if (exp <= nowMs) replaySeen.delete(k);
      if (replaySeen.size <= REPLAY_CACHE_MAX) break;
    }
    // Still over after sweeping expired entries: drop oldest-inserted first
    // rather than start rejecting live traffic.
    while (replaySeen.size > REPLAY_CACHE_MAX) {
      const oldest = replaySeen.keys().next();
      if (oldest.done) break;
      replaySeen.delete(oldest.value);
    }
  }
  const prior = replaySeen.get(key);
  if (prior !== undefined && prior > nowMs) return true;
  replaySeen.set(key, nowMs + REQUEST_SKEW_SECS * 1000);
  return false;
}

/** Test seam: clear the replay cache between cases. */
export function _resetReplayCache(): void { replaySeen.clear(); }

/** Reject a timestamp outside the accepted skew window. Returns a reason, or null. */
function skewDenial(timestamp: number, nowMs: number): string | null {
  if (!Number.isFinite(timestamp)) return "request timestamp is missing or not a number";
  const deltaSecs = Math.abs(nowMs - timestamp) / 1000;
  if (deltaSecs > REQUEST_SKEW_SECS) {
    return `request timestamp is ${Math.round(deltaSecs)}s from server time (max ${REQUEST_SKEW_SECS}s) — replayed, or the agent's clock is wrong`;
  }
  return null;
}

/**
 * Verify an agent's own signature over a canonical request. Shared by the action
 * path and the attestation path so an agent has exactly ONE thing to sign, and
 * the action name provides domain separation between them: an `attest` signature
 * cannot be spent as a `delete_data` signature because the action is inside the
 * signed bytes.
 */
function verifyAgentSignature(
  publicKeyBase64: string, instanceId: string, action: string,
  paramsHash: string, timestamp: number, signatureBase64: string, nowMs: number,
): string | null {
  const skew = skewDenial(timestamp, nowMs);
  if (skew) return skew;
  const canonical = canonicalRequest(instanceId, action, paramsHash, timestamp);
  let sigOk = false;
  try {
    sigOk = edVerify(null, Buffer.from(canonical, "utf8"), parsePublicKey(publicKeyBase64), Buffer.from(signatureBase64 ?? "", "base64"));
  } catch { sigOk = false; }
  if (!sigOk) return "request signature does not verify against the registered key (impersonation or key mismatch)";
  if (replayed(`${instanceId}:${signatureBase64}`, nowMs)) return "request signature has already been used (replay)";
  return null;
}

/**
 * The full check for one action. Fail-closed on every branch: unknown instance,
 * revoked, expired, bad token, policy drift, bad signature and ungranted
 * capability all DENY. A granted-but-consequential capability ESCALATEs.
 */
export async function verifyRequest(req: VerifyRequest): Promise<VerifyResult> {
  const now = req.now ?? new Date();
  const emit = (outcome: VerifyOutcome, reason: string, agentType?: string, principal?: string | null) => {
    emitDecision({
      tenantId: req.tenantId, decision: outcome, instanceId: req.instanceId,
      agentType, principal, action: req.action, reason,
      level: outcome === "deny" ? "warn" : outcome === "escalate" ? "warn" : "info",
    });
    return { outcome, reason, agentType, principal } as VerifyResult;
  };

  // 1. Identity must exist.
  const identity = await loadIdentity(req.tenantId, req.instanceId);
  if (!identity) return emit("deny", "unknown instance");

  // 2/3. Liveness — revocation (instance or type) and expiry. Revocation first,
  // and it is the whole point of the containment channel: it must bite here on
  // the very next request, ahead of any cryptographic work.
  const live = await livenessDenial(identity, now);
  if (live) return emit("deny", live, identity.agentType, identity.ownerPrincipal);

  // 4. Attestation token: signed by the AIS, unexpired, and BOUND to this
  //    instance and its current policy. A token whose policyHash no longer
  //    matches the row is a mutated grant — treat as forged.
  const tok = verifyAttestationToken(req.token, now);
  if (!tok.valid || !tok.payload) return emit("deny", `attestation invalid: ${tok.reason}`, identity.agentType, identity.ownerPrincipal);
  if (tok.payload.instanceId !== req.instanceId) return emit("deny", "attestation is for a different instance", identity.agentType, identity.ownerPrincipal);
  if (tok.payload.policyHash !== identity.policyHash) return emit("deny", "attestation policy hash does not match the current grant (mutated or stale)", identity.agentType, identity.ownerPrincipal);

  // 5. Request signature: proves possession of the private key the AIS never
  //    held. This is the authenticity check — a valid signature over the
  //    canonical request means the holder of the registered key made it. The
  //    same step enforces clock skew and single-use, so a captured signature is
  //    not spendable twice.
  const sigDenial = verifyAgentSignature(
    identity.publicKey, req.instanceId, req.action, paramsHashOf(req.params),
    req.timestamp, req.requestSignatureBase64, now.getTime(),
  );
  if (sigDenial) return emit("deny", sigDenial, identity.agentType, identity.ownerPrincipal);

  // 6. Policy: is this capability granted? An action maps to a capability; an
  //    ungranted one denies, a granted consequential one escalates.
  const capability = actionToCapability(req.action);
  const grantedSet = new Set(identity.allowedCapabilities as string[]);
  if (!grantedSet.has(capability)) {
    return emit("deny", `capability "${capability}" (for action "${req.action}") was not granted to this instance`, identity.agentType, identity.ownerPrincipal);
  }
  if (KNOWN_CAPABILITIES[capability] === "escalate") {
    return emit("escalate", `"${capability}" is granted but consequential — requires step-up`, identity.agentType, identity.ownerPrincipal);
  }
  return emit("allow", "verified: signature, attestation and policy all pass", identity.agentType, identity.ownerPrincipal);
}

/**
 * Map an action name to a capability. Explicit map first; otherwise the action
 * IS the capability (so `read_data` needs `read_data`). Deliberately does NOT
 * fall back to a permissive default — an unmapped action needs an exactly-named
 * grant, so a new action cannot slip in under an unrelated capability.
 */
export function actionToCapability(action: string): string {
  const a = String(action ?? "").trim();
  if (a in KNOWN_CAPABILITIES) return a;
  // Common tool-call spellings fold onto call_tool; everything else must be
  // granted by its own name.
  if (/^(tool|mcp|invoke)[_.]/.test(a)) return "call_tool";
  return a;
}

// ── Mutual verification (agent ↔ agent) ───────────────────────────────────────
// When agents talk to each other, one-directional trust is the whole problem:
// agent A accepting instructions from "agent B" without checking is exactly the
// channel an attacker uses to steer B's peers. So B proves itself to A the same
// way it proves itself to a gateway — a live identity, a valid AIS attestation,
// and a signature over a challenge A chose.
export interface PeerVerifyRequest {
  tenantId: string;
  /** The agent doing the asking. Must itself be live — a revoked agent does not
   *  get to keep enumerating its peers. */
  verifierInstanceId: string;
  peerInstanceId: string;
  peerToken: string;
  /** A fresh value chosen by the VERIFIER. This is what makes the exchange a
   *  challenge rather than a replayable transcript. */
  nonce: string;
  peerSignatureBase64: string;
  timestamp: number;
  now?: Date;
}
export interface PeerVerifyResult {
  ok: boolean;
  reason: string;
  peer?: { agentType: string; ownerPrincipal: string | null; capabilities: string[] };
}

export async function verifyPeer(req: PeerVerifyRequest): Promise<PeerVerifyResult> {
  const now = req.now ?? new Date();
  const fail = (reason: string, agentType?: string | null): PeerVerifyResult => {
    emitDecision({
      tenantId: req.tenantId, decision: "deny", instanceId: req.peerInstanceId,
      agentType, action: "verify_peer", level: "warn",
      reason: `peer verification refused for verifier=${req.verifierInstanceId}: ${reason}`,
    });
    return { ok: false, reason };
  };

  if (!req.nonce || String(req.nonce).length < 8) {
    return fail("challenge nonce is missing or too short to be a challenge");
  }

  const verifier = await loadIdentity(req.tenantId, req.verifierInstanceId);
  if (!verifier) return fail("unknown verifier instance");
  const verifierDead = await livenessDenial(verifier, now);
  if (verifierDead) return fail(`verifier is not live: ${verifierDead}`, verifier.agentType);

  const peer = await loadIdentity(req.tenantId, req.peerInstanceId);
  if (!peer) return fail("unknown peer instance");
  const peerDead = await livenessDenial(peer, now);
  if (peerDead) return fail(`peer is not live: ${peerDead}`, peer.agentType);

  const tok = verifyAttestationToken(req.peerToken, now);
  if (!tok.valid || !tok.payload) return fail(`peer attestation invalid: ${tok.reason}`, peer.agentType);
  if (tok.payload.instanceId !== req.peerInstanceId) return fail("peer attestation is for a different instance", peer.agentType);
  if (tok.payload.policyHash !== peer.policyHash) return fail("peer attestation policy hash does not match its current grant", peer.agentType);

  const denial = verifyAgentSignature(
    peer.publicKey, req.peerInstanceId, "peer_attest",
    createHash("sha256").update(String(req.nonce), "utf8").digest("hex"),
    req.timestamp, req.peerSignatureBase64, now.getTime(),
  );
  if (denial) return fail(denial, peer.agentType);

  emitDecision({
    tenantId: req.tenantId, decision: "allow", instanceId: req.peerInstanceId,
    agentType: peer.agentType, principal: peer.ownerPrincipal, action: "verify_peer", level: "info",
    reason: `peer verified for verifier=${req.verifierInstanceId}`,
  });
  return {
    ok: true,
    reason: "peer identity, attestation and challenge signature all verify",
    peer: {
      agentType: peer.agentType,
      ownerPrincipal: peer.ownerPrincipal ?? null,
      // Returned so the verifier can apply its OWN policy — knowing a peer is
      // authentic is not the same as accepting what it asks for.
      capabilities: (peer.allowedCapabilities as string[]) ?? [],
    },
  };
}

// ── Human override ────────────────────────────────────────────────────────────
/**
 * Record an authenticated human's decision on an escalated or denied action.
 *
 * Two properties matter and both are structural rather than advisory. The agent
 * cannot call this — the route is behind human authentication, so an agent that
 * needs an override has to actually get one. And the override is an audit event
 * attributed to a NAMED person: "the agent was allowed to do X" is never a
 * record that stands on its own, it always carries who allowed it and why.
 *
 * Deliberately does not mutate the grant. An override authorises ONE action; an
 * agent that needs the capability standing should be re-registered with it, which
 * changes the policy hash and is visible.
 */
export interface OverrideRecord {
  tenantId: string;
  instanceId: string;
  action: string;
  approve: boolean;
  actorUserId?: string;
  actorPrincipal: string;
  justification: string;
}
export async function recordHumanOverride(o: OverrideRecord): Promise<{ ok: boolean; error?: string }> {
  if (!o.actorPrincipal) return { ok: false, error: "an override must name the human who made it" };
  if (!o.justification || o.justification.trim().length < 3) {
    return { ok: false, error: "an override must carry a justification" };
  }
  const identity = await loadIdentity(o.tenantId, o.instanceId);
  if (!identity) return { ok: false, error: "unknown instance" };
  emitDecision({
    tenantId: o.tenantId,
    decision: "override",
    instanceId: o.instanceId,
    agentType: identity.agentType,
    principal: o.actorPrincipal,
    action: o.action,
    level: o.approve ? "warn" : "info",
    reason: `human ${o.approve ? "APPROVED" : "REFUSED"} by ${o.actorPrincipal}${o.actorUserId ? ` (${o.actorUserId})` : ""}: ${o.justification.slice(0, 240)}`,
  });
  return { ok: true };
}

// ── Status ────────────────────────────────────────────────────────────────────
export interface IdentityStatus {
  instanceId: string;
  agentType: string;
  agentConfigHash: string | null;
  ownerPrincipal: string | null;
  capabilities: string[];
  policyHash: string;
  status: string;
  live: boolean;
  /** Why it is not live, when it is not. Null when live. */
  notLiveReason: string | null;
  issuedAt: string | null;
  expiresAt: string | null;
  lastAttestedAt: string | null;
}

export async function getIdentityStatus(tenantId: string, instanceId: string, now: Date = new Date()): Promise<IdentityStatus | null> {
  const row = await loadIdentity(tenantId, instanceId);
  if (!row) return null;
  const denial = await livenessDenial(row, now);
  const iso = (v: any) => (v ? new Date(v).toISOString() : null);
  return {
    instanceId: row.instanceId,
    agentType: row.agentType,
    agentConfigHash: row.agentConfigHash ?? null,
    ownerPrincipal: row.ownerPrincipal ?? null,
    capabilities: (row.allowedCapabilities as string[]) ?? [],
    policyHash: row.policyHash,
    status: row.status,
    live: denial === null,
    notLiveReason: denial,
    issuedAt: iso(row.issuedAt),
    expiresAt: iso(row.expiresAt),
    lastAttestedAt: iso(row.lastAttestedAt),
  };
}

// ── Revocation — the containment channel ────────────────────────────────────────
export async function revokeInstance(tenantId: string, instanceId: string, reason: string, by?: string, now: Date = new Date()): Promise<{ ok: boolean; error?: string }> {
  const rows = await db.update(agentIdentities)
    .set({ status: "revoked", revokedAt: now, revokedReason: reason })
    .where(and(eq(agentIdentities.tenantId, tenantId), eq(agentIdentities.instanceId, instanceId), eq(agentIdentities.status, "active")))
    .returning({ id: agentIdentities.id, agentType: agentIdentities.agentType });
  if (!rows.length) {
    // Idempotent: revoking an already-revoked or unknown instance is not an error.
    const existing = await loadIdentity(tenantId, instanceId);
    if (!existing) return { ok: false, error: "unknown instance" };
  }
  emitDecision({
    tenantId, decision: "revoke", instanceId, agentType: rows[0]?.agentType,
    principal: by, action: "revoke_instance", reason, level: "warn",
  });
  return { ok: true };
}

export async function revokeType(tenantId: string, agentType: string, reason: string, by?: string, now: Date = new Date()): Promise<{ ok: boolean }> {
  await db.insert(agentTypeRevocations)
    .values({ tenantId, agentType, reason, revokedBy: by ?? null } as any)
    .onConflictDoUpdate({
      target: [agentTypeRevocations.tenantId, agentTypeRevocations.agentType],
      set: { reason, revokedBy: by ?? null, revokedAt: now },
    });
  emitDecision({
    tenantId, decision: "revoke", instanceId: "*", agentType,
    principal: by, action: "revoke_type", reason, level: "error",
  });
  return { ok: true };
}

/**
 * Revoke every agent owned by a PRINCIPAL — the compromised-account case, and
 * the scope a responder reaches for most often.
 *
 * Deliberately a standing record rather than a sweep over agent_identities. A
 * sweep stops only the instances that exist at the moment it runs, so an
 * attacker still holding the account registers a fresh agent a second later and
 * is back in business. This is consulted on every verify, so it covers instances
 * registered AFTER the revocation lands as well as before it.
 *
 * Scoped to EXTERNAL agents, which is this module's population. ExSIEM's own
 * in-process agents have their own principal scope in aiAgentRevocation.ts
 * against a different store — an incident affecting a principal that runs agents
 * in both places still needs both levers. That split is stated in this file's
 * header rather than papered over by cross-importing a store whose availability
 * semantics differ.
 */
export async function revokePrincipal(
  tenantId: string, principal: string, reason: string, by?: string, now: Date = new Date(),
): Promise<{ ok: boolean; error?: string; affectedActive?: number }> {
  const norm = String(principal ?? "").trim().toLowerCase();
  if (!norm) return { ok: false, error: "a principal is required" };

  await db.insert(agentPrincipalRevocations)
    .values({ tenantId, principal: norm, reason, revokedBy: by ?? null } as any)
    .onConflictDoUpdate({
      target: [agentPrincipalRevocations.tenantId, agentPrincipalRevocations.principal],
      set: { reason, revokedBy: by ?? null, revokedAt: now },
    });

  // Reported, not relied upon. The standing record is what actually contains;
  // this count tells a responder how many live agents they just stopped, which
  // is the first thing they will want to know. It is a snapshot and says nothing
  // about instances registered later — which the revocation still covers.
  let affectedActive = 0;
  try {
    const rows = await db.select().from(agentIdentities)
      .where(and(eq(agentIdentities.tenantId, tenantId), eq(agentIdentities.status, "active")));
    affectedActive = rows.filter(
      (r: any) => String(r.ownerPrincipal ?? "").trim().toLowerCase() === norm,
    ).length;
  } catch { /* the count is a courtesy; never let it fail the containment action */ }

  emitDecision({
    tenantId, decision: "revoke", instanceId: "*", agentType: null,
    principal: by, action: "revoke_principal", level: "error",
    reason: `${reason} (principal=${norm}, ${affectedActive} active instance(s) at revocation time)`,
  });
  return { ok: true, affectedActive };
}

/** Lift a principal revocation — the account was recovered. Audited like any
 *  other authority change; an un-revocation is as consequential as a revocation
 *  and must not be the one action with no record. */
export async function restorePrincipal(
  tenantId: string, principal: string, by?: string,
): Promise<{ ok: boolean; error?: string }> {
  const norm = String(principal ?? "").trim().toLowerCase();
  if (!norm) return { ok: false, error: "a principal is required" };
  await db.delete(agentPrincipalRevocations)
    .where(and(eq(agentPrincipalRevocations.tenantId, tenantId),
               eq(agentPrincipalRevocations.principal, norm)));
  emitDecision({
    tenantId, decision: "override", instanceId: "*", agentType: null,
    principal: by, action: "restore_principal", level: "warn",
    reason: `principal revocation lifted for ${norm} by ${by ?? "unknown"}`,
  });
  return { ok: true };
}

/** Principals currently revoked for a tenant — so the console can show the
 *  standing containment, not just the instance list. */
export async function listPrincipalRevocations(tenantId: string) {
  return db.select().from(agentPrincipalRevocations)
    .where(eq(agentPrincipalRevocations.tenantId, tenantId));
}

// ── Internal helpers ──────────────────────────────────────────────────────────
async function loadIdentity(tenantId: string, instanceId: string) {
  const [row] = await db.select().from(agentIdentities)
    .where(and(eq(agentIdentities.tenantId, tenantId), eq(agentIdentities.instanceId, instanceId)))
    .limit(1);
  return row ?? null;
}

/** Returns a denial reason if the identity is not live (revoked / type-revoked /
 *  expired), else null. Revocation is checked before expiry so a revoked-then-
 *  expired identity still reports the more actionable reason. */
async function livenessDenial(identity: any, now: Date): Promise<string | null> {
  if (identity.status === "revoked") return `instance revoked: ${identity.revokedReason ?? "no reason recorded"}`;
  const [typeRevoked] = await db.select().from(agentTypeRevocations)
    .where(and(eq(agentTypeRevocations.tenantId, identity.tenantId), eq(agentTypeRevocations.agentType, identity.agentType)))
    .limit(1);
  if (typeRevoked) return `agent type revoked: ${typeRevoked.reason ?? "no reason recorded"}`;
  // Owning principal — the compromised-account scope. Checked BEFORE expiry for
  // the same reason instance and type are: a responder needs the reason they can
  // act on, and "identity expired" would bury "the account this agent belongs to
  // was revoked". Matched case-insensitively; a revocation that misses on the
  // casing of an email address is a revocation that did not happen.
  const owner = String(identity.ownerPrincipal ?? "").trim().toLowerCase();
  if (owner) {
    const [principalRevoked] = await db.select().from(agentPrincipalRevocations)
      .where(and(eq(agentPrincipalRevocations.tenantId, identity.tenantId),
                 eq(agentPrincipalRevocations.principal, owner)))
      .limit(1);
    if (principalRevoked) {
      return `owning principal revoked: ${principalRevoked.reason ?? "no reason recorded"}`;
    }
  }
  const exp = identity.expiresAt instanceof Date ? identity.expiresAt.getTime() : Date.parse(identity.expiresAt);
  if (Number.isFinite(exp) && now.getTime() > exp) return "identity expired";
  return null;
}

interface DecisionEvent {
  tenantId: string;
  decision: VerifyOutcome | "register" | "revoke" | "override";
  instanceId: string;
  agentType?: string | null;
  /** The human this record is about: the agent's owner for a verify, the person
   *  who acted for a revoke or an override. Written to the `user` column, which
   *  is what attributes an alert to someone answerable. */
  principal?: string | null;
  action: string;
  reason: string;
  level: "error" | "warn" | "info";
}

/**
 * Emit an AIS decision as an ai-platform log event. Never throws — an audit
 * failure must not turn a fail-closed deny into a crash.
 *
 * TWO IDENTIFIERS, AND WHY THEY ARE NOT THE SAME ONE. The AI/MCP records this
 * sits alongside use `principal=` for the AGENT (parseMCPJson fills it from
 * clientInfo.name), and the UEBA agent-divergence detector builds its per-agent
 * behavioural profile by reading exactly that field. Emitting the human owner as
 * `principal=` — the obvious first thing to do — quietly filed every identity
 * decision under the OWNER's profile instead: it inflated that profile's
 * historical-event count without contributing a single tool observation, which
 * pushes the detector's 50-event confidence gate in the wrong direction, and it
 * meant AIS-verified agents were never actually covered by the behavioural
 * detector this module's header points at.
 *
 * So `principal=` is the agent type, matching the convention the profile builder
 * already reads, and the human rides in `owner=` and in the `user` column where
 * alert attribution and the threshold rules' groupBy look for them.
 *
 * `tool=` on a verify is the other half of that fix. The gateway sees every
 * action an agent attempts, which is precisely the stream the divergence
 * detector wants — and it is better telemetry than the MCP path, because it is
 * cryptographically authenticated rather than self-reported by the client.
 */
function emitDecision(e: DecisionEvent): void {
  try {
    const agentKey = e.agentType ?? "unknown-agent";
    const isAction = e.decision === "allow" || e.decision === "deny" || e.decision === "escalate";
    const message =
      `[AIS] decision=${e.decision} instance=${e.instanceId} agentType=${agentKey}` +
      ` action=${e.action}` +
      // Profile key — the AGENT, matching parseMCPJson's spelling.
      ` principal=${agentKey}` +
      // Behavioural observation: what the agent reached for.
      (isAction ? ` tool=${e.action}` : "") +
      // The answerable human.
      (e.principal ? ` owner=${e.principal}` : "") +
      ` reason="${String(e.reason).slice(0, 300)}"`;
    batchLogWriter.enqueueMany([{
      tenantId: e.tenantId,
      timestamp: new Date(),
      source: "agent-identity-service",
      level: e.level,
      category: LOG_CATEGORY.AI_PLATFORM,
      message,
      user: e.principal ?? undefined,
      rawPayload: {},
      parserUsed: "ais-decision",
    } as any]);
  } catch (err: any) {
    log.warn("AIS decision audit failed", { error: err?.message ?? String(err) });
  }
}

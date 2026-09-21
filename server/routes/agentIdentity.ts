/**
 * Agent Identity Service — HTTP surface.
 *
 * This is the "Request Interceptor / Gateway" of the design: the point every
 * agent action passes through so that identity, attestation and policy are
 * checked before the action happens rather than reconstructed afterwards.
 *
 * TWO AUTHENTICATION MODELS, ON PURPOSE. The split is the whole design, so it is
 * worth stating plainly rather than leaving it to be inferred from middleware:
 *
 *   HUMAN-AUTHENTICATED (session + RBAC + tenant isolation)
 *     register, revoke, override, status, list, pubkey
 *     These are the acts of AUTHORITY. A human (or a human's automation, holding
 *     a human's credentials) decides that an agent exists, what it may do, and
 *     when it stops existing. An agent must never be able to grant itself
 *     capabilities, un-revoke itself, or approve its own escalation — so those
 *     routes are simply not reachable with an agent's credentials, which is a
 *     structural guarantee rather than a check that could be forgotten.
 *
 *   SIGNATURE-AUTHENTICATED (Ed25519 proof of key possession, no session)
 *     attest, verify, verify-peer
 *     These are the acts of USE, and they are called by agents that live outside
 *     ExSIEM's session world — a different process, host, or organisation's
 *     runtime. Requiring a browser session here would defeat the point. The
 *     signature IS the authentication: the caller proves possession of a private
 *     key ExSIEM has never held, over a canonical payload that binds the
 *     instance, the action, the parameters and a timestamp. An unauthenticated
 *     caller cannot produce one, and a captured one is bounded by the skew
 *     window and single-use replay suppression. On verify-peer that is the
 *     VERIFIER's signature — the caller's own — checked before the peer's
 *     answer is; the peer's answer is evidence about the peer, not
 *     authentication of the caller.
 *
 * The signature-authenticated routes are rate-limited independently. They are
 * high-frequency by design (an attestation every few minutes per agent, a verify
 * per action) so the standard API limiter would starve them, but they are also
 * the only unauthenticated-by-session surface here and must not become a free
 * signature-checking oracle.
 */

import { Router, Request, Response } from "express";
import rateLimit from "express-rate-limit";
import { isAuthenticated } from "../auth";
import { requireAdmin, requireAnalyst } from "../rbac";
import { enforceTenantIsolation, configTenantId, createRateLimiter } from "../security";
import { createChildLogger } from "../logger";
import {
  registerAgent,
  issueAttestation,
  verifyRequest,
  verifyPeer,
  revokeInstance,
  revokeType,
  revokePrincipal,
  restorePrincipal,
  listPrincipalRevocations,
  recordHumanOverride,
  getIdentityStatus,
  aisPublicKeyBase64,
  KNOWN_CAPABILITIES,
  ATTESTATION_TTL_SECS,
  IDENTITY_TTL_SECS,
  REQUEST_SKEW_SECS,
} from "../agentIdentityService";
import { db } from "../db";
import { agentIdentities } from "@shared/schema";
import { and, desc, eq } from "drizzle-orm";

const log = createChildLogger("ais-routes");
const router = Router();

// ── Rate limiting for the agent-facing routes ────────────────────────────────
// Sized for agent traffic, not browser traffic: an agent re-attests every few
// minutes and verifies once per action. Two tiers, because one is wrong either
// way round:
//
//   PER INSTANCE — the shared createRateLimiter keys on `${ip}:${userId}`, and
//   these routes have no session, so every caller collapses to `${ip}:anonymous`.
//   A fleet of agents in one cluster egresses from one address and would share a
//   single bucket. That is not merely unfair: a throttled agent cannot verify,
//   and a correctly-written agent fails CLOSED when it cannot verify — so the
//   security control would cause the outage. Keying on the instance gives each
//   agent its own budget.
//
//   PER IP — but an instance id is caller-supplied, so per-instance alone lets
//   one host mint unlimited buckets by varying it. (Those requests all deny at
//   step 1 as an unknown instance, so it buys no authority — but it would still
//   be unbounded work.) A generous per-address ceiling sits underneath and bounds
//   that, while staying far above what any real fleet behind one NAT needs.
const agentInstanceLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 600,
  message: JSON.stringify({ error: "Too many requests for this agent instance — re-use your attestation until it expires" }),
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req: Request) => {
    // /verify-peer names the caller as verifierInstanceId, not instanceId;
    // without the fallback every peer check from an address shared one bucket.
    const caller = typeof req.body?.instanceId === "string" ? req.body.instanceId
      : typeof req.body?.verifierInstanceId === "string" ? req.body.verifierInstanceId : "";
    const instanceId = caller ? caller.slice(0, 100) : "none";
    return `ais:${req.ip}:${instanceId}`;
  },
  validate: { keyGeneratorIpFallback: false },
});

const agentIpLimiter = createRateLimiter(
  60 * 1000,
  5000,
  "Too many agent identity requests from this address",
);

/** Both tiers, in the order that gives the more specific message first. */
const agentLimiter = [agentIpLimiter, agentInstanceLimiter];

/** Body-shape guard. Returns the missing field name, or null. */
function missing(body: any, fields: string[]): string | null {
  for (const f of fields) {
    const v = body?.[f];
    if (v === undefined || v === null || v === "") return f;
  }
  return null;
}

/**
 * The ONE message every refusal on the signature-authenticated routes returns
 * to a caller who has not yet proved key possession.
 *
 * The service's reasons are precise — "unknown instance", "instance revoked:
 * …", "identity expired", "request signature does not verify …" — and that
 * precision is for the AUDIT record and the server log, where an analyst reads
 * it. On the wire, to a caller who has proved nothing, the same precision is an
 * oracle: it answers "is this instance id registered, and is it still live"
 * for any id the caller cares to try, bounded only by a rate limiter keyed on
 * the very id being guessed. So every such refusal collapses to this string.
 * An honest agent that is refused asks its operator, who has
 * GET /status/:instanceId and the audit trail.
 */
export const AIS_WIRE_REFUSAL =
  "refused: the instance, its attestation or its signature did not verify (the reason is in the ExSIEM audit record)";

// ══════════════════════════════════════════════════════════════════════════════
//  HUMAN-AUTHENTICATED — acts of authority
// ══════════════════════════════════════════════════════════════════════════════

/**
 * Register an agent instance. Called by the spawner (which holds a human's
 * credentials), not by the agent — the agent supplies its freshly generated
 * public key and the spawner vouches for it.
 *
 * The owner is taken from the SESSION, never from the body. An agent's owner is
 * the accountability link back to a human; letting the request name its own
 * owner would let a spawner attribute an agent to someone else.
 */
router.post("/register", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const miss = missing(req.body, ["agentType", "publicKeyBase64"]);
    if (miss) return res.status(400).json({ error: `${miss} is required` });

    const user: any = (req as any).user;
    const result = await registerAgent({
      tenantId: configTenantId(req)!,
      agentType: String(req.body.agentType),
      agentConfigHash: req.body.agentConfigHash ? String(req.body.agentConfigHash) : undefined,
      publicKeyBase64: String(req.body.publicKeyBase64),
      ownerUserId: user?.id ?? user?.claims?.sub,
      ownerPrincipal: user?.email ?? user?.claims?.email ?? user?.username,
      requestedCapabilities: Array.isArray(req.body.requestedCapabilities) ? req.body.requestedCapabilities : [],
      sessionContext: req.body.sessionContext ? String(req.body.sessionContext).slice(0, 500) : undefined,
      identityTtlSecs: Number.isFinite(Number(req.body.identityTtlSecs)) ? Number(req.body.identityTtlSecs) : undefined,
    });
    if (!result.ok) return res.status(400).json(result);
    return res.status(201).json({
      ...result,
      attestationTtlSecs: ATTESTATION_TTL_SECS,
      requestSkewSecs: REQUEST_SKEW_SECS,
      // Told explicitly so the agent does not have to discover its own limits by
      // being denied. A refused capability is already returned with its reason.
      note: "Re-attest before the token expires. Sign every request over the canonical form " +
        "instanceId|action|sha256(canonicalParamsJson)|timestampMs, where canonicalParamsJson is the params as JSON " +
        "with object keys sorted at every depth, no whitespace, and ECMAScript number formatting " +
        "(Python: json.dumps(params, sort_keys=True, separators=(',', ':'), ensure_ascii=False)). " +
        "The pre-canonical sha256(JSON.stringify(params)) form is still accepted during the transition. " +
        "See docs/AGENT_IDENTITY_SERVICE.md.",
    });
  } catch (e: any) {
    log.error("AIS register failed", { error: e?.message });
    return res.status(500).json({ error: "registration failed" });
  }
});

/** Revoke one instance. Instant: the next verify for that instance denies. */
router.post("/revoke", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const miss = missing(req.body, ["instanceId", "reason"]);
    if (miss) return res.status(400).json({ error: `${miss} is required` });
    const user: any = (req as any).user;
    const r = await revokeInstance(
      configTenantId(req)!, String(req.body.instanceId), String(req.body.reason).slice(0, 500),
      user?.email ?? user?.username ?? user?.id,
    );
    return res.status(r.ok ? 200 : 404).json(r);
  } catch (e: any) {
    log.error("AIS revoke failed", { error: e?.message });
    return res.status(500).json({ error: "revocation failed" });
  }
});

/**
 * Revoke an entire agent TYPE. This is the containment action for "this model
 * version / tool configuration is compromised" — it stops every instance of that
 * type at once, including instances that have not been enumerated. Admin-only,
 * because the blast radius is every agent of that type in the tenant.
 */
router.post("/revoke-type", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const miss = missing(req.body, ["agentType", "reason"]);
    if (miss) return res.status(400).json({ error: `${miss} is required` });
    const user: any = (req as any).user;
    const r = await revokeType(
      configTenantId(req)!, String(req.body.agentType), String(req.body.reason).slice(0, 500),
      user?.email ?? user?.username ?? user?.id,
    );
    return res.json(r);
  } catch (e: any) {
    log.error("AIS revoke-type failed", { error: e?.message });
    return res.status(500).json({ error: "type revocation failed" });
  }
});

/**
 * Revoke every agent owned by a PRINCIPAL — the compromised-account case.
 *
 * Admin-only, alongside revoke-type: the blast radius is everything a person
 * runs, and unlike an instance revocation it keeps biting on agents registered
 * afterwards, which is precisely what makes it the right tool when an account is
 * in someone else's hands.
 */
router.post("/revoke-principal", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const miss = missing(req.body, ["principal", "reason"]);
    if (miss) return res.status(400).json({ error: `${miss} is required` });
    const user: any = (req as any).user;
    const r = await revokePrincipal(
      configTenantId(req)!, String(req.body.principal), String(req.body.reason).slice(0, 500),
      user?.email ?? user?.username ?? user?.id,
    );
    return res.status(r.ok ? 200 : 400).json(r);
  } catch (e: any) {
    log.error("AIS revoke-principal failed", { error: e?.message });
    return res.status(500).json({ error: "principal revocation failed" });
  }
});

/** Lift a principal revocation — the account was recovered. Admin-only and
 *  audited: an un-revocation is as consequential as a revocation and must not be
 *  the one authority change with no record. */
router.post("/restore-principal", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const miss = missing(req.body, ["principal"]);
    if (miss) return res.status(400).json({ error: `${miss} is required` });
    const user: any = (req as any).user;
    const r = await restorePrincipal(
      configTenantId(req)!, String(req.body.principal),
      user?.email ?? user?.username ?? user?.id,
    );
    return res.status(r.ok ? 200 : 400).json(r);
  } catch (e: any) {
    log.error("AIS restore-principal failed", { error: e?.message });
    return res.status(500).json({ error: "principal restore failed" });
  }
});

/** Principals currently under revocation — standing containment the instance
 *  list does not show, since it also applies to agents not yet registered. */
router.get("/principal-revocations", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const rows = await listPrincipalRevocations(configTenantId(req)!);
    return res.json({ revocations: rows, count: rows.length });
  } catch (e: any) {
    log.error("AIS principal-revocations list failed", { error: e?.message });
    return res.status(500).json({ error: "list failed" });
  }
});

/**
 * Record a human's decision on an escalated or denied action.
 *
 * Note what this route does NOT do: it does not grant the capability, and it
 * does not return a token the agent can spend. It writes an attributed audit
 * record. The calling gateway is what proceeds (or does not) — the AIS's job is
 * to make sure that "a human said yes" is never an unattributed claim.
 */
router.post("/override", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const miss = missing(req.body, ["instanceId", "action", "justification"]);
    if (miss) return res.status(400).json({ error: `${miss} is required` });
    const user: any = (req as any).user;
    const principal = user?.email ?? user?.claims?.email ?? user?.username ?? user?.id;
    if (!principal) return res.status(400).json({ error: "session does not identify a principal to attribute the override to" });
    const r = await recordHumanOverride({
      tenantId: configTenantId(req)!,
      instanceId: String(req.body.instanceId),
      action: String(req.body.action),
      approve: req.body.approve !== false,
      actorUserId: user?.id ?? user?.claims?.sub,
      actorPrincipal: String(principal),
      justification: String(req.body.justification),
    });
    return res.status(r.ok ? 200 : 400).json(r);
  } catch (e: any) {
    log.error("AIS override failed", { error: e?.message });
    return res.status(500).json({ error: "override failed" });
  }
});

/** One instance's current state, including WHY it is not live when it is not. */
router.get("/status/:instanceId", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const s = await getIdentityStatus(configTenantId(req)!, String(req.params.instanceId));
    if (!s) return res.status(404).json({ error: "unknown instance" });
    return res.json(s);
  } catch (e: any) {
    log.error("AIS status failed", { error: e?.message });
    return res.status(500).json({ error: "status lookup failed" });
  }
});

/** Registered instances for the tenant. Public keys are returned — they are public. */
router.get("/identities", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = configTenantId(req)!;
    const limit = Math.min(Math.max(Number(req.query.limit) || 100, 1), 500);
    const wheres = [eq(agentIdentities.tenantId, tenantId)];
    if (req.query.status) {
      // Validated rather than passed through: an unrecognised status would
      // silently return an empty list, which reads as "no such agents" when it
      // actually means "you asked a question I don't understand".
      const s = String(req.query.status);
      if (s !== "active" && s !== "revoked" && s !== "expired") {
        return res.status(400).json({ error: "status must be one of: active, revoked, expired" });
      }
      wheres.push(eq(agentIdentities.status, s));
    }
    if (req.query.agentType) wheres.push(eq(agentIdentities.agentType, String(req.query.agentType)));
    const rows = await db.select().from(agentIdentities)
      .where(and(...wheres)).orderBy(desc(agentIdentities.issuedAt)).limit(limit);
    return res.json({ identities: rows, count: rows.length, limit });
  } catch (e: any) {
    log.error("AIS identities list failed", { error: e?.message });
    return res.status(500).json({ error: "list failed" });
  }
});

/**
 * The AIS public key and the parameters of the protocol.
 *
 * The key is genuinely public — its whole purpose is to let a third party verify
 * an ExSIEM-issued attestation WITHOUT asking ExSIEM, so that a gateway can
 * check a token offline. It still sits behind authentication because every other
 * route in this deployment does, and an anonymous endpoint that identifies the
 * server's signing key is a needless fingerprinting surface.
 */
router.get("/pubkey", isAuthenticated, async (_req: Request, res: Response) => {
  try {
    return res.json({
      algorithm: "Ed25519",
      format: "spki-der-base64",
      publicKey: aisPublicKeyBase64(),
      issuer: "exsiem-ais",
      attestationTtlSecs: ATTESTATION_TTL_SECS,
      identityTtlSecsDefault: IDENTITY_TTL_SECS,
      requestSkewSecs: REQUEST_SKEW_SECS,
      paramsHash: "sha256 over the params as JSON with object keys sorted at every depth and no whitespace (docs/AGENT_IDENTITY_SERVICE.md)",
      capabilities: KNOWN_CAPABILITIES,
    });
  } catch (e: any) {
    // The AIS key derives from the server secret; if that is unset this is the
    // one place it surfaces as a clear message rather than a mysterious 500 at
    // attestation time.
    return res.status(503).json({ error: e?.message ?? "AIS signing key unavailable" });
  }
});

// ══════════════════════════════════════════════════════════════════════════════
//  SIGNATURE-AUTHENTICATED — acts of use, called by the agent itself
// ══════════════════════════════════════════════════════════════════════════════

/**
 * Exchange proof of key possession for a short-lived attestation.
 *
 * The agent signs `instanceId|attest|sha256({})|timestampMs`. This is required
 * rather than optional: an instanceId is not a secret — it is returned at
 * registration and printed in every audit line — so without a signature anyone
 * who could read a log could mint tokens for that instance.
 */
router.post("/attest", agentLimiter, async (req: Request, res: Response) => {
  try {
    const miss = missing(req.body, ["tenantId", "instanceId", "timestamp", "signatureBase64"]);
    if (miss) return res.status(400).json({ error: `${miss} is required` });
    const r = await issueAttestation(
      String(req.body.tenantId), String(req.body.instanceId), new Date(),
      { timestamp: Number(req.body.timestamp), signatureBase64: String(req.body.signatureBase64) },
    );
    // 403 not 404, and ONE body for every refusal. This used to echo the
    // service's reason verbatim — "unknown instance" / "instance revoked: …" /
    // "identity expired" / "request signature does not verify …" — under a
    // comment claiming the opposite, so the route was an oracle for which ids
    // are registered and live. The audit record (issueAttestation emits every
    // refusal) and the server log carry the real reason; the wire does not.
    if (!r.ok) {
      log.warn("AIS attest refused", {
        tenantId: String(req.body.tenantId), instanceId: String(req.body.instanceId), reason: r.error,
      });
      return res.status(403).json({ ok: false, error: AIS_WIRE_REFUSAL });
    }
    return res.json(r);
  } catch (e: any) {
    log.error("AIS attest failed", { error: e?.message });
    return res.status(500).json({ error: "attestation failed" });
  }
});

/**
 * The per-action check. Returns allow / deny / escalate with a reason.
 *
 * The response is deliberately a VERDICT, not an action: the AIS does not
 * perform the agent's work, it says whether the caller should. A gateway that
 * ignores an `escalate` has made its own choice, and the audit record shows what
 * the AIS said.
 */
router.post("/verify", agentLimiter, async (req: Request, res: Response) => {
  try {
    const miss = missing(req.body, ["tenantId", "instanceId", "token", "action", "requestSignatureBase64", "timestamp"]);
    if (miss) return res.status(400).json({ error: `${miss} is required` });
    const result = await verifyRequest({
      tenantId: String(req.body.tenantId),
      instanceId: String(req.body.instanceId),
      token: String(req.body.token),
      action: String(req.body.action),
      params: typeof req.body.params === "object" && req.body.params !== null ? req.body.params : undefined,
      requestSignatureBase64: String(req.body.requestSignatureBase64),
      timestamp: Number(req.body.timestamp),
    });
    // Always 200 with the verdict in the body: a deny is a successful check that
    // returned "no", and collapsing it into an HTTP error loses the distinction
    // between "denied" and "the check itself broke" — which is exactly the
    // distinction a fail-closed gateway needs.
    //
    // But the REASON crosses the wire only once the caller has proved key
    // possession. Before that point — unknown instance, revoked, expired, bad
    // or mismatched token, bad or replayed signature — the caller has proved
    // nothing, and a precise reason would answer "is this id registered, and is
    // it live" for any id it cares to try. verifyRequest has already audited
    // the real reason; the wire gets the generic one, and nothing about the
    // identity (type, owner) rides along with it.
    if (!result.authenticated) {
      log.warn("AIS verify refused before authentication", {
        tenantId: String(req.body.tenantId), instanceId: String(req.body.instanceId),
        action: String(req.body.action), reason: result.reason,
      });
      return res.json({ outcome: "deny", reason: AIS_WIRE_REFUSAL });
    }
    return res.json(result);
  } catch (e: any) {
    log.error("AIS verify failed", { error: e?.message });
    // A check that could not run is not an allow.
    return res.status(500).json({ outcome: "deny", reason: "verification could not complete" });
  }
});

/**
 * Agent A asks whether agent B is who it claims to be.
 *
 * A supplies the challenge nonce, so the exchange cannot be replayed from a
 * captured transcript. On success A gets B's type, owner and capability set —
 * enough to apply its OWN policy, because knowing a peer is authentic is not the
 * same as agreeing to what it asks for.
 *
 * A also signs the request — `verifierSignatureBase64` over
 * verifierInstanceId|verify_peer|sha256({"nonce":…,"peerInstanceId":…})|verifierTimestampMs
 * with its own key — and that is checked first. Until it was, the route only
 * confirmed that the NAMED verifier was a live instance, and an instance id is
 * not a secret: anyone holding a peer's fresh challenge answer could read the
 * peer's owner and grant. The peer's answer is evidence about the peer; the
 * verifier's signature is the caller's authentication.
 */
router.post("/verify-peer", agentLimiter, async (req: Request, res: Response) => {
  try {
    // The verifier's proof is deliberately NOT in this list. These fields are
    // body shape, and a missing one is a 400 that says which. The proof is the
    // caller's authentication: a caller that omits it has proved exactly as
    // much as one that signs with the wrong key, and both get the one generic
    // refusal below. A distinct "you did not sign" would let an unproven
    // caller tell the two apart, and it would be a second answer on a surface
    // that is supposed to have one.
    const miss = missing(req.body, ["tenantId", "verifierInstanceId", "peerInstanceId", "peerToken", "nonce", "peerSignatureBase64", "timestamp"]);
    if (miss) return res.status(400).json({ error: `${miss} is required` });
    const result = await verifyPeer({
      tenantId: String(req.body.tenantId),
      verifierInstanceId: String(req.body.verifierInstanceId),
      verifierSignatureBase64: String(req.body.verifierSignatureBase64 ?? ""),
      verifierTimestamp: Number(req.body.verifierTimestamp),
      peerInstanceId: String(req.body.peerInstanceId),
      peerToken: String(req.body.peerToken),
      nonce: String(req.body.nonce),
      peerSignatureBase64: String(req.body.peerSignatureBase64),
      timestamp: Number(req.body.timestamp),
    });
    // Every refusal — the verifier unknown, not live, unsigned, wrongly signed
    // or replayed, or the peer failing any of its checks — gets the generic
    // message. The peer's checks come after the verifier has proved its key,
    // but a proven verifier is still an agent, and the peer's precise state
    // (revoked, expired, mismatched grant) is for the audit record, which
    // verifyPeer writes with the real reason.
    if (!result.ok) {
      log.warn("AIS verify-peer refused", {
        tenantId: String(req.body.tenantId), verifierInstanceId: String(req.body.verifierInstanceId),
        peerInstanceId: String(req.body.peerInstanceId), reason: result.reason,
      });
      return res.json({ ok: false, reason: AIS_WIRE_REFUSAL });
    }
    return res.json(result);
  } catch (e: any) {
    log.error("AIS verify-peer failed", { error: e?.message });
    return res.status(500).json({ ok: false, reason: "peer verification could not complete" });
  }
});

export default router;

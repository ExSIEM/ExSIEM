/**
 * Agent Identity Service — the HTTP surface.
 *
 * WHY THIS EXISTS SEPARATELY FROM tests/agent-identity.test.ts. That file proves
 * the crypto and the verification flow by calling the service directly. It cannot
 * prove the thing that actually protects a deployment: that the ROUTER enforces
 * the split between the two authentication models. Those are middleware
 * decisions, and middleware is exactly what a module-level test steps over.
 *
 * The split is the design, and it is structural rather than procedural:
 *
 *   Acts of AUTHORITY — register, revoke, revoke-type, override — sit behind a
 *   human session and a role. An agent that could register itself is an agent
 *   with a self-service permissions API; an agent that could approve its own
 *   escalation makes the override meaningless. Making those routes unreachable
 *   with an agent's credentials is a guarantee nobody can forget to check.
 *
 *   Acts of USE — attest, verify, verify-peer — are reachable with no session at
 *   all, because their callers live outside this process. The Ed25519 signature
 *   is the authentication.
 *
 * A single misplaced `isAuthenticated` in either direction breaks the system in a
 * way nothing else notices: added to the agent half, every external agent stops
 * working; removed from the authority half, agents can grant themselves
 * capabilities. Both directions are asserted.
 *
 * Runs the real router in a minimal Express app with real passport (which is what
 * supplies req.isAuthenticated) — stubbing that would mean testing the stub.
 */

import { requireLiveDb } from "./_require-live-db";
import express from "express";
import { createRequire } from "module";

const require_ = createRequire(import.meta.url);

let passed = 0;
let failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string): void {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}

async function main(): Promise<void> {
  console.log("\n═══════════════════════════════════════════════════════════");
  console.log("  Agent Identity Service — HTTP surface");
  console.log("═══════════════════════════════════════════════════════════");

  // A DB-backed gate must not report a pass for a run it never performed:
  // CI provides a database, so a missing one there is a broken job (see
  // tests/_require-live-db.ts); locally it prints NOT VERIFIED.
  if (!requireLiveDb("the AIS HTTP surface")) return;
  if (!process.env.SESSION_SECRET) {
    process.env.SESSION_SECRET = require_("crypto").randomBytes(48).toString("hex");
  }

  const sdk = require_("../agent/exsiem-agentid.js");
  const router = (await import("../server/routes/agentIdentity")).default;
  const passport = (await import("passport")).default;

  const app = express();
  app.use(express.json());
  app.use(passport.initialize());
  app.use("/api/ais", router);

  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const BASE = `http://127.0.0.1:${port}`;

  async function post(path: string, body: any) {
    const res = await fetch(`${BASE}${path}`, {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
    });
    let json: any = {};
    try { json = await res.json(); } catch { /* status carries the answer */ }
    return { status: res.status, json };
  }

  // ── Acts of authority are unreachable without a human session ─────────────
  console.log("\n── Authority routes require a human ──");
  const authorityRoutes: Array<[string, any]> = [
    ["/api/ais/register", { agentType: "x", publicKeyBase64: "x" }],
    ["/api/ais/revoke", { instanceId: "x", reason: "x" }],
    ["/api/ais/revoke-type", { agentType: "x", reason: "x" }],
    ["/api/ais/override", { instanceId: "x", action: "x", justification: "xyz" }],
  ];
  for (const [path, body] of authorityRoutes) {
    const r = await post(path, body);
    ok(r.status === 401 || r.status === 403,
      `${path} refuses an unauthenticated caller (HTTP ${r.status}) — an agent cannot grant itself anything`);
  }

  // ── Acts of use are reachable WITHOUT a session, and still fail closed ─────
  console.log("\n── Agent routes are signature-authenticated ──");
  {
    const keys = sdk.generateIdentityKeys();
    const unknown = "00000000-0000-0000-0000-000000000000";
    const proof = sdk.signAttestChallenge(keys.privateKey, unknown);
    const r = await post("/api/ais/attest", {
      tenantId: "no-such-tenant", instanceId: unknown,
      timestamp: proof.timestamp, signatureBase64: proof.signatureBase64,
    });
    ok(r.status === 403 && r.json?.ok === false,
      `/attest is reachable with no session and denies an unknown instance (HTTP ${r.status})`);

    // Every refusal is 403 with the SAME BODY. Distinguishing "unknown" from
    // "revoked" to an unauthenticated caller would turn this into an oracle for
    // enumerating valid instance ids; the AUDIT record carries the real reason.
    // Compared against a real revoked instance: the earlier form of this
    // assertion checked an UNKNOWN instance's body for the word "revoked",
    // which no implementation could fail.
    const AIS = await import("../server/agentIdentityService");
    const { db } = await import("../server/db");
    const { agentIdentities, tenants } = await import("@shared/schema");
    const { eq } = await import("drizzle-orm");
    const TENANT = "ais-http-surface-tenant";
    await db.insert(tenants).values({
      id: TENANT, name: "AIS HTTP surface test", slug: TENANT, contactEmail: "test@example.com",
    } as any).onConflictDoNothing();
    await db.delete(agentIdentities).where(eq(agentIdentities.tenantId, TENANT));
    const revKeys = sdk.generateIdentityKeys();
    const reg = await AIS.registerAgent({
      tenantId: TENANT, agentType: "http-surface-revoked", publicKeyBase64: revKeys.publicKeyBase64,
      ownerPrincipal: "surface-owner@corp.com", requestedCapabilities: ["read_data"],
    });
    await AIS.revokeInstance(TENANT, reg.instanceId!, "revoked for the HTTP surface test");
    const unknownInTenant = await post("/api/ais/attest", {
      tenantId: TENANT, instanceId: unknown, ...sdk.signAttestChallenge(keys.privateKey, unknown),
    });
    const revoked = await post("/api/ais/attest", {
      tenantId: TENANT, instanceId: reg.instanceId, ...sdk.signAttestChallenge(revKeys.privateKey, reg.instanceId!),
    });
    ok(revoked.status === 403 && JSON.stringify(revoked.json) === JSON.stringify(unknownInTenant.json),
      "…and a REVOKED instance holding the right key gets the byte-identical body an unknown one does — nothing to enumerate with");
    ok(!/revoked|expired|unknown|surface-owner/i.test(JSON.stringify(revoked.json)),
      "…which names neither the state, the reason nor the owner");
    await db.delete(agentIdentities).where(eq(agentIdentities.tenantId, TENANT));
  }
  {
    const r = await post("/api/ais/verify", {
      tenantId: "no-such-tenant", instanceId: "00000000-0000-0000-0000-000000000000",
      token: "bogus.token", action: "read_data",
      requestSignatureBase64: "AAAA", timestamp: Date.now(),
    });
    // A deny is a check that ran and said "no". Collapsing it into an HTTP error
    // would lose the distinction between "denied" and "the check itself broke" —
    // which is precisely the distinction a fail-closed gateway needs in order to
    // behave differently in the two cases.
    ok(r.status === 200 && r.json?.outcome === "deny",
      `/verify returns 200 with a deny VERDICT rather than an HTTP error (HTTP ${r.status}, outcome=${r.json?.outcome})`);
  }
  {
    const r = await post("/api/ais/verify", { tenantId: "no-such-tenant" });
    ok(r.status === 400, `/verify rejects a malformed body with 400, not a 500 (HTTP ${r.status})`);
  }
  {
    const r = await post("/api/ais/verify-peer", { tenantId: "no-such-tenant" });
    ok(r.status === 400, `/verify-peer rejects a malformed body with 400 (HTTP ${r.status})`);
  }

  // ── /verify-peer authenticates the VERIFIER, not just the peer ────────────
  // A successful answer discloses the peer's owner and grant. The route used
  // to gate that on the verifier merely NAMING a live instance id — printed in
  // every audit line — so anyone who obtained a peer's fresh challenge answer
  // could read the peer's grant as any live verifier. The verifier now signs
  // the request with its own key, and that proof is the caller's
  // authentication: absent or wrong, the wire says the one generic thing.
  console.log("\n── /verify-peer: the verifier proves its own key ──");
  {
    const AIS = await import("../server/agentIdentityService");
    const routesMod = await import("../server/routes/agentIdentity");
    const { db } = await import("../server/db");
    const { agentIdentities, tenants } = await import("@shared/schema");
    const { eq } = await import("drizzle-orm");
    const TENANT = "ais-http-surface-peer-tenant";
    await db.insert(tenants).values({
      id: TENANT, name: "AIS HTTP surface peer test", slug: TENANT, contactEmail: "test@example.com",
    } as any).onConflictDoNothing();
    await db.delete(agentIdentities).where(eq(agentIdentities.tenantId, TENANT));

    const vKeys = sdk.generateIdentityKeys();
    const verifier = await AIS.registerAgent({
      tenantId: TENANT, agentType: "surface-verifier", publicKeyBase64: vKeys.publicKeyBase64,
      ownerPrincipal: "verifier-owner@corp.com", requestedCapabilities: ["search"],
    });
    const pKeys = sdk.generateIdentityKeys();
    const peer = await AIS.registerAgent({
      tenantId: TENANT, agentType: "surface-peer", publicKeyBase64: pKeys.publicKeyBase64,
      ownerPrincipal: "peer-owner@corp.com", requestedCapabilities: ["send_message"],
    });
    const peerToken = (await AIS.issueAttestation(TENANT, peer.instanceId!, new Date(),
      sdk.signAttestChallenge(pKeys.privateKey, peer.instanceId!))).token!;

    // The verifier's proof in the documented canonical form, via the SDK's
    // general signRequest so an SDK without signPeerVerification reports red
    // here rather than throwing.
    const nonce = sdk.newNonce();
    const answer = sdk.signPeerChallenge(pKeys.privateKey, peer.instanceId!, nonce);
    const body = (priv: any) => {
      const proof = sdk.signRequest(priv, verifier.instanceId!, "verify_peer", { nonce, peerInstanceId: peer.instanceId! });
      return {
        tenantId: TENANT, verifierInstanceId: verifier.instanceId!,
        verifierSignatureBase64: proof.signatureBase64, verifierTimestamp: proof.timestamp,
        peerInstanceId: peer.instanceId!, peerToken, nonce,
        peerSignatureBase64: answer.signatureBase64, timestamp: answer.timestamp,
      };
    };
    const generic = JSON.stringify({ ok: false, reason: routesMod.AIS_WIRE_REFUSAL });

    AIS._resetReplayCache();
    const { verifierSignatureBase64: _s, verifierTimestamp: _t, ...unsigned } = body(vKeys.privateKey);
    const rUnsigned = await post("/api/ais/verify-peer", unsigned);
    ok(rUnsigned.status === 200 && JSON.stringify(rUnsigned.json) === generic,
      "an UNSIGNED verify-peer (a live verifier id, a valid peer answer, no verifier signature) is refused with the generic wire message");
    ok(!/peer-owner|send_message|verifier|peer/i.test(JSON.stringify(rUnsigned.json)),
      "…disclosing nothing about the peer");

    // Reset so the peer's answer is fresh and the verifier's key is the ONLY
    // thing wrong — a route that ignored the proof must not pass this by
    // refusing the call as a peer replay.
    AIS._resetReplayCache();
    const rWrong = await post("/api/ais/verify-peer", body(sdk.generateIdentityKeys().privateKey));
    ok(rWrong.status === 200 && JSON.stringify(rWrong.json) === generic,
      "a WRONGLY-SIGNED one (someone else's key over the verifier's id) is refused with the byte-identical message");

    AIS._resetReplayCache();
    const good = body(vKeys.privateKey);
    const rOk = await post("/api/ais/verify-peer", good);
    ok(rOk.status === 200 && rOk.json?.ok === true && rOk.json?.peer?.ownerPrincipal === "peer-owner@corp.com"
      && Array.isArray(rOk.json?.peer?.capabilities) && rOk.json.peer.capabilities.includes("send_message"),
      "a CORRECTLY-SIGNED one succeeds and returns the peer's owner and capability set");

    // Replay the verifier's signature with a fresh peer answer, so the
    // verifier's proof is the only thing being re-spent.
    const fresh = sdk.signPeerChallenge(pKeys.privateKey, peer.instanceId!, nonce, Date.now() + 1);
    const rReplay = await post("/api/ais/verify-peer", { ...good, peerSignatureBase64: fresh.signatureBase64, timestamp: fresh.timestamp });
    ok(rReplay.status === 200 && JSON.stringify(rReplay.json) === generic,
      "a REPLAYED verifier signature is refused with the generic message — single-use, as on /verify");

    await db.delete(agentIdentities).where(eq(agentIdentities.tenantId, TENANT));
  }

  server.close();

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  AIS HTTP surface: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("\n✅ authority needs a human, use needs a signature, and neither half leaks into the other.");
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });

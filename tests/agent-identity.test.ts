/**
 * Agent Identity Service — the zero-trust verification flow, end to end.
 *
 * WHAT IS ACTUALLY WORTH ASSERTING HERE. "Does a valid request get through" is
 * one line and would pass on a service that let EVERYTHING through, which is the
 * failure mode that matters. So the happy path is a single case and the rest of
 * this file is the set of things that must NOT work:
 *
 *   · a signature over different parameters than the ones presented
 *   · a signature captured and re-sent (replay)
 *   · the same signature re-sent RE-SPELLED — padding stripped, a space inserted,
 *     junk appended — which decodes to the same bytes and is still a replay
 *   · a refusal that tells an unauthenticated caller WHICH refusal it was, which
 *     is an oracle for enumerating live instance ids (asserted on the wire)
 *   · a signature from an agent whose clock is far from the server's
 *   · an attestation minted for a different instance
 *   · an attestation whose capability set no longer matches the grant
 *   · a request from a revoked instance, and from a revoked TYPE
 *   · an action whose capability was never granted
 *   · attesting with someone else's key, or with no proof at all
 *
 * Each of those is a way an attacker gets an agent to act with authority it does
 * not have, and each must deny. Crucially the denials are asserted with their
 * REASONS, not just as booleans: a service that denies everything for the wrong
 * reason passes a boolean check and is useless in an investigation.
 *
 * THE OTHER HALF: THE DETECTIONS MUST FIRE ON THE REAL EVENTS. The AIS emits its
 * decisions as log events and ships detection rules that read them. Those two
 * things are written in different files and drift silently — a reworded reason
 * string turns a critical rule into permanent non-coverage with nothing failing.
 * So the last section takes the messages the service ACTUALLY emits and runs the
 * shipped rule regexes against them. A rule that cannot fire is not coverage.
 *
 * Entirely live. Runs in the db-simulation job; requireLiveDb makes a missing
 * database in CI a failure rather than a permanently-green skip.
 */

import { createRequire } from "module";
import { requireLiveDb } from "./_require-live-db";
import { LOG_CATEGORY, sameLogCategory } from "@shared/logCategory";
import { readFileSync } from "fs";
import { generateKeyPairSync, createHash, sign as edSign } from "crypto";
import { eq } from "drizzle-orm";

const require_ = createRequire(import.meta.url);

const TENANT = "ais-test-tenant";

let passed = 0;
let failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string): void {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}

/** Capture emitted decision events instead of writing them. */
function captureDecisions(batchLogWriter: any): { entries: any[]; restore: () => void } {
  const entries: any[] = [];
  const original = batchLogWriter.enqueueMany.bind(batchLogWriter);
  batchLogWriter.enqueueMany = (rows: any[]) => { entries.push(...rows); return { accepted: rows.length, dropped: 0 }; };
  return { entries, restore: () => { batchLogWriter.enqueueMany = original; } };
}

async function main(): Promise<void> {
  console.log("\n═══════════════════════════════════════════════════════════");
  console.log("  Agent Identity Service");
  console.log("═══════════════════════════════════════════════════════════");

  // requireLiveDb, not a bare skip. 62 assertions covering signature forgery,
  // replay, clock skew, attestation mismatch and revocation — and for a long
  // time every one of them was behind a guard in a CI job that has no database,
  // so the step was green and the suite had never run.
  if (!requireLiveDb("the Agent Identity Service verification flow")) return;
  // The AIS signing key derives from the server secret and the module throws
  // without one. The runner sets this, but a direct `tsx tests/…` invocation
  // may not.
  if (!process.env.SESSION_SECRET) {
    process.env.SESSION_SECRET = require_("crypto").randomBytes(48).toString("hex");
  }

  const AIS = await import("../server/agentIdentityService");
  const { canonicalizeParams } = await import("../server/activeResponse");
  const { db } = await import("../server/db");
  const { batchLogWriter } = await import("../server/batchLogWriter");
  const { agentIdentities, agentTypeRevocations, agentPrincipalRevocations, tenants } = await import("@shared/schema");
  const { ALL_AI_SECURITY_RULES, seedAiSecurityRules } = await import("../server/aiSecurityRules");
  const { ensureRulesLoaded, _fullScanMatchIds, _compiledRulesSnapshot } = await import("../server/realtimePipeline");
  const { correlationRules } = await import("@shared/schema");
  // The agent-side SDK is CommonJS (it ships to endpoints), so it is required,
  // not imported — matching tests/agent-usbmon.test.ts.
  const sdk = require_("../agent/exsiem-agentid.js");

  await db.insert(tenants).values({
    id: TENANT, name: "AIS test", slug: TENANT, contactEmail: "test@example.com",
  } as any).onConflictDoNothing();
  await db.delete(agentIdentities).where(eq(agentIdentities.tenantId, TENANT));
  await db.delete(agentTypeRevocations).where(eq(agentTypeRevocations.tenantId, TENANT));
  await db.delete(agentPrincipalRevocations).where(eq(agentPrincipalRevocations.tenantId, TENANT));

  const cap = captureDecisions(batchLogWriter);

  // ══════════════════════════════════════════════════════════════════════════
  //  1. The signing contract — the two sides must agree byte for byte
  // ══════════════════════════════════════════════════════════════════════════
  console.log("\n── The signing contract ──");
  {
    // If the agent SDK and the server canonicalise differently, EVERY signature
    // fails and the whole system is a very elaborate deny-all. Asserted directly
    // rather than inferred from an end-to-end pass, so a divergence names itself.
    //
    // THERE ARE TWO PARAMS FORMS DURING THE TRANSITION. The shipped SDK still
    // signs sha256(JSON.stringify(params)) in insertion order — the form that
    // failed an honest agent whenever a JSON round-trip changed the text. The
    // server's contract is now the canonical form (keys sorted at every depth,
    // no whitespace); it accepts the legacy form too, and section 4 proves both
    // paths end to end.
    const params = { path: "/etc/hosts", mode: "r" };   // deliberately NOT in sorted key order
    const ts = 1_700_000_000_000;
    const sha = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
    const hasFn = (name: string) => typeof (AIS as any)[name] === "function";
    ok(sdk.paramsHash(params) === sha(JSON.stringify(params)),
      "the shipped SDK signs the LEGACY params hash — sha256(JSON.stringify(params)) in insertion order — so the server must keep accepting it");
    ok(hasFn("legacyParamsHashOf") && AIS.legacyParamsHashOf(params) === sdk.paramsHash(params),
      "…and the server's legacy hash reproduces it byte for byte");
    ok(hasFn("canonicalParamsJson")
      && AIS.canonicalParamsJson({ b: 1, a: { d: [3, { z: 1, y: 2 }], c: "x" }, e: "é" }) === '{"a":{"c":"x","d":[3,{"y":2,"z":1}]},"b":1,"e":"é"}',
      "the canonical params JSON sorts keys at EVERY depth, keeps array order, carries no whitespace and leaves non-ASCII unescaped");
    ok(AIS.paramsHashOf(params) === sha('{"mode":"r","path":"/etc/hosts"}'),
      "…and the params hash is a plain sha256 of that text, so an agent on any JSON library can recompute it");
    ok(AIS.paramsHashOf({ b: 1, a: 2 }) === AIS.paramsHashOf({ a: 2, b: 1 }),
      "…so key order on the wire no longer changes the hash");
    ok(hasFn("canonicalParamsJson") && AIS.canonicalParamsJson(params) === canonicalizeParams(params),
      "…and for flat params it is byte-identical to the repository's existing canonical form (activeResponse.canonicalizeParams)");
    const serverForm = AIS.canonicalRequest("inst-1", "read_data", AIS.paramsHashOf(params), ts);
    const agentForm = sdk.canonicalRequest("inst-1", "read_data", AIS.paramsHashOf(params), ts);
    ok(serverForm === agentForm,
      "given the same hash, agent SDK and server frame the identical canonical request (instanceId|action|hash|timestamp)");
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  2. Registration — least privilege, with refusals explained
  // ══════════════════════════════════════════════════════════════════════════
  console.log("\n── Registration ──");
  const keys = sdk.generateIdentityKeys();
  let instanceId = "";
  let policyHash = "";
  {
    const r = await AIS.registerAgent({
      tenantId: TENANT,
      agentType: "claude-sonnet-5/support-tools@v3",
      agentConfigHash: "cfg-abc",
      publicKeyBase64: keys.publicKeyBase64,
      ownerPrincipal: "alice@corp.com",
      requestedCapabilities: ["read_data", "search", "delete_data", "launch_missiles"],
    });
    ok(r.ok === true, "a valid registration succeeds");
    ok((r.grantedCapabilities ?? []).length === 3, `only KNOWN capabilities are granted (got ${r.grantedCapabilities?.length})`);
    ok(r.refusedCapabilities?.some((c) => c.capability === "launch_missiles" && /known grantable/.test(c.reason)) === true,
      "…and an unknown capability is refused WITH a reason, not silently dropped");
    instanceId = r.instanceId!;
    policyHash = r.policyHash!;
  }
  {
    const r = await AIS.registerAgent({
      tenantId: TENANT, agentType: "bad-key-agent",
      publicKeyBase64: "not-a-key", requestedCapabilities: ["read_data"],
    });
    ok(r.ok === false && /not a valid Ed25519/.test(r.error ?? ""),
      "a malformed public key is rejected at registration, not at first use");
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  3. Attestation — proof of key possession is REQUIRED
  // ══════════════════════════════════════════════════════════════════════════
  console.log("\n── Attestation ──");
  let token = "";
  {
    const proof = sdk.signAttestChallenge(keys.privateKey, instanceId);
    const r = await AIS.issueAttestation(TENANT, instanceId, new Date(), proof);
    ok(r.ok === true && typeof r.token === "string", "an agent holding the key gets a token");
    token = r.token!;

    const v = AIS.verifyAttestationToken(token);
    ok(v.valid === true && v.payload?.instanceId === instanceId, "…the token verifies against the AIS public key");
    ok(v.payload?.policyHash === policyHash, "…and carries the policy hash it was issued under");
  }
  {
    // An instanceId is not a secret — it is printed in every audit line. The
    // whole point of requiring proof is that reading a log is not enough.
    const impostor = generateKeyPairSync("ed25519");
    const canonical = AIS.canonicalRequest(instanceId, "attest", AIS.paramsHashOf({}), Date.now());
    const sig = edSign(null, Buffer.from(canonical, "utf8"), impostor.privateKey).toString("base64");
    const r = await AIS.issueAttestation(TENANT, instanceId, new Date(), { timestamp: Date.now(), signatureBase64: sig });
    ok(r.ok === false && /does not verify/.test(r.error ?? ""),
      "knowing the instance id is NOT enough — attesting with the wrong key is refused");
  }
  {
    const tampered = token.slice(0, token.indexOf(".")) + ".AAAA" + token.slice(token.indexOf(".") + 5);
    const v = AIS.verifyAttestationToken(tampered);
    ok(v.valid === false && /signature invalid|errored/.test(v.reason ?? ""), "a token with a tampered signature is rejected");
  }
  {
    // Re-signing an altered payload with a key that is not the AIS's must fail —
    // this is the "mint your own token" attack.
    const forgedPayload = Buffer.from(JSON.stringify({
      iss: "exsiem-ais", instanceId, tenantId: TENANT, agentType: "x", policyHash,
      capabilities: ["delete_data", "transfer_funds"],
      iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 3600,
    })).toString("base64url");
    const rogue = generateKeyPairSync("ed25519");
    const forged = `${forgedPayload}.${edSign(null, Buffer.from(forgedPayload, "utf8"), rogue.privateKey).toString("base64url")}`;
    ok(AIS.verifyAttestationToken(forged).valid === false,
      "a self-minted token signed with an attacker's key does not verify — only the AIS can issue");
  }
  {
    const past = new Date(Date.now() - (AIS.ATTESTATION_TTL_SECS + 60) * 1000);
    const proof = sdk.signAttestChallenge(keys.privateKey, instanceId, past.getTime());
    const old = await AIS.issueAttestation(TENANT, instanceId, past, proof);
    ok(AIS.verifyAttestationToken(old.token!, new Date()).valid === false,
      `a token older than the ${AIS.ATTESTATION_TTL_SECS}s TTL is expired, not merely stale`);
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  4. Verification — the happy path, then everything that must not work
  // ══════════════════════════════════════════════════════════════════════════
  console.log("\n── Verification ──");
  const verify = async (action: string, params: any, over?: Partial<any>) => {
    AIS._resetReplayCache();
    const signed = sdk.signRequest(keys.privateKey, instanceId, action, params);
    return AIS.verifyRequest({
      tenantId: TENANT, instanceId, token, action, params,
      requestSignatureBase64: signed.signatureBase64, timestamp: signed.timestamp, ...over,
    });
  };

  ok((await verify("read_data", { doc: 1 })).outcome === "allow", "a correctly signed, granted action is allowed");

  {
    // The signature covers the params. Presenting different params than were
    // signed is the classic "approved for X, performed Y" attack.
    AIS._resetReplayCache();
    const signed = sdk.signRequest(keys.privateKey, instanceId, "read_data", { doc: 1 });
    const r = await AIS.verifyRequest({
      tenantId: TENANT, instanceId, token, action: "read_data",
      params: { doc: 999 }, // ← swapped after signing
      requestSignatureBase64: signed.signatureBase64, timestamp: signed.timestamp,
    });
    ok(r.outcome === "deny" && /signature does not verify/.test(r.reason),
      "params swapped after signing → deny (the signature binds the arguments, not just the action)");
  }
  {
    AIS._resetReplayCache();
    const signed = sdk.signRequest(keys.privateKey, instanceId, "read_data", { doc: 1 });
    const first = await AIS.verifyRequest({
      tenantId: TENANT, instanceId, token, action: "read_data", params: { doc: 1 },
      requestSignatureBase64: signed.signatureBase64, timestamp: signed.timestamp,
    });
    const second = await AIS.verifyRequest({
      tenantId: TENANT, instanceId, token, action: "read_data", params: { doc: 1 },
      requestSignatureBase64: signed.signatureBase64, timestamp: signed.timestamp,
    });
    ok(first.outcome === "allow" && second.outcome === "deny" && /already been used/.test(second.reason),
      "the same signature spent twice → the second is denied as a replay");
  }
  {
    // REPLAY, RE-SPELLED. Node's base64 decoder ignores padding, whitespace and
    // characters outside the alphabet, so one captured signature has unboundedly
    // many spellings that decode to the same 64 bytes. Suppression keyed on the
    // base64 TEXT saw each spelling as new: the single-use guarantee held only
    // against a replayer who did not know that. It must key on the verified bytes.
    AIS._resetReplayCache();
    const signed = sdk.signRequest(keys.privateKey, instanceId, "read_data", { doc: 1 });
    const send = (sig: string) => AIS.verifyRequest({
      tenantId: TENANT, instanceId, token, action: "read_data", params: { doc: 1 },
      requestSignatureBase64: sig, timestamp: signed.timestamp,
    });
    ok((await send(signed.signatureBase64)).outcome === "allow", "a captured signature is spent once…");
    const respellings: Array<[string, string]> = [
      ["its padding stripped", signed.signatureBase64.replace(/=+$/, "")],
      ["a space inserted", `${signed.signatureBase64.slice(0, 10)} ${signed.signatureBase64.slice(10)}`],
      ["junk appended", `${signed.signatureBase64}!!`],
      ["a newline appended", `${signed.signatureBase64}\n`],
    ];
    for (const [how, sig] of respellings) {
      const r = await send(sig);
      ok(r.outcome === "deny", `…and re-sent with ${how} it is DENIED, not treated as a new signature (${r.outcome})`);
    }
  }
  {
    // THE CANONICAL FORM. An agent on any JSON library signs sha256 of the
    // params with keys sorted at every depth and no whitespace. The params reach
    // the server in a different key order — as they would from any library that
    // does not sort on output — and must still verify.
    AIS._resetReplayCache();
    const wireParams = { zeta: 1, alpha: { two: 2, one: 1 } };
    const canonicalText = '{"alpha":{"one":1,"two":2},"zeta":1}';
    const hash = createHash("sha256").update(canonicalText, "utf8").digest("hex");
    const ts = Date.now();
    const sig = edSign(null, Buffer.from(sdk.canonicalRequest(instanceId, "read_data", hash, ts), "utf8"), keys.privateKey).toString("base64");
    const r = await AIS.verifyRequest({
      tenantId: TENANT, instanceId, token, action: "read_data", params: wireParams,
      requestSignatureBase64: sig, timestamp: ts,
    });
    ok(r.outcome === "allow" && !/legacy/.test(r.reason),
      `an agent that signs the documented canonical form verifies regardless of wire key order (${r.outcome}: ${r.reason})`);
    AIS._resetReplayCache();
    const swapped = await AIS.verifyRequest({
      tenantId: TENANT, instanceId, token, action: "read_data", params: { zeta: 2, alpha: { two: 2, one: 1 } },
      requestSignatureBase64: sig, timestamp: ts,
    });
    ok(swapped.outcome === "deny" && /signature does not verify/.test(swapped.reason),
      "…and the canonical form still binds the arguments: a changed value denies");
  }
  {
    // THE TRANSITION. The shipped SDK signs the legacy insertion-order form; it
    // must keep working, and the audit must say which form matched so an
    // operator can find the agents still to migrate.
    AIS._resetReplayCache();
    const legacyParams = { zeta: 1, alpha: 2 };   // insertion order ≠ sorted, so the two hashes differ
    const signed = sdk.signRequest(keys.privateKey, instanceId, "read_data", legacyParams);
    const r = await AIS.verifyRequest({
      tenantId: TENANT, instanceId, token, action: "read_data", params: legacyParams,
      requestSignatureBase64: signed.signatureBase64, timestamp: signed.timestamp,
    });
    ok(r.outcome === "allow", "an agent on the shipped SDK (legacy insertion-order hash) still verifies during the transition");
    ok(/legacy params hash/.test(r.reason), "…and its allow reason names the legacy form, which is how the transition is tracked");
    ok(r.authenticated === true, "…and the result says the caller proved key possession");
  }
  {
    const stale = Date.now() - (AIS.REQUEST_SKEW_SECS + 60) * 1000;
    AIS._resetReplayCache();
    const signed = sdk.signRequest(keys.privateKey, instanceId, "read_data", { doc: 1 }, stale);
    const r = await AIS.verifyRequest({
      tenantId: TENANT, instanceId, token, action: "read_data", params: { doc: 1 },
      requestSignatureBase64: signed.signatureBase64, timestamp: stale,
    });
    ok(r.outcome === "deny" && /timestamp/.test(r.reason),
      "a signature from outside the skew window → deny (the timestamp is CHECKED, not merely signed)");
  }
  {
    const r = await verify("search", {}, { instanceId: "00000000-0000-0000-0000-000000000000" });
    ok(r.outcome === "deny" && /unknown instance/.test(r.reason), "an unregistered instance → deny");
    ok(r.authenticated === false,
      "…flagged as an UNAUTHENTICATED denial, so the route keeps its reason off the wire");
  }
  {
    const r = await verify("write_data", { path: "/tmp/x" });
    ok(r.outcome === "deny" && /was not granted/.test(r.reason),
      "an action whose capability was never granted → deny, naming the capability");
    ok(r.authenticated === true,
      "…flagged as an AUTHENTICATED denial: the caller proved its key, so the reason may reach it");
  }

  // ── Escalation: granted, but consequential ────────────────────────────────
  const escKeys = sdk.generateIdentityKeys();
  {
    const reg = await AIS.registerAgent({
      tenantId: TENANT, agentType: "ops-agent", publicKeyBase64: escKeys.publicKeyBase64,
      ownerPrincipal: "bob@corp.com", requestedCapabilities: ["read_data", "delete_data"],
    });
    const proof = sdk.signAttestChallenge(escKeys.privateKey, reg.instanceId!);
    const at = await AIS.issueAttestation(TENANT, reg.instanceId!, new Date(), proof);
    AIS._resetReplayCache();
    const signed = sdk.signRequest(escKeys.privateKey, reg.instanceId!, "delete_data", { id: 7 });
    const r = await AIS.verifyRequest({
      tenantId: TENANT, instanceId: reg.instanceId!, token: at.token!, action: "delete_data",
      params: { id: 7 }, requestSignatureBase64: signed.signatureBase64, timestamp: signed.timestamp,
    });
    ok(r.outcome === "escalate" && /consequential/.test(r.reason),
      "a GRANTED but consequential capability escalates rather than silently allowing");
  }

  // ── Policy drift: the grant changed under a live token ────────────────────
  {
    const driftKeys = sdk.generateIdentityKeys();
    const reg = await AIS.registerAgent({
      tenantId: TENANT, agentType: "drift-agent", publicKeyBase64: driftKeys.publicKeyBase64,
      ownerPrincipal: "carol@corp.com", requestedCapabilities: ["read_data"],
    });
    const proof = sdk.signAttestChallenge(driftKeys.privateKey, reg.instanceId!);
    const at = await AIS.issueAttestation(TENANT, reg.instanceId!, new Date(), proof);
    // Someone widens the grant in the database without re-issuing the token.
    await db.update(agentIdentities)
      .set({ allowedCapabilities: ["read_data", "transfer_funds"], policyHash: "deadbeef" } as any)
      .where(eq(agentIdentities.instanceId, reg.instanceId!));
    AIS._resetReplayCache();
    const signed = sdk.signRequest(driftKeys.privateKey, reg.instanceId!, "read_data", {});
    const r = await AIS.verifyRequest({
      tenantId: TENANT, instanceId: reg.instanceId!, token: at.token!, action: "read_data",
      params: {}, requestSignatureBase64: signed.signatureBase64, timestamp: signed.timestamp,
    });
    ok(r.outcome === "deny" && /policy hash does not match/.test(r.reason),
      "a token issued under a different grant than the row now holds → deny (mutated or stale)");
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  5. Revocation — the containment channel, effective on the NEXT request
  // ══════════════════════════════════════════════════════════════════════════
  console.log("\n── Revocation ──");
  {
    const revKeys = sdk.generateIdentityKeys();
    const reg = await AIS.registerAgent({
      tenantId: TENANT, agentType: "doomed-agent", publicKeyBase64: revKeys.publicKeyBase64,
      ownerPrincipal: "dave@corp.com", requestedCapabilities: ["read_data"],
    });
    const proof = sdk.signAttestChallenge(revKeys.privateKey, reg.instanceId!);
    const at = await AIS.issueAttestation(TENANT, reg.instanceId!, new Date(), proof);

    const run = async () => {
      AIS._resetReplayCache();
      const s = sdk.signRequest(revKeys.privateKey, reg.instanceId!, "read_data", {});
      return AIS.verifyRequest({
        tenantId: TENANT, instanceId: reg.instanceId!, token: at.token!, action: "read_data",
        params: {}, requestSignatureBase64: s.signatureBase64, timestamp: s.timestamp,
      });
    };

    ok((await run()).outcome === "allow", "the agent works before revocation");
    await AIS.revokeInstance(TENANT, reg.instanceId!, "compromised host", "sec-team@corp.com");
    const after = await run();
    ok(after.outcome === "deny" && /instance revoked/.test(after.reason),
      "…and the very next request is denied — the token it already holds does not save it");

    const re = await AIS.issueAttestation(TENANT, reg.instanceId!, new Date(),
      sdk.signAttestChallenge(revKeys.privateKey, reg.instanceId!));
    ok(re.ok === false && /revoked/.test(re.error ?? ""), "…and it cannot re-attest its way back");
  }
  {
    // Type revocation stops instances nobody enumerated — the reason it exists.
    const t1 = sdk.generateIdentityKeys();
    const reg = await AIS.registerAgent({
      tenantId: TENANT, agentType: "poisoned-type@v1", publicKeyBase64: t1.publicKeyBase64,
      ownerPrincipal: "erin@corp.com", requestedCapabilities: ["read_data"],
    });
    const at = await AIS.issueAttestation(TENANT, reg.instanceId!, new Date(),
      sdk.signAttestChallenge(t1.privateKey, reg.instanceId!));
    await AIS.revokeType(TENANT, "poisoned-type@v1", "tool config poisoned upstream", "sec-team@corp.com");
    AIS._resetReplayCache();
    const s = sdk.signRequest(t1.privateKey, reg.instanceId!, "read_data", {});
    const r = await AIS.verifyRequest({
      tenantId: TENANT, instanceId: reg.instanceId!, token: at.token!, action: "read_data",
      params: {}, requestSignatureBase64: s.signatureBase64, timestamp: s.timestamp,
    });
    ok(r.outcome === "deny" && /agent type revoked/.test(r.reason),
      "revoking a TYPE stops an instance that was never individually named");
  }
  {
    // Expiry must not mask revocation: the actionable reason wins.
    const eKeys = sdk.generateIdentityKeys();
    const reg = await AIS.registerAgent({
      tenantId: TENANT, agentType: "expiring-agent", publicKeyBase64: eKeys.publicKeyBase64,
      ownerPrincipal: "frank@corp.com", requestedCapabilities: ["read_data"], identityTtlSecs: 60,
    });
    await AIS.revokeInstance(TENANT, reg.instanceId!, "revoked before it expired");
    const st = await AIS.getIdentityStatus(TENANT, reg.instanceId!, new Date(Date.now() + 3600_000));
    ok(st?.live === false && /revoked/.test(st?.notLiveReason ?? ""),
      "a revoked-then-expired identity reports REVOKED, the reason a responder can act on");
  }
  {
    const eKeys = sdk.generateIdentityKeys();
    const reg = await AIS.registerAgent({
      tenantId: TENANT, agentType: "short-lived", publicKeyBase64: eKeys.publicKeyBase64,
      ownerPrincipal: "gina@corp.com", requestedCapabilities: ["read_data"], identityTtlSecs: 60,
    });
    const r = await AIS.issueAttestation(TENANT, reg.instanceId!, new Date(Date.now() + 120_000),
      sdk.signAttestChallenge(eKeys.privateKey, reg.instanceId!, Date.now() + 120_000));
    ok(r.ok === false && /expired/.test(r.error ?? ""), "an expired identity cannot obtain a fresh token");
  }

  // ── Principal revocation: the compromised-account case ────────────────────
  // The scope a responder reaches for most often, and the one with a property
  // the other two do not have.
  console.log("\n── Principal revocation ──");
  {
    const OWNER = "compromised@corp.com";
    const mk = async (label: string) => {
      const k = sdk.generateIdentityKeys();
      const reg = await AIS.registerAgent({
        tenantId: TENANT, agentType: `pr-${label}`, publicKeyBase64: k.publicKeyBase64,
        ownerPrincipal: OWNER, requestedCapabilities: ["read_data"],
      });
      const at = await AIS.issueAttestation(TENANT, reg.instanceId!, new Date(),
        sdk.signAttestChallenge(k.privateKey, reg.instanceId!));
      return { k, id: reg.instanceId!, token: at.token! };
    };
    const run = async (a: { k: any; id: string; token: string }) => {
      AIS._resetReplayCache();
      const s = sdk.signRequest(a.k.privateKey, a.id, "read_data", {});
      return AIS.verifyRequest({
        tenantId: TENANT, instanceId: a.id, token: a.token, action: "read_data",
        params: {}, requestSignatureBase64: s.signatureBase64, timestamp: s.timestamp,
      });
    };

    const a1 = await mk("one");
    const a2 = await mk("two");
    ok((await run(a1)).outcome === "allow" && (await run(a2)).outcome === "allow",
      "two agents owned by the same person both work beforehand");

    // A third agent under a differently-cased, differently-padded spelling of
    // the same owner, and a fourth already revoked — the count must include the
    // former and exclude the latter.
    const kCased = sdk.generateIdentityKeys();
    await AIS.registerAgent({
      tenantId: TENANT, agentType: "pr-cased-before", publicKeyBase64: kCased.publicKeyBase64,
      ownerPrincipal: " Compromised@CORP.com ", requestedCapabilities: ["read_data"],
    });
    const kDead = sdk.generateIdentityKeys();
    const dead = await AIS.registerAgent({
      tenantId: TENANT, agentType: "pr-dead", publicKeyBase64: kDead.publicKeyBase64,
      ownerPrincipal: OWNER, requestedCapabilities: ["read_data"],
    });
    await AIS.revokeInstance(TENANT, dead.instanceId!, "already contained");

    const rev = await AIS.revokePrincipal(TENANT, OWNER, "account compromised", "sec-team@corp.com");
    ok(rev.ok === true && rev.affectedActive === 3,
      `revoking the PRINCIPAL reports exactly how many live agents it just stopped — case-folded, active only (${rev.affectedActive})`);
    {
      // The count is a database match, not every active row loaded and filtered
      // in JS. A pin, because efficiency is not observable from the result.
      const src = readFileSync(new URL("../server/agentIdentityService.ts", import.meta.url), "utf8");
      const body = src.slice(src.indexOf("export async function revokePrincipal"), src.indexOf("export async function restorePrincipal"));
      ok(/lower\(/.test(body) && !/\.filter\(/.test(body),
        "…and the database does the case-fold (lower(owner_principal) = principal) rather than JS filtering a full load");
    }

    const r1 = await run(a1), r2 = await run(a2);
    ok(r1.outcome === "deny" && r2.outcome === "deny" && /owning principal revoked/.test(r1.reason),
      "…and every agent that person owns is denied, not just an enumerated one");

    // THE PROPERTY A SWEEP CANNOT HAVE. An attacker still holding the account
    // registers a fresh agent; a one-off sweep over existing rows would have
    // stopped nothing here.
    const a3 = await mk("registered-after");
    ok((await run(a3)).outcome === "deny",
      "…INCLUDING an agent registered AFTER the revocation — a standing record, not a sweep");

    // Case-insensitivity: a revocation that misses on the casing of an email
    // address is a revocation that did not happen.
    const k4 = sdk.generateIdentityKeys();
    const reg4 = await AIS.registerAgent({
      tenantId: TENANT, agentType: "pr-cased", publicKeyBase64: k4.publicKeyBase64,
      ownerPrincipal: "COMPROMISED@Corp.Com", requestedCapabilities: ["read_data"],
    });
    const st4 = await AIS.getIdentityStatus(TENANT, reg4.instanceId!);
    ok(st4?.live === false && /owning principal revoked/.test(st4?.notLiveReason ?? ""),
      "…and matching is case-insensitive, so a differently-cased owner does not slip through");

    // An unrelated owner keeps working — containment must be scoped.
    const other = sdk.generateIdentityKeys();
    const regO = await AIS.registerAgent({
      tenantId: TENANT, agentType: "pr-other", publicKeyBase64: other.publicKeyBase64,
      ownerPrincipal: "innocent@corp.com", requestedCapabilities: ["read_data"],
    });
    const atO = await AIS.issueAttestation(TENANT, regO.instanceId!, new Date(),
      sdk.signAttestChallenge(other.privateKey, regO.instanceId!));
    ok((await run({ k: other, id: regO.instanceId!, token: atO.token! })).outcome === "allow",
      "…while another person's agents are untouched");

    // Recovery, and it must be audited like any other authority change.
    await AIS.restorePrincipal(TENANT, OWNER, "sec-team@corp.com");
    ok((await run(a1)).outcome === "allow",
      "lifting the revocation restores the account's agents");
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  6. Mutual verification — agent A checks agent B
  // ══════════════════════════════════════════════════════════════════════════
  console.log("\n── Mutual verification ──");
  const peerKeys = sdk.generateIdentityKeys();
  let peerId = "", peerToken = "";
  // The verifier's proof, in the documented canonical form, built from the
  // SDK's general signRequest so that on an SDK predating signPeerVerification
  // this gate reports red rather than dying on an undefined function. The
  // SDK's own helper is exercised separately below.
  const signVerifier = (priv: any, verifierId: string, peerInstanceId: string, nonce: string, ts?: number) =>
    sdk.signRequest(priv, verifierId, "verify_peer", { nonce, peerInstanceId }, ts);
  /** One complete request: the peer answers `nonce`, the verifier signs for it. */
  const peerCheck = (verifierId: string, verifierPriv: any, over: Partial<any> = {}) => {
    const nonce = over.nonce ?? sdk.newNonce();
    const answer = over.answer ?? sdk.signPeerChallenge(peerKeys.privateKey, peerId, nonce);
    const proof = over.proof ?? signVerifier(verifierPriv, verifierId, over.peerInstanceId ?? peerId, nonce);
    return {
      tenantId: TENANT, verifierInstanceId: verifierId,
      verifierSignatureBase64: proof.signatureBase64, verifierTimestamp: proof.timestamp,
      peerInstanceId: over.peerInstanceId ?? peerId, peerToken,
      nonce, peerSignatureBase64: answer.signatureBase64, timestamp: answer.timestamp,
    };
  };
  {
    const reg = await AIS.registerAgent({
      tenantId: TENANT, agentType: "planner-agent", publicKeyBase64: peerKeys.publicKeyBase64,
      ownerPrincipal: "helen@corp.com", requestedCapabilities: ["send_message", "search"],
    });
    peerId = reg.instanceId!;
    peerToken = (await AIS.issueAttestation(TENANT, peerId, new Date(),
      sdk.signAttestChallenge(peerKeys.privateKey, peerId))).token!;

    AIS._resetReplayCache();
    const r = await AIS.verifyPeer(peerCheck(instanceId, keys.privateKey));
    ok(r.ok === true, "a peer that answers the challenge correctly, asked by a verifier that signed, verifies");
    ok(r.peer?.capabilities.includes("send_message") === true,
      "…and its capability set is returned so the verifier can apply its OWN policy");
  }
  {
    // The nonce is what makes this a live challenge. An answer to a DIFFERENT
    // nonce is exactly what a captured transcript would contain.
    const nonce = sdk.newNonce();
    const answer = sdk.signPeerChallenge(peerKeys.privateKey, peerId, sdk.newNonce());
    AIS._resetReplayCache();
    const r = await AIS.verifyPeer(peerCheck(instanceId, keys.privateKey, { nonce, answer }));
    ok(r.ok === false, "an answer to a DIFFERENT nonce fails — a replayed transcript does not pass");
  }
  {
    // A revoked agent must not keep enumerating peers.
    const gone = sdk.generateIdentityKeys();
    const reg = await AIS.registerAgent({
      tenantId: TENANT, agentType: "revoked-verifier", publicKeyBase64: gone.publicKeyBase64,
      ownerPrincipal: "ian@corp.com", requestedCapabilities: ["search"],
    });
    await AIS.revokeInstance(TENANT, reg.instanceId!, "contained");
    AIS._resetReplayCache();
    const r = await AIS.verifyPeer(peerCheck(reg.instanceId!, gone.privateKey));
    ok(r.ok === false && /verifier is not live/.test(r.reason),
      "a REVOKED agent cannot use peer verification to keep probing its peers — even holding its key");
  }

  // ── The verifier proves ITSELF ──────────────────────────────────────────
  // A successful answer names the peer's owner and grant. Until the verifier
  // had to sign, the only thing gating that on the verifier's side was NAMING
  // a live instance id, which is printed in every audit line — so anyone who
  // obtained a peer's fresh challenge answer could read the peer's grant as
  // any live verifier. Everything below is a way of not having proved the
  // verifier's key, and each must refuse.
  console.log("\n── The verifier proves itself ──");
  {
    AIS._resetReplayCache();
    const unsigned = peerCheck(instanceId, keys.privateKey);
    const r = await AIS.verifyPeer({ ...unsigned, verifierSignatureBase64: "", verifierTimestamp: NaN });
    ok(r.ok === false && /verifier did not prove key possession/.test(r.reason),
      "THE POINT: naming a live verifier id with no verifier signature is refused — an id is not a secret");
  }
  {
    // Someone who has the peer's answer but not the verifier's key.
    AIS._resetReplayCache();
    const impostor = generateKeyPairSync("ed25519");
    const r = await AIS.verifyPeer(peerCheck(instanceId, impostor.privateKey));
    ok(r.ok === false && /verifier did not prove key possession/.test(r.reason) && /does not verify/.test(r.reason),
      "…and a verifier signature from the wrong key is refused, naming the verifier as what failed");
  }
  {
    // The proof binds the peer and the challenge, so a captured proof cannot
    // be re-aimed at another peer or reused for another nonce.
    AIS._resetReplayCache();
    const nonce = sdk.newNonce();
    const otherPeer = signVerifier(keys.privateKey, instanceId, "00000000-0000-0000-0000-000000000000", nonce);
    const r1 = await AIS.verifyPeer(peerCheck(instanceId, keys.privateKey, { nonce, proof: otherPeer }));
    ok(r1.ok === false && /verifier did not prove key possession/.test(r1.reason),
      "a verifier proof signed for a DIFFERENT peer id does not verify for this one");
    AIS._resetReplayCache();
    const otherNonce = signVerifier(keys.privateKey, instanceId, peerId, sdk.newNonce());
    const r2 = await AIS.verifyPeer(peerCheck(instanceId, keys.privateKey, { nonce, proof: otherNonce }));
    ok(r2.ok === false && /verifier did not prove key possession/.test(r2.reason),
      "…and one signed for a different challenge does not verify for this one");
  }
  {
    // Replay: the verifier's signature is single-use, exactly like a /verify
    // request signature. A fresh peer answer for the same nonce isolates the
    // verifier's proof as the thing being replayed.
    AIS._resetReplayCache();
    const nonce = sdk.newNonce();
    const proof = signVerifier(keys.privateKey, instanceId, peerId, nonce);
    const first = await AIS.verifyPeer(peerCheck(instanceId, keys.privateKey, { nonce, proof }));
    const second = await AIS.verifyPeer(peerCheck(instanceId, keys.privateKey, {
      nonce, proof, answer: sdk.signPeerChallenge(peerKeys.privateKey, peerId, nonce, Date.now() + 1),
    }));
    ok(first.ok === true && second.ok === false && /already been used/.test(second.reason),
      "the same verifier signature spent twice → the second is refused as a replay");
  }
  {
    AIS._resetReplayCache();
    const stale = Date.now() - (AIS.REQUEST_SKEW_SECS + 60) * 1000;
    const nonce = sdk.newNonce();
    const proof = signVerifier(keys.privateKey, instanceId, peerId, nonce, stale);
    const r = await AIS.verifyPeer(peerCheck(instanceId, keys.privateKey, { nonce, proof }));
    ok(r.ok === false && /timestamp/.test(r.reason),
      "a verifier signature from outside the skew window is refused — the same rule as /verify");
  }
  {
    // Order matters: the proof is checked BEFORE the peer is looked up, so an
    // unproven caller does not learn whether the peer id even exists.
    AIS._resetReplayCache();
    const unknownPeer = "00000000-0000-0000-0000-000000000000";
    const r = await AIS.verifyPeer({
      ...peerCheck(instanceId, keys.privateKey, { peerInstanceId: unknownPeer }),
      verifierSignatureBase64: "", verifierTimestamp: NaN,
    });
    ok(r.ok === false && /verifier did not prove/.test(r.reason) && !/unknown peer/.test(r.reason),
      "an unsigned request about an UNKNOWN peer is refused for the missing proof, not for the peer — the peer is not consulted first");
  }
  {
    // The SDK's helper and the server agree on the bytes, and the SDK client
    // actually sends the proof on the wire.
    ok(typeof sdk.signPeerVerification === "function", "the SDK exports signPeerVerification");
    ok(typeof (AIS as any).peerVerificationParamsHash === "function"
      && sdk.paramsHash({ nonce: "n0nce-value", peerInstanceId: peerId }) === AIS.peerVerificationParamsHash(peerId, "n0nce-value"),
      "…and its params hash over { nonce, peerInstanceId } is byte-identical to the server's canonical one");
    if (typeof sdk.signPeerVerification === "function") {
      AIS._resetReplayCache();
      const nonce = sdk.newNonce();
      const proof = sdk.signPeerVerification(keys.privateKey, instanceId, peerId, nonce);
      const r = await AIS.verifyPeer(peerCheck(instanceId, keys.privateKey, { nonce, proof }));
      ok(r.ok === true, "…so a proof from the SDK helper verifies");
    }
    // The client end to end: a fake transport captures the body verifyPeer()
    // sends, and that exact body is then handed to the real service.
    const sent: any[] = [];
    const client = sdk.createAgentIdentityClient({
      baseUrl: "https://siem.example", tenantId: TENANT, instanceId, privateKey: keys.privateKey,
      fetchImpl: async (_url: string, init: any) => {
        sent.push(JSON.parse(init.body));
        return { status: 200, json: async () => ({ ok: true, reason: "captured" }) };
      },
    });
    await client.verifyPeer(async (nonce: string) => {
      const a = sdk.signPeerChallenge(peerKeys.privateKey, peerId, nonce);
      return { instanceId: peerId, token: peerToken, timestamp: a.timestamp, signatureBase64: a.signatureBase64 };
    });
    const body = sent[0] ?? {};
    ok(typeof body.verifierSignatureBase64 === "string" && body.verifierSignatureBase64.length > 0 && Number.isFinite(body.verifierTimestamp),
      "the SDK client's verifyPeer() sends verifierSignatureBase64 and verifierTimestamp");
    AIS._resetReplayCache();
    const r = await AIS.verifyPeer({ ...body, verifierTimestamp: Number(body.verifierTimestamp), timestamp: Number(body.timestamp) });
    ok(r.ok === true && r.peer?.capabilities.includes("search") === true,
      "…and the body it sends is exactly what the service accepts");
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  7. Human override — attributed, justified, and not a grant
  // ══════════════════════════════════════════════════════════════════════════
  console.log("\n── Human override ──");
  {
    const anon = await AIS.recordHumanOverride({
      tenantId: TENANT, instanceId, action: "delete_data", approve: true,
      actorPrincipal: "", justification: "because",
    });
    ok(anon.ok === false, "an override with no named human is refused — 'someone approved it' is not a record");

    const bare = await AIS.recordHumanOverride({
      tenantId: TENANT, instanceId, action: "delete_data", approve: true,
      actorPrincipal: "alice@corp.com", justification: "",
    });
    ok(bare.ok === false, "…and one with no justification is refused too");

    // The critical property: an override must not widen the grant. Compared as
    // the WHOLE capability set plus the policy hash rather than by probing for
    // one capability — the latter passes trivially if you happen to pick a
    // capability the agent already had, which is how this assertion was wrong
    // the first time it was written.
    const before = await AIS.getIdentityStatus(TENANT, instanceId);
    const good = await AIS.recordHumanOverride({
      tenantId: TENANT, instanceId, action: "transfer_funds", approve: true,
      actorPrincipal: "alice@corp.com", justification: "confirmed with the data owner, ticket SEC-4412",
    });
    ok(good.ok === true, "a named, justified override is recorded");

    const after = await AIS.getIdentityStatus(TENANT, instanceId);
    ok(JSON.stringify(after?.capabilities) === JSON.stringify(before?.capabilities)
      && after?.policyHash === before?.policyHash,
      "…and the standing grant and policy hash are UNCHANGED — an override authorises one action, not a new permission");
    ok(after?.capabilities.includes("transfer_funds") === false,
      "…so the overridden capability is still not held: the next request for it escalates again");
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  7b. The AIS signing key is derived once, not per call
  // ══════════════════════════════════════════════════════════════════════════
  console.log("\n── AIS signing key ──");
  {
    // Deriving it on every issue AND every verify put a SHA-256, a PKCS8 parse
    // and an SPKI derivation on the per-action hot path, for a key that cannot
    // change while the process lives.
    for (let i = 0; i < 200; i++) AIS.verifyAttestationToken(token);
    const n = typeof (AIS as any)._aisKeyDerivations === "function" ? (AIS as any)._aisKeyDerivations() : NaN;
    ok(n === 1, `after every attestation issued and token verified above (plus 200 more), the AIS key pair was derived exactly once (${n})`);
    ok(AIS.aisPublicKeyBase64() === AIS.aisPublicKeyBase64(), "…and the published public key is stable");
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  7c. THE WIRE DOES NOT ENUMERATE. The route, not the service: every
  //      refusal an unauthenticated caller can provoke gets the same body.
  // ══════════════════════════════════════════════════════════════════════════
  console.log("\n── The wire does not enumerate ──");
  {
    const express = (await import("express")).default;
    const routes = await import("../server/routes/agentIdentity");
    const app = express();
    app.use(express.json());
    app.use("/api/ais", routes.default);
    const server = app.listen(0);
    await new Promise<void>((r) => server.once("listening", () => r()));
    const BASE = `http://127.0.0.1:${(server.address() as any).port}`;
    const post = async (path: string, body: any) => {
      const res = await fetch(`${BASE}${path}`, {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
      });
      return { status: res.status, text: await res.text() };
    };
    const UNKNOWN = "00000000-0000-0000-0000-000000000000";
    const wrongKey = sdk.generateIdentityKeys();
    const revKeys = sdk.generateIdentityKeys();
    const revoked = await AIS.registerAgent({
      tenantId: TENANT, agentType: "wire-revoked", publicKeyBase64: revKeys.publicKeyBase64,
      ownerPrincipal: "wire-owner@corp.com", requestedCapabilities: ["read_data"],
    });
    await AIS.revokeInstance(TENANT, revoked.instanceId!, "host compromised — wire test");
    // The service's precise reasons and the identity's attributes — none may
    // appear on the wire before the caller has proved its key.
    const leaks = /unknown instance|revoked|expired|registered key|already been used|from server time|policy hash|attestation invalid|not live|@corp\.com/i;

    // /attest: unknown id; live id with the wrong key; revoked id with the RIGHT key.
    const aU = await post("/api/ais/attest", { tenantId: TENANT, instanceId: UNKNOWN, ...sdk.signAttestChallenge(wrongKey.privateKey, UNKNOWN) });
    const aL = await post("/api/ais/attest", { tenantId: TENANT, instanceId, ...sdk.signAttestChallenge(wrongKey.privateKey, instanceId) });
    const aR = await post("/api/ais/attest", { tenantId: TENANT, instanceId: revoked.instanceId, ...sdk.signAttestChallenge(revKeys.privateKey, revoked.instanceId!) });
    ok(aU.status === 403 && aL.status === 403 && aR.status === 403 && aU.text === aL.text && aL.text === aR.text,
      "/attest: unknown, live-with-wrong-key and revoked-with-right-key all get the SAME 403 body");
    ok(!leaks.test(aU.text + aL.text + aR.text), "…which names no reason, owner or state (the audit record has them)");
    ok(typeof routes.AIS_WIRE_REFUSAL === "string" && aU.text.includes(routes.AIS_WIRE_REFUSAL),
      "…and it is the one documented generic refusal");

    // /verify: the same three, with a token the caller could not have and a
    // well-formed signature that does not verify.
    const bogusSig = Buffer.alloc(64).toString("base64");
    const vBody = (id: string) => ({
      tenantId: TENANT, instanceId: id, token: "bogus.token", action: "read_data", params: {},
      requestSignatureBase64: bogusSig, timestamp: Date.now(),
    });
    const vU = await post("/api/ais/verify", vBody(UNKNOWN));
    const vL = await post("/api/ais/verify", vBody(instanceId));
    const vR = await post("/api/ais/verify", vBody(revoked.instanceId!));
    ok(vU.status === 200 && vL.status === 200 && vR.status === 200 && vU.text === vL.text && vL.text === vR.text,
      "/verify: unknown, live and revoked instance all get the SAME deny body before the caller proves its key");
    ok(!leaks.test(vU.text + vL.text + vR.text) && !/agentType|principal/.test(vL.text),
      "…which carries no reason, agent type or owner");
    // Once the caller HAS proved its key, the verdict's reason is for it.
    AIS._resetReplayCache();
    const signed = sdk.signRequest(keys.privateKey, instanceId, "write_data", { path: "/tmp/x" });
    const vAuth = await post("/api/ais/verify", {
      tenantId: TENANT, instanceId, token, action: "write_data", params: { path: "/tmp/x" },
      requestSignatureBase64: signed.signatureBase64, timestamp: signed.timestamp,
    });
    ok(vAuth.status === 200 && /was not granted/.test(vAuth.text),
      "…while an authenticated caller denied on POLICY is still told which capability it lacks");

    // /verify-peer: every refusal before the VERIFIER has proved its key must
    // read the same — unknown verifier, revoked verifier, a live verifier that
    // did not sign, one that signed with the wrong key, and a replay.
    const nonce = sdk.newNonce();
    const answer = sdk.signPeerChallenge(peerKeys.privateKey, peerId, nonce);
    const pBody = (verifier: string, priv: any) => {
      const proof = signVerifier(priv, verifier, peerId, nonce);
      return {
        tenantId: TENANT, verifierInstanceId: verifier,
        verifierSignatureBase64: proof.signatureBase64, verifierTimestamp: proof.timestamp,
        peerInstanceId: peerId, peerToken, nonce,
        peerSignatureBase64: answer.signatureBase64, timestamp: answer.timestamp,
      };
    };
    AIS._resetReplayCache();
    const pU = await post("/api/ais/verify-peer", pBody(UNKNOWN, wrongKey.privateKey));
    const pR = await post("/api/ais/verify-peer", pBody(revoked.instanceId!, revKeys.privateKey));
    ok(pU.status === 200 && pU.text === pR.text && !leaks.test(pU.text + pR.text),
      "/verify-peer: an unknown verifier and a revoked verifier get the SAME refusal body");
    // The cache is reset before each so the PEER's answer is fresh every time
    // and the verifier's proof is the only thing wrong with the request —
    // otherwise a route that ignored the proof would refuse the second call
    // as a peer replay and pass this by accident.
    AIS._resetReplayCache();
    const { verifierSignatureBase64: _s, verifierTimestamp: _t, ...unsignedBody } = pBody(instanceId, keys.privateKey);
    const pUnsigned = await post("/api/ais/verify-peer", unsignedBody);
    AIS._resetReplayCache();
    const pWrong = await post("/api/ais/verify-peer", pBody(instanceId, wrongKey.privateKey));
    ok(pUnsigned.status === 200 && pUnsigned.text === pU.text,
      "…a LIVE verifier that sends no verifier signature gets that same generic refusal, not a 400 that says what it forgot");
    ok(pWrong.status === 200 && pWrong.text === pU.text,
      "…and so does one that signs with the wrong key");
    ok(pU.text.includes(routes.AIS_WIRE_REFUSAL) && !/peer|verifier|owner|helen/i.test(pU.text),
      "…none of which names the peer, the verifier, or an owner");
    // Correctly signed: the peer's grant is disclosed — to a caller that proved
    // its key.
    AIS._resetReplayCache();
    const good = pBody(instanceId, keys.privateKey);
    const pOk = await post("/api/ais/verify-peer", good);
    ok(pOk.status === 200 && /"ok":true/.test(pOk.text) && /send_message/.test(pOk.text),
      "…while a verifier that signed correctly is told the peer verified and gets its capability set");
    // Replayed: the same verifier signature, with a fresh peer answer so the
    // verifier's proof is the only thing being re-spent.
    const fresh = sdk.signPeerChallenge(peerKeys.privateKey, peerId, nonce, Date.now() + 1);
    const pReplay = await post("/api/ais/verify-peer", { ...good, peerSignatureBase64: fresh.signatureBase64, timestamp: fresh.timestamp });
    ok(pReplay.status === 200 && pReplay.text === pU.text,
      "…and re-sending that verifier signature is refused with the same generic body — single-use, like /verify");
    server.close();
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  8. THE COVERAGE CHECK: do the shipped rules fire on the REAL events?
  // ══════════════════════════════════════════════════════════════════════════
  console.log("\n── Detection coverage over the emitted audit ──");
  cap.restore();
  const emitted: string[] = cap.entries.map((e) => String(e.message));
  ok(emitted.length > 0, `the service emitted an audit trail (${emitted.length} events)`);
  // The CONCEPT, not a pinned spelling. This assertion held the hyphen literal,
  // which is the very spelling the parser's separator fold makes impossible to
  // store — so it pinned the defect rather than the requirement, and would have
  // gone red on the fix instead of on the break.
  ok(cap.entries.every((e) => sameLogCategory(e.category, LOG_CATEGORY.AI_PLATFORM)),
    "…every decision lands in the AI-platform category the AI rules read");

  const identityRules = ALL_AI_SECURITY_RULES.filter((r) => r.ruleLogic.type === "ai_agent_identity");
  ok(identityRules.length >= 8, `the agent-identity rule pack ships (${identityRules.length} rules)`);

  // Matching runs through the REAL correlation engine, not a regex
  // reimplementation. That distinction is the whole value of this section: a
  // hand-rolled `new RegExp(cond.value)` agrees with itself no matter what the
  // engine does with the same string — operator handling, the `(?i)` prefix
  // convention, the ReDoS gate that can reject a pattern outright — so it would
  // happily report coverage for a rule the engine never compiles.
  await seedAiSecurityRules(TENANT);
  await ensureRulesLoaded();
  const compiled = _compiledRulesSnapshot() as any[];
  const idsByName = new Map<string, string>(
    compiled.filter((r) => r.tenantId === TENANT || !r.tenantId).map((r) => [r.name, r.id]),
  );

  /** Rule ids the engine fires for one emitted audit message. */
  const engineMatches = (message: string): Set<string> =>
    _fullScanMatchIds({
      tenantId: TENANT, source: "agent-identity-service", level: "warn",
      category: "ai-platform", message, rawPayload: {}, timestamp: new Date(),
    } as any) as Set<string>;

  const firedIds = new Set<string>();
  for (const m of emitted) for (const id of engineMatches(m)) firedIds.add(id);

  // Named separately so a compile failure reports itself as one. Without this,
  // an empty snapshot would surface as "every rule fails to match", which sends
  // the reader hunting through regexes for a problem that is actually seeding.
  const compiledIdentityRules = identityRules.filter((r) => idsByName.has(r.name));
  ok(compiledIdentityRules.length === identityRules.length,
    `all ${identityRules.length} identity rules seeded and COMPILED into the engine (${compiledIdentityRules.length} did)`);

  const rulesFiring = (rule: any): boolean => {
    const id = idsByName.get(rule.name);
    return Boolean(id) && firedIds.has(id!);
  };

  // These are the events this test genuinely produced above. A rule listed here
  // that does not fire is a rule that would never fire in production either.
  const mustFire = [
    "Revoked AI Agent Continued to Act",
    "AI Agent Request Signature Failed to Verify",
    "AI Agent Request Signature Replayed",
    "AI Agent Presented an Attestation That No Longer Matches Its Grant",
    "AI Agent Repeatedly Reached for Capabilities It Was Not Granted",
    "AI Agent Type Revoked",
    "AI Agent Peer Verification Refused",
    "Human Approved a Consequential AI Agent Action",
  ];
  for (const name of mustFire) {
    const rule = identityRules.find((r) => r.name === name);
    ok(Boolean(rule) && rulesFiring(rule),
      `rule "${name}" matches an event the service actually emitted`);
  }

  // And the negative half: the audit must not be so generic that a rule fires on
  // an ordinary allow. A pack where every rule matches everything is not
  // detection, it is an alarm attached to a light switch.
  const allowOnly = emitted.filter((m) => /decision=allow/.test(m));
  const allowFiredIds = new Set<string>();
  for (const m of allowOnly) for (const id of engineMatches(m)) allowFiredIds.add(id);
  const firesOnAllow = identityRules.filter((r) => {
    const id = idsByName.get(r.name);
    return Boolean(id) && allowFiredIds.has(id!);
  });
  ok(firesOnAllow.length === 0,
    `no identity rule fires on a successful allow (${firesOnAllow.map((r) => r.name).join(", ") || "none"})`);

  // The reasons must be distinguishable from each other, or an investigator
  // cannot tell impersonation from clock drift.
  ok(emitted.some((m) => /reason="request timestamp is \d+s from server time/.test(m)),
    "a clock-skew denial is worded distinctly from a signature failure");

  // ── The behavioural-detector handshake ────────────────────────────────────
  // The module's header claims AIS-verified agents are covered by the UEBA
  // agent-divergence detector. That is only true if these events are keyed the
  // way that detector builds profiles — it reads `principal=` as the AGENT
  // (parseMCPJson fills it from clientInfo.name) and `tool=` as the observation.
  // Asserted against the detector's OWN extractors rather than by eyeballing the
  // format, so a change on either side fails here instead of silently filing
  // every agent's history under the wrong profile.
  {
    const ueba = readFileSync(new URL("../server/uebaEngine.ts", import.meta.url), "utf8");
    const idRe = /function _agentIdOf[\s\S]*?exec\(l\.message[^)]*\)/.exec(ueba)?.[0] ?? "";
    ok(/principal=/.test(idRe),
      "the UEBA profile builder still keys agents on principal= (the assumption below)");

    const verifyEvents = emitted.filter((m) => /decision=(?:allow|deny|escalate)/.test(m));
    // Assert the real property — principal IS the agent type and is NOT the
    // owner — rather than a proxy for it. ("contains no @" was the first
    // attempt and is wrong: an agent type legitimately carries a version
    // suffix like `poisoned-type@v1`.)
    const field = (m: string, k: string) => new RegExp(`\\b${k}=([^\\s]+)`).exec(m)?.[1] ?? "";
    const misfiled = verifyEvents.filter((m) => {
      const principal = field(m, "principal");
      return principal === "" || principal !== field(m, "agentType") || principal === field(m, "owner");
    });
    ok(verifyEvents.length > 0 && misfiled.length === 0,
      `AIS: principal= carries the AGENT, not the human — otherwise every identity decision lands on the OWNER's behavioural profile (${misfiled.length} misfiled)`);
    ok(verifyEvents.every((m) => /\btool=/.test(m)),
      "…and every verified action is emitted as a tool observation the divergence detector can baseline");
    ok(emitted.some((m) => /\bowner=[^\s]+@/.test(m)),
      "…while the answerable human rides in owner=, so attribution is not lost");
    ok(cap.entries.some((e) => typeof e.user === "string" && e.user.includes("@")),
      "…and the user column still holds the human, which is what groupBy and alert attribution read");
  }

  // ── Cleanup ──────────────────────────────────────────────────────────────
  await db.delete(agentIdentities).where(eq(agentIdentities.tenantId, TENANT));
  await db.delete(agentTypeRevocations).where(eq(agentTypeRevocations.tenantId, TENANT));
  await db.delete(agentPrincipalRevocations).where(eq(agentPrincipalRevocations.tenantId, TENANT));
  await db.delete(correlationRules).where(eq(correlationRules.tenantId, TENANT));

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Agent Identity Service: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("\n✅ identity is proved by a key ExSIEM never held, revocation bites on the next request,");
  console.log("   and every denial is both audited and covered by a rule that actually fires.");
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });

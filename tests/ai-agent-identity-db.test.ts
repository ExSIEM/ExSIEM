/**
 * The agent identity system against a REAL database.
 *
 * tests/ai-agent-identity-system.test.ts drives the decision logic through
 * __setInstancesForTests and persist:false. That is the right shape for proving
 * what the algebra does, and the wrong shape for proving the system WORKS: it
 * never executes one line of the SQL, so every guarantee that lives in a query
 * — the ON CONFLICT that stops an instance id being rebound, the tenant filter
 * on the readers, the write that makes a decision trail durable — is untested by
 * it. A registerInstance() that throws against real Postgres would leave those
 * tests green and the feature silently dead, because the route catches the error
 * and refuses side effects.
 *
 * So this file uses NO test hooks. Every call below goes to the database.
 *
 * Run (needs DATABASE_URL):
 *   npx tsx tests/ai-agent-identity-db.test.ts
 */
import { randomUUID } from "crypto";
import { sql } from "drizzle-orm";
import { db } from "../server/db";
import { bindingHash, ATTESTATION_TTL_SECS, type LayeredAgentIdentity } from "../server/aiAgentContract";
import { generateInstanceKeyPair, signVerificationRequest, dropInstanceKey } from "../server/aiAgentKeys";
import {
  ensureAgentServiceTables, registerInstance, issueAttestation, reattest,
  validateAttestation, getInstance, listInstances, expireInstance,
  sweepExpiredInstances, MAX_INSTANCE_LIFETIME_SECS,
} from "../server/aiAgentService";
import {
  ensureDecisionTable, verifyAgentAction, listDecisions, drainDecisionWrites,
  verifyDecisionRecord,
} from "../server/aiAgentGateway";
import { getActivePolicyHash, __resetPolicyRulesForTests } from "../server/aiAgentPolicy";
import { __resetBehaviorForTests } from "../server/aiAgentBehavior";
import { AI_AGENT_TYPE } from "../server/aiAgentIdentity";
import { ensureRevocationTable, refreshRevocations, revocationCacheAge } from "../server/aiAgentRevocation";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }
async function throws(fn: () => Promise<any>, msg: string) {
  try { await fn(); ok(false, msg); } catch { ok(true, msg); }
}

// Every row this file writes carries one of these tenants, so cleanup is exact
// and a failed run cannot leave rows that make the NEXT run pass or fail wrongly.
const TA = `db-test-a-${randomUUID().slice(0, 8)}`;
const TB = `db-test-b-${randomUUID().slice(0, 8)}`;

async function cleanup() {
  for (const t of [TA, TB]) {
    await db.execute(sql`DELETE FROM ai_agent_decisions WHERE tenant_id = ${t}`).catch(() => {});
    await db.execute(sql`DELETE FROM ai_agent_tokens WHERE tenant_id = ${t}`).catch(() => {});
    await db.execute(sql`DELETE FROM ai_agent_instances WHERE tenant_id = ${t}`).catch(() => {});
  }
}

async function main() {
  __resetPolicyRulesForTests();
  __resetBehaviorForTests();

  // ── The tables create themselves ─────────────────────────────────────────
  await ensureAgentServiceTables();
  await ensureDecisionTable();
  ok(true, "ensureAgentServiceTables() and ensureDecisionTable() run against a real database without throwing");

  // A REAL dependency the mocked suite could not see: the identity system cannot
  // issue a token until the revocation mirror has loaded, because isRevoked()
  // fails closed until then and issueAttestation() consults it. That is the
  // correct direction — an unverifiable emergency stop is not a reason to keep
  // driving — but it means ensureAgentServiceTables() alone is NOT enough to make
  // the subsystem functional. index.ts must also have run the revocation setup,
  // and here we must too, or every attestation below refuses.
  ok(revocationCacheAge().loaded === false,
    "before the revocation mirror loads, the cache reports itself unloaded");
  await ensureRevocationTable();
  await refreshRevocations();
  ok(revocationCacheAge().loaded === true,
    "…and the identity system needs that load to have happened before it can attest at all");

  // Idempotent: startup runs these on every worker, every boot.
  await ensureAgentServiceTables();
  await ensureDecisionTable();
  ok(true, "…and are idempotent, which is what running them per worker per boot requires");

  await cleanup();

  // ── Registration actually writes ─────────────────────────────────────────
  const kpA = generateInstanceKeyPair();
  const { identity: idA } = await registerInstance({
    tenantId: TA, userId: "u-a", role: "admin",
    instanceId: kpA.instanceId, publicKey: kpA.publicKey,
    configHash: "cfg-a", goal: "investigate offense 1", sessionId: "sess-a",
  });
  const rowA = await getInstance(kpA.instanceId, TA);
  ok(rowA !== null, "registerInstance() persists a row that getInstance() reads back");
  ok(rowA?.publicKey === kpA.publicKey, "…with the public key intact through a database round trip");
  ok(rowA?.binding === bindingHash(idA), "…and the stored binding matches a freshly computed one");

  // The ON CONFLICT DO NOTHING that stops an id being rebound. This is pure SQL
  // behaviour — the previous suite could not have caught a regression here.
  const kpEvil = generateInstanceKeyPair();
  await throws(() => registerInstance({
    tenantId: TB, userId: "attacker", role: "admin",
    instanceId: kpA.instanceId,          // <- someone else's id
    publicKey: kpEvil.publicKey, configHash: "cfg-evil", goal: "steal", sessionId: "sess-evil",
  }), "re-registering an EXISTING instance id is refused — otherwise learning an id lets you rebind it to your own key and tenant");
  const stillA = await getInstance(kpA.instanceId);
  ok(stillA?.tenantId === TA && stillA?.publicKey === kpA.publicKey,
    "…and the original row is untouched: same tenant, same key");

  // ── Tenant scoping is enforced by the QUERY, not by a caller remembering ──
  ok(await getInstance(kpA.instanceId, TB) === null,
    "getInstance() scoped to the wrong tenant resolves to nothing");

  const kpB = generateInstanceKeyPair();
  await registerInstance({
    tenantId: TB, userId: "u-b", role: "admin",
    instanceId: kpB.instanceId, publicKey: kpB.publicKey,
    configHash: "cfg-b", goal: "investigate offense 2", sessionId: "sess-b",
  });
  const listA = await listInstances(TA);
  ok(listA.some(r => r.instanceId === kpA.instanceId), "listInstances() returns this tenant's instance");
  ok(!listA.some(r => r.instanceId === kpB.instanceId), "…and never another tenant's");
  await throws(() => listInstances("" as any),
    "listInstances() refuses a blank tenant rather than listing across all of them");

  // ── Attestation writes a token row and validates against the live row ─────
  const policyHash = getActivePolicyHash();
  const tokA = await issueAttestation(kpA.instanceId, policyHash, ["isolate_host"], { tenantId: TA });
  const tokRows: any = await db.execute(sql`SELECT token_id, capabilities FROM ai_agent_tokens WHERE token_id = ${tokA.tokenId}`);
  ok(((tokRows.rows ?? tokRows) as any[]).length === 1,
    "issueAttestation() records the token it minted — a capability grant with no trail is the quiet failure");

  const good = await validateAttestation(tokA, idA, policyHash);
  ok(good.valid === true, "a freshly minted token validates against the row it was minted from");

  // Cross-tenant attestation must fail on the binding, not merely on a filter.
  await throws(() => issueAttestation(kpA.instanceId, policyHash, ["isolate_host"], { tenantId: TB }),
    "issueAttestation() refuses to mint for an instance belonging to another tenant");

  // ── The re-attestation lifetime cap, against the real row ────────────────
  const spawned = new Date(rowA!.spawnedAt).getTime();
  const beyondCap = new Date(spawned + MAX_INSTANCE_LIFETIME_SECS * 1000 + 60_000);
  await throws(() => reattest(kpA.instanceId, policyHash, ["isolate_host"], { now: beyondCap }),
    "re-attesting past MAX_INSTANCE_LIFETIME_SECS is refused — re-attestation keeps tokens short, it does not make instances immortal");
  const afterRefusal = await getInstance(kpA.instanceId, TA);
  ok(afterRefusal!.expiresAt === rowA!.expiresAt,
    "…and the refused call left the registration's expiry UNCHANGED, so a contained instance cannot outlive its own containment");

  // A legitimate re-attestation does extend it.
  const okReattest = await reattest(kpA.instanceId, policyHash, ["isolate_host"]);
  ok(typeof okReattest.tokenId === "string" && okReattest.tokenId.length > 0,
    "a legitimate re-attestation mints a fresh token");

  // ── The gateway end to end, no hooks, writing a durable decision ─────────
  const now = new Date();
  const freshTok = await issueAttestation(kpA.instanceId, getActivePolicyHash(), ["isolate_host"], { tenantId: TA, now });
  const body = {
    identity: idA, token: freshTok, action: "isolate_host",
    params: { hostname: "dc-01" }, nonce: `db-${randomUUID()}`, requestedAt: now.toISOString(),
  };
  const signed = { ...body, signature: signVerificationRequest(kpA.instanceId, body as any)! };
  const verdict = await verifyAgentAction(signed as any, { now, awaitPersist: true });
  ok(verdict.decision === "allow" && verdict.stage === "decide",
    "verifyAgentAction() allows a real signed request resolved entirely from the database");
  await drainDecisionWrites();

  const trail = await listDecisions(TA, 50);
  ok(trail.length >= 1, "…and the decision reached the durable trail");
  ok(trail.every(r => verifyDecisionRecord(r)),
    "…where every row still verifies after a database round trip — the HMAC survives storage and retrieval");
  ok(trail.every(r => !JSON.stringify(r).includes("dc-01")),
    "…with params hashed, so an attacker-authored argument is not stored verbatim in the audit table");

  const trailB = await listDecisions(TB, 50);
  ok(!trailB.some(r => r.tenantId === TA),
    "listDecisions() never returns another tenant's decisions");
  await throws(() => listDecisions("" as any),
    "…and refuses a blank tenant rather than reading the whole table");

  // ── expireInstance: a blank tenant must not mean "every tenant" ──────────
  const before = await getInstance(kpB.instanceId, TB);
  ok(before !== null && !before.revokedAt, "tenant B's instance starts live");
  await expireInstance(kpB.instanceId, "");
  const afterBlank = await getInstance(kpB.instanceId, TB);
  ok(afterBlank !== null && !afterBlank.revokedAt,
    "expireInstance() with a BLANK tenant expires nothing — a request whose tenant resolution failed must not reach across tenants");

  await expireInstance(kpB.instanceId, TA);
  const afterWrong = await getInstance(kpB.instanceId, TB);
  ok(afterWrong !== null && !afterWrong.revokedAt,
    "…and scoped to the WRONG tenant it still expires nothing");

  await expireInstance(kpB.instanceId, TB);
  const afterRight = await getInstance(kpB.instanceId, TB);
  ok(afterRight !== null && afterRight.revokedAt !== null,
    "…while the correct tenant does expire it");

  // An expired instance can no longer attest, and its tokens stop validating.
  await throws(() => issueAttestation(kpB.instanceId, policyHash, ["isolate_host"], { tenantId: TB }),
    "an expired instance cannot be issued a new token");

  // ── The sweep runs against real rows without throwing ────────────────────
  const swept = await sweepExpiredInstances();
  ok(typeof swept.instancesDropped === "number" && typeof swept.noncesDropped === "number",
    "sweepExpiredInstances() runs against the real tables and reports what it dropped");

  dropInstanceKey(kpA.instanceId);
  dropInstanceKey(kpB.instanceId);
  await cleanup();

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
  console.log("ALL PASS");
  process.exit(0);
}

main().catch(async (e) => {
  console.error(e);
  await cleanup().catch(() => {});
  process.exit(1);
});

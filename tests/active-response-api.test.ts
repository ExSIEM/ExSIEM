/**
 * Active Response server-side tests
 *
 * Covers the server half of active response without a live DB or full Express
 * app (which is heavy): the pure signature/validation helpers from
 * server/activeResponse.ts, the RBAC gate from server/rbac.ts, and the
 * storage-level action lifecycle against MemStorage (mark sent, accept
 * result, cross-agent isolation, TTL expiry sweep).
 */

// A signing secret + stub DB URL are required before the server modules load;
// set them here (top-level runs before the dynamic imports inside main()).
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function section(n: string) { console.log(`\n── ${n} ──`); }

async function main() {
  const {
    computeActionSignature,
    verifyActionSignature,
    validateAction,
    canonicalizeParams,
    canonicalActionPayload,
    computeActionSigEd25519,
  } = await import("../server/activeResponse");
  const { verifyAgentPayload, agentSigningPublicKeyBase64 } = await import("../server/agentSigning");
  const { requireAdmin } = await import("../server/rbac");
  const { MemStorage } = await import("../server/storage");

  // ── Signature roundtrip ─────────────────────────────────────────────────
  section("Signature compute/verify");
  const createdAt = new Date("2026-07-02T12:00:00.000Z");
  const base = { agentId: "agent-1", actionType: "block_ip", params: { ip: "203.0.113.9" }, createdAt, ttlSecs: 900 };
  const sig = computeActionSignature(base);
  assert(typeof sig === "string" && sig.length === 64, "signature is 64-hex-char HMAC-SHA256");
  assert(verifyActionSignature(base, sig), "verify accepts a good signature");
  assert(!verifyActionSignature({ ...base, params: { ip: "203.0.113.99" } }, sig), "verify rejects tampered params");
  assert(!verifyActionSignature({ ...base, ttlSecs: 60 }, sig), "verify rejects tampered ttl");
  assert(!verifyActionSignature(base, "deadbeef"), "verify rejects a wrong-length signature");
  // Param-order independence (canonicalization sorts keys)
  assert(
    canonicalizeParams({ b: 2, a: 1 }) === canonicalizeParams({ a: 1, b: 2 }),
    "params canonicalization is order-independent",
  );
  // The Ed25519 signature the AGENT verifies locally — over the exact string
  // the HMAC covers (tests/agent-signing-ed25519.test.ts proves the agent side).
  const sigEd = computeActionSigEd25519(base);
  assert(Buffer.from(sigEd, "base64").length === 64, "sigEd25519 is a 64-byte Ed25519 signature");
  assert(verifyAgentPayload(canonicalActionPayload(base), sigEd, agentSigningPublicKeyBase64()), "sigEd25519 verifies under the public key over the canonical action payload");
  assert(!verifyAgentPayload(canonicalActionPayload({ ...base, params: { ip: "203.0.113.99" } }), sigEd, agentSigningPublicKeyBase64()), "…and not over tampered params");
  assert(computeActionSigEd25519(base) === sigEd, "…and is deterministic, so a redelivered action carries the same value");

  // ── Parameter validation ─────────────────────────────────────────────────
  section("Parameter validation");
  assert(validateAction("block_ip", { ip: "203.0.113.9" }).ok, "block_ip valid IP accepted");
  assert(!validateAction("block_ip", { ip: "999.1.1.1" }).ok, "block_ip invalid IP rejected");
  assert(!validateAction("nope", {}).ok, "unknown actionType rejected (allowlist)");
  assert(!validateAction("kill_process", {}).ok, "kill_process without pid/name rejected");
  assert(validateAction("kill_process", { pid: 42 }).ok, "kill_process with positive pid accepted");
  assert(!validateAction("kill_process", { pid: 0 }).ok, "kill_process pid 0 rejected");
  assert(!validateAction("disable_user", { username: "bad user; rm" }).ok, "disable_user rejects unsafe username");
  assert(validateAction("isolate_host", {}).ok, "isolate_host accepts empty params");

  // ── RBAC gate ────────────────────────────────────────────────────────────
  section("RBAC gate (requireAdmin)");
  function runGate(role: string | undefined): number {
    let statusCode = 200;
    let nexted = false;
    const req: any = { user: role ? { role } : undefined };
    const res: any = { status: (c: number) => { statusCode = c; return { json: () => {} }; } };
    requireAdmin(req, res, () => { nexted = true; });
    return nexted ? 200 : statusCode;
  }
  assert(runGate("viewer") === 403, "viewer is denied (403)");
  assert(runGate("analyst") === 403, "analyst is denied (403)");
  assert(runGate("content_developer") === 403, "content_developer is denied (403)");
  assert(runGate("admin") === 200, "admin is allowed");
  assert(runGate("superadmin") === 200, "superadmin is allowed");
  assert(runGate(undefined) === 403, "unauthenticated/no-role is denied");

  // ── Storage lifecycle (MemStorage) ───────────────────────────────────────
  section("Action lifecycle (storage)");
  const storage = new MemStorage();
  const now = new Date();
  const created = await storage.createAgentAction({
    tenantId: "t1", agentId: "agent-1", actionType: "block_ip",
    params: { ip: "203.0.113.9" }, status: "pending", reason: "c2 beacon",
    requestedBy: "user-1", ttlSecs: 900,
    signature: computeActionSignature({ agentId: "agent-1", actionType: "block_ip", params: { ip: "203.0.113.9" }, createdAt: now, ttlSecs: 900 }),
    createdAt: now,
  } as any);
  assert(!!created.id && created.status === "pending", "createAgentAction returns a pending row");

  let pending = await storage.getPendingAgentActions("agent-1");
  assert(pending.length === 1, "pending action is returned to its agent");
  assert((await storage.getPendingAgentActions("other-agent")).length === 0, "another agent sees no actions (isolation)");

  await storage.updateAgentActionStatus(created.id, "sent");
  const afterSent = await storage.getAgentActionById(created.id);
  assert(afterSent!.status === "sent" && !!afterSent!.sentAt, "mark sent sets status + sentAt");
  // 'sent' actions are still redelivered until acked/expired
  assert((await storage.getPendingAgentActions("agent-1")).length === 1, "sent action is still redelivered");

  await storage.updateAgentActionStatus(created.id, "completed", { message: "blocked", exitCode: 0 });
  const done = await storage.getAgentActionById(created.id);
  assert(done!.status === "completed" && !!done!.completedAt && (done!.result as any).message === "blocked", "result recorded on completion");
  assert((await storage.getPendingAgentActions("agent-1")).length === 0, "completed action no longer pending");

  // ── TTL expiry sweep ──────────────────────────────────────────────────────
  section("TTL expiry sweep");
  const stale = await storage.createAgentAction({
    tenantId: "t1", agentId: "agent-2", actionType: "kill_process", params: { pid: 42 },
    status: "pending", reason: "stale", requestedBy: "user-1", ttlSecs: 60,
    signature: "x", createdAt: new Date(Date.now() - 120_000),
  } as any);
  assert((await storage.getPendingAgentActions("agent-2")).length === 0, "past-TTL action is excluded from pending");
  // The sweep returns the ROWS it expired, not a count: a count cannot name the
  // host whose containment never ran, and server/index.ts needs the agent and
  // the verb to raise a useful alert (see server/expiredActionAlerts.ts).
  const swept = await storage.expireStaleAgentActions();
  assert(Array.isArray(swept), "the sweep returns the expired rows, not a bare count");
  assert(swept.length >= 1, "sweep marks at least one stale action expired");
  const sweptStale = swept.find((a: any) => a.agentId === "agent-2");
  assert(!!sweptStale, "…and the returned row identifies WHICH agent lost its action");
  assert(sweptStale?.actionType === "kill_process", "…and WHICH verb never ran");
  assert(sweptStale?.tenantId === "t1", "…and which tenant to alert");
  assert((await storage.getAgentActionById(stale.id))!.status === "expired", "stale action status is 'expired'");

  // ── Audit list ─────────────────────────────────────────────────────────────
  section("Audit list");
  const all = await storage.getAgentActions("t1", {});
  assert(all.length === 2, "getAgentActions lists tenant actions");
  const onlyAgent1 = await storage.getAgentActions("t1", { agentId: "agent-1" });
  assert(onlyAgent1.length === 1 && onlyAgent1[0].agentId === "agent-1", "getAgentActions filters by agentId");

  console.log(`\n═══════════════════════════════════════════════════`);
  console.log(`  Active Response API tests: ${passed} passed, ${failed} failed`);
  console.log(`═══════════════════════════════════════════════════`);
  if (failed > 0) { failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
  console.log("\n✅ All active-response API tests passed!");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(2); });

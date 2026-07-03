/**
 * Live Query server-side tests
 *
 * Covers the server half of live query without a live DB or full Express app:
 * the pure signature/validation helpers from server/liveQuery.ts, the RBAC gate
 * from server/rbac.ts, the result-size bounding, and the storage-level query
 * lifecycle against MemStorage (mark sent, accept result, cross-agent
 * isolation, TTL expiry sweep).
 */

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
    computeQuerySignature,
    verifyQuerySignature,
    validateQuery,
    canonicalizeQueryParams,
    boundResult,
    MAX_RESULT_ROWS,
  } = await import("../server/liveQuery");
  const { requireAdmin } = await import("../server/rbac");
  const { MemStorage } = await import("../server/storage");

  // ── Signature roundtrip ─────────────────────────────────────────────────
  section("Signature compute/verify");
  const createdAt = new Date("2026-07-02T12:00:00.000Z");
  const base = { agentId: "agent-1", queryType: "file", params: { path: "/etc/hostname" }, createdAt, ttlSecs: 300 };
  const sig = computeQuerySignature(base);
  assert(typeof sig === "string" && sig.length === 64, "signature is 64-hex-char HMAC-SHA256");
  assert(verifyQuerySignature(base, sig), "verify accepts a good signature");
  assert(!verifyQuerySignature({ ...base, params: { path: "/etc/shadow" } }, sig), "verify rejects tampered params");
  assert(!verifyQuerySignature({ ...base, ttlSecs: 60 }, sig), "verify rejects tampered ttl");
  assert(!verifyQuerySignature({ ...base, queryType: "processes" }, sig), "verify rejects tampered queryType");
  assert(!verifyQuerySignature(base, "deadbeef"), "verify rejects a wrong-length signature");
  assert(canonicalizeQueryParams({ b: 2, a: 1 }) === canonicalizeQueryParams({ a: 1, b: 2 }), "params canonicalization is order-independent");

  // ── Parameter validation (allowlist) ─────────────────────────────────────
  section("Parameter validation");
  assert(validateQuery("processes", {}).ok, "processes accepts empty params");
  assert(validateQuery("processes", undefined).ok, "processes accepts missing params");
  assert(!validateQuery("shell_exec", {}).ok, "unknown queryType rejected (allowlist)");
  assert(validateQuery("file", { path: "/etc/hostname" }).ok, "file with a path accepted");
  assert(!validateQuery("file", {}).ok, "file without a path rejected");
  assert(!validateQuery("file", { path: "/etc/pa\nss" }).ok, "file with newline in path rejected");
  assert(validateQuery("installed_package", { name: "openssl" }).ok, "installed_package with name accepted");
  assert(!validateQuery("installed_package", { name: "bad; rm -rf /" }).ok, "installed_package rejects unsafe name");
  assert(validateQuery("find_file", { dir: "/etc", namePattern: "*.conf" }).ok, "find_file abs dir + glob accepted");
  assert(!validateQuery("find_file", { dir: "etc", namePattern: "*.conf" }).ok, "find_file rejects relative dir");
  assert(!validateQuery("find_file", { dir: "/etc", namePattern: "../../x" }).ok, "find_file rejects namePattern with separators");
  assert(!validateQuery("file", { path: "/etc/hostname", extra: 1 }).ok, "file rejects extra params (strict)");

  // ── Result bounding ──────────────────────────────────────────────────────
  section("Result size bounding");
  const small = boundResult([{ a: 1 }, { a: 2 }]);
  assert(!small.truncated && small.rowCount === 2, "small result passes through untruncated");
  const tooMany = boundResult(Array.from({ length: MAX_RESULT_ROWS + 50 }, (_, i) => ({ i })));
  assert(tooMany.truncated && tooMany.rowCount === MAX_RESULT_ROWS && !!tooMany.note, "oversized row count truncated to cap with a note");
  const notArray = boundResult(null as any);
  assert(notArray.rowCount === 0 && !notArray.truncated, "non-array result -> empty");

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
  section("Query lifecycle (storage)");
  const storage = new MemStorage();
  const now = new Date();
  const created = await storage.createAgentQuery({
    tenantId: "t1", agentId: "agent-1", queryType: "file",
    params: { path: "/etc/hostname" }, status: "pending",
    requestedBy: "user-1", ttlSecs: 300,
    signature: computeQuerySignature({ agentId: "agent-1", queryType: "file", params: { path: "/etc/hostname" }, createdAt: now, ttlSecs: 300 }),
    createdAt: now,
  } as any);
  assert(!!created.id && created.status === "pending", "createAgentQuery returns a pending row");

  const pending = await storage.getPendingAgentQueries("agent-1");
  assert(pending.length === 1, "pending query is returned to its agent");
  assert((await storage.getPendingAgentQueries("other-agent")).length === 0, "another agent sees no queries (isolation)");

  await storage.updateAgentQueryStatus(created.id, "sent");
  const afterSent = await storage.getAgentQueryById(created.id);
  assert(afterSent!.status === "sent" && !!afterSent!.sentAt, "mark sent sets status + sentAt");
  assert((await storage.getPendingAgentQueries("agent-1")).length === 1, "sent query is still redelivered");

  await storage.updateAgentQueryStatus(created.id, "completed", { rows: [{ path: "/etc/hostname", exists: true }] }, 1);
  const done = await storage.getAgentQueryById(created.id);
  assert(done!.status === "completed" && !!done!.completedAt && done!.rowCount === 1 && (done!.result as any).rows.length === 1, "result + rowCount recorded on completion");
  assert((await storage.getPendingAgentQueries("agent-1")).length === 0, "completed query no longer pending");

  // ── Cross-agent result isolation (simulating the route's ownership check) ──
  section("Cross-agent ownership");
  const q2 = await storage.createAgentQuery({
    tenantId: "t1", agentId: "agent-1", queryType: "processes", params: {},
    status: "pending", requestedBy: "user-1", ttlSecs: 300, signature: "x", createdAt: new Date(),
  } as any);
  const fetched = await storage.getAgentQueryById(q2.id);
  assert(fetched!.agentId === "agent-1", "query records its owning agent (route rejects a mismatch as 403)");

  // ── TTL expiry sweep ──────────────────────────────────────────────────────
  section("TTL expiry sweep");
  const stale = await storage.createAgentQuery({
    tenantId: "t1", agentId: "agent-2", queryType: "processes", params: {},
    status: "pending", requestedBy: "user-1", ttlSecs: 60,
    signature: "x", createdAt: new Date(Date.now() - 120_000),
  } as any);
  assert((await storage.getPendingAgentQueries("agent-2")).length === 0, "past-TTL query is excluded from pending");
  const n = await storage.expireStaleAgentQueries();
  assert(n >= 1, "sweep marks at least one stale query expired");
  assert((await storage.getAgentQueryById(stale.id))!.status === "expired", "stale query status is 'expired'");

  // ── Audit list ─────────────────────────────────────────────────────────────
  section("Audit list");
  const all = await storage.getAgentQueries("t1", {});
  assert(all.length === 3, "getAgentQueries lists tenant queries");
  const onlyAgent1 = await storage.getAgentQueries("t1", { agentId: "agent-1" });
  assert(onlyAgent1.length === 2 && onlyAgent1.every((q: any) => q.agentId === "agent-1"), "getAgentQueries filters by agentId");

  console.log(`\n═══════════════════════════════════════════════════`);
  console.log(`  Live Query API tests: ${passed} passed, ${failed} failed`);
  console.log(`═══════════════════════════════════════════════════`);
  if (failed > 0) { failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
  console.log("\n✅ All live-query API tests passed!");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(2); });

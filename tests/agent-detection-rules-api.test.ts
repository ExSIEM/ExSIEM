/**
 * Agent-detection-rules server-side tests
 *
 * Covers the server half of agent-side pre-detection without a live DB or full
 * Express app: the detection-rule validator from server/predetect.ts (which
 * mirrors the agent validator), the config-pull assembly
 * (assembleDetectionRuleBlock over enabled rows), the RBAC gate that guards the
 * management routes (requireContentDev), and the storage-level rule lifecycle
 * + tenant isolation against MemStorage.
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
  const { validateDetectionRule, assembleDetectionRuleBlock, VALID_TARGETS } = await import("../server/predetect");
  const { requireContentDev } = await import("../server/rbac");
  const { MemStorage } = await import("../server/storage");

  // ── Validator (valid / invalid) ───────────────────────────────────────────
  section("Detection-rule validation");
  assert(validateDetectionRule({ id: "r", name: "R", target: "process", match: { any: [{ field: "cmd", contains: "x" }] } }).ok, "minimal process rule accepted");
  assert(validateDetectionRule({ id: "r", name: "R", target: "log", mitre: "T1110", match: { any: [{ field: "line", contains: "Failed password" }] }, threshold: { count: 5, windowSecs: 60 } }).ok, "thresholded log rule + mitre accepted");
  assert(validateDetectionRule({ id: "r", name: "R", target: "process", match: { all: [{ field: "cmd", regex: "curl" }, { field: "cmd", contains: ".sh" }] } }).ok, "all + regex + contains accepted");
  assert(!validateDetectionRule({ name: "R", target: "process", match: { any: [{ field: "cmd", contains: "x" }] } }).ok, "missing id rejected");
  assert(!validateDetectionRule({ id: "r", name: "R", target: "nope", match: { any: [{ field: "cmd", contains: "x" }] } }).ok, "bad target rejected");
  assert(!validateDetectionRule({ id: "r", name: "R", target: "process", match: { any: [{ field: "line", contains: "x" }] } }).ok, "field/target mismatch rejected");
  assert(!validateDetectionRule({ id: "r", name: "R", target: "process", match: { any: [{ field: "cmd", regex: "(" }] } }).ok, "invalid regex rejected (not thrown)");
  assert(!validateDetectionRule({ id: "r", name: "R", target: "process", match: { any: [{ field: "cmd", contains: "x", equals: "y" }] } }).ok, "two matchers rejected");
  assert(!validateDetectionRule({ id: "r", name: "R", target: "log", match: { any: [{ field: "line", contains: "x" }] }, threshold: { count: 5 } }).ok, "threshold missing windowSecs rejected");
  assert(!validateDetectionRule("nope").ok, "non-object rejected");
  assert(VALID_TARGETS.has("process") && VALID_TARGETS.has("log"), "VALID_TARGETS exported");

  // ── Config-pull assembly ──────────────────────────────────────────────────
  section("assembleDetectionRuleBlock");
  {
    const rows: any[] = [
      { id: "row1", name: "proc-a", severity: "critical", target: "process", enabled: true, mitre: "T1059", definition: { id: "d1", name: "orig", target: "process", match: { any: [{ field: "cmd", contains: "x" }] } } },
      { id: "row2", name: "disabled", severity: "high", target: "log", enabled: false, definition: { id: "d2", name: "d2", target: "log", match: { any: [{ field: "line", contains: "y" }] } } },
      { id: "row3", name: "invalid", severity: "high", target: "process", enabled: true, definition: { id: "d3", name: "d3", target: "process", match: {} } },
    ];
    const block = assembleDetectionRuleBlock(rows);
    assert(block.rules.length === 1, "only enabled valid row included (disabled + invalid skipped)");
    assert(block.rules[0].name === "proc-a" && block.rules[0].severity === "critical", "row name/severity override embedded definition");
    assert(block.rules[0].mitre === "T1059", "row mitre applied");
  }

  // ── RBAC gate ─────────────────────────────────────────────────────────────
  section("RBAC gate (requireContentDev)");
  function runGate(role: string | undefined): number {
    let statusCode = 200;
    let nexted = false;
    const req: any = { user: role ? { role } : undefined };
    const res: any = { status: (c: number) => { statusCode = c; return { json: () => {} }; } };
    requireContentDev(req, res, () => { nexted = true; });
    return nexted ? 200 : statusCode;
  }
  assert(runGate("viewer") === 403, "viewer is denied (403)");
  assert(runGate("analyst") === 403, "analyst is denied (403)");
  assert(runGate("content_developer") === 200, "content_developer is allowed");
  assert(runGate("admin") === 200, "admin is allowed");
  assert(runGate(undefined) === 403, "unauthenticated/no-role is denied");

  // ── Storage lifecycle + tenant isolation (MemStorage) ─────────────────────
  section("Agent-detection-rule lifecycle (storage)");
  const storage = new MemStorage();
  const procRule = await storage.createAgentDetectionRule({ tenantId: "t1", name: "p1", severity: "high", target: "process", enabled: true, definition: { id: "p1", name: "p1", target: "process", match: { any: [{ field: "cmd", contains: "x" }] } } } as any);
  const logRule = await storage.createAgentDetectionRule({ tenantId: "t1", name: "l1", severity: "critical", target: "log", enabled: true, definition: { id: "l1", name: "l1", target: "log", match: { any: [{ field: "line", contains: "y" }] } } } as any);
  await storage.createAgentDetectionRule({ tenantId: "t2", name: "other", severity: "low", target: "process", enabled: true, definition: { id: "o", name: "o", target: "process", match: { any: [{ field: "cmd", contains: "z" }] } } } as any);
  assert(!!procRule.id && procRule.enabled === true, "createAgentDetectionRule returns a persisted row");

  const t1 = await storage.getAgentDetectionRules("t1");
  assert(t1.length === 2, "getAgentDetectionRules is tenant-scoped");

  await storage.updateAgentDetectionRule(logRule.id, { enabled: false });
  const enabledOnly = await storage.getAgentDetectionRules("t1", true);
  assert(enabledOnly.length === 1 && enabledOnly[0].id === procRule.id, "enabledOnly filter drops disabled rows");

  await storage.deleteAgentDetectionRule(procRule.id, "t2");
  assert((await storage.getAgentDetectionRules("t1")).length === 2, "delete refuses cross-tenant id/tenant mismatch");
  await storage.deleteAgentDetectionRule(procRule.id, "t1");
  assert((await storage.getAgentDetectionRules("t1")).length === 1, "delete removes the row for its own tenant");

  // ── Summary ────────────────────────────────────────────────────────────────
  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Agent-detection-rules server tests: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════\n");
  if (failed > 0) {
    console.log("Failures:\n" + failures.map((f) => `  - ${f}`).join("\n"));
    process.exit(1);
  }
  console.log("✅ All agent-detection-rules server tests passed!");
}

main().catch((e) => { console.error(e); process.exit(1); });

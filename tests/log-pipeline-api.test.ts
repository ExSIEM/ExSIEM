/**
 * Log-pipeline server-side tests
 *
 * Covers the server half of the edge log pipeline without a live DB or full
 * Express app: the pipeline-rule validator from server/logPipeline.ts (which
 * mirrors the agent validator), the config-pull assembly
 * (assembleLogPipelineBlock over enabled rows ordered by priority), the RBAC
 * gate that guards the management routes (requireContentDev), and the
 * storage-level rule lifecycle + tenant isolation + priority ordering against
 * MemStorage.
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
  const { validatePipelineRule, assembleLogPipelineBlock, BUILTIN_REDACTION_NAMES } = await import("../server/logPipeline");
  const { requireContentDev } = await import("../server/rbac");
  const { MemStorage } = await import("../server/storage");

  // ── Rule-JSON validator (valid / invalid) ─────────────────────────────────
  section("Pipeline-rule validation");
  assert(validatePipelineRule({ id: "r", action: { type: "drop" } }).ok, "minimal drop rule accepted");
  assert(validatePipelineRule({ id: "r", match: { source: "nginx", level: "debug", messageRegex: "ping" }, action: { type: "drop" } }).ok, "full match block accepted");
  assert(validatePipelineRule({ id: "r", match: { field: { name: "path", regex: "^/x$" } }, action: { type: "sample", rate: 0.25 } }).ok, "field match + sample accepted");
  assert(validatePipelineRule({ id: "r", action: { type: "redact", patterns: ["email", "aws-key", "\\d{3}"], replacement: "###" } }).ok, "redact with builtins + custom accepted");
  assert(validatePipelineRule({ id: "r", action: { type: "enrich", tags: { env: "prod" }, fields: { dc: "e1" } } }).ok, "enrich accepted");

  assert(!validatePipelineRule({ action: { type: "drop" } }).ok, "missing id rejected");
  assert(!validatePipelineRule("nope").ok, "non-object rejected");
  assert(!validatePipelineRule({ id: "r" }).ok, "missing action rejected");
  assert(!validatePipelineRule({ id: "r", action: { type: "bogus" } }).ok, "unknown action type rejected");
  assert(!validatePipelineRule({ id: "r", action: { type: "sample", rate: 1.5 } }).ok, "sample rate>1 rejected");
  assert(!validatePipelineRule({ id: "r", action: { type: "sample" } }).ok, "sample without rate rejected");
  assert(!validatePipelineRule({ id: "r", action: { type: "redact", patterns: [] } }).ok, "empty redact patterns rejected");
  assert(!validatePipelineRule({ id: "r", action: { type: "redact", patterns: ["("] } }).ok, "invalid custom redact regex rejected (not thrown)");
  assert(!validatePipelineRule({ id: "r", match: { messageRegex: "(" }, action: { type: "drop" } }).ok, "invalid messageRegex rejected");
  assert(!validatePipelineRule({ id: "r", match: { field: { name: "x" } }, action: { type: "drop" } }).ok, "field without regex rejected");
  assert(!validatePipelineRule({ id: "r", action: { type: "enrich" } }).ok, "enrich without tags/fields rejected");
  assert(!validatePipelineRule({ id: "r", action: { type: "enrich", tags: { a: { nested: 1 } } } }).ok, "enrich non-scalar tag value rejected");
  assert(BUILTIN_REDACTION_NAMES.includes("secret") && BUILTIN_REDACTION_NAMES.includes("email"), "built-in redaction names exported");

  // ── ReDoS guard: a compilable but catastrophic-backtracking pattern in any
  //    regex slot is rejected (it would ship to agents and hang the fleet). ────
  section("ReDoS guard on pipeline regexes");
  const evilRegexes = ["(a+)+$", "(\\d+)*$", ".*a.*a.*b", "\\d+\\d+\\d+x", "(a|a)+", "([a-z]+)+$", "[a-z]+[a-z]+x"];
  for (const p of evilRegexes) {
    assert(!validatePipelineRule({ id: "r", match: { messageRegex: p }, action: { type: "drop" } }).ok, `messageRegex ReDoS rejected: ${p}`);
    assert(!validatePipelineRule({ id: "r", match: { field: { name: "f", regex: p } }, action: { type: "drop" } }).ok, `field.regex ReDoS rejected: ${p}`);
    assert(!validatePipelineRule({ id: "r", action: { type: "redact", patterns: [p] } }).ok, `redact ReDoS rejected: ${p}`);
  }
  // Legitimate patterns — including the common `\s*[class]+` and bounded forms —
  // must still be ACCEPTED (no false positives that would silently drop rules).
  const goodRegexes = ["failed login", "user=(\\w+)", "token[:=]\\s*[A-Za-z0-9._-]+", "\\b\\d{3}-\\d{2}-\\d{4}\\b", "password=\\S+", "(GET|POST) /\\S+", "key:\\s*[\\w.-]+"];
  for (const p of goodRegexes) {
    assert(validatePipelineRule({ id: "r", match: { messageRegex: p }, action: { type: "drop" } }).ok, `legit messageRegex accepted: ${p}`);
    assert(validatePipelineRule({ id: "r", action: { type: "redact", patterns: [p] } }).ok, `legit redact pattern accepted: ${p}`);
  }
  // A stored rule carrying a ReDoS regex is SKIPPED by the assembler (never shipped).
  {
    const rows: any[] = [{ id: "evil", enabled: true, priority: 1, definition: { id: "evil", match: { messageRegex: "(a+)+$" }, action: { type: "drop" } } }];
    assert(assembleLogPipelineBlock(rows).rules.length === 0, "assembler drops a stored rule whose regex is ReDoS-unsafe");
  }

  // ── Config-pull assembly (ordered by priority, enabled-only, validated) ────
  section("assembleLogPipelineBlock");
  {
    const rows: any[] = [
      { id: "row-b", enabled: true, priority: 20, definition: { id: "orig-b", action: { type: "enrich", tags: { env: "prod" } } } },
      { id: "row-a", enabled: true, priority: 10, definition: { id: "orig-a", action: { type: "drop" }, match: { source: "nginx" } } },
      { id: "row-disabled", enabled: false, priority: 5, definition: { id: "d", action: { type: "drop" } } },
      { id: "row-invalid", enabled: true, priority: 1, definition: { id: "bad", action: { type: "explode" } } },
    ];
    // Callers pass rows already ordered by priority; simulate that here.
    const ordered = rows.slice().sort((x, y) => x.priority - y.priority);
    const block = assembleLogPipelineBlock(ordered);
    assert(block.rules.length === 2, "only enabled + valid rows included (disabled + invalid skipped)");
    assert(block.rules[0].id === "row-a" && block.rules[1].id === "row-b", "rules ordered by priority, row id wins over embedded id");
    assert(block.rules[0].action.type === "drop" && block.rules[1].action.type === "enrich", "definitions surfaced intact");
  }

  // ── RBAC gate ──────────────────────────────────────────────────────────────
  section("RBAC gate (requireContentDev)");
  function runGate(role: string | undefined): number {
    let statusCode = 200;
    let nexted = false;
    const req: any = { user: role ? { role } : undefined };
    const res: any = { status: (c: number) => { statusCode = c; return { json: () => {} }; } };
    requireContentDev(req, res, () => { nexted = true; });
    return nexted ? 200 : statusCode;
  }
  assert(runGate("viewer") === 403, "viewer denied");
  assert(runGate("analyst") === 403, "analyst denied");
  assert(runGate("content_developer") === 200, "content_developer allowed");
  assert(runGate("admin") === 200, "admin allowed");
  assert(runGate(undefined) === 403, "unauthenticated denied");

  // ── Storage lifecycle + tenant isolation + ordering ────────────────────────
  section("Pipeline-rule lifecycle (storage)");
  const storage = new MemStorage();
  const r1 = await storage.createLogPipelineRule({ tenantId: "t1", name: "drop-noise", enabled: true, priority: 30, definition: { id: "d1", action: { type: "drop" } } } as any);
  const r2 = await storage.createLogPipelineRule({ tenantId: "t1", name: "redact", enabled: true, priority: 10, definition: { id: "d2", action: { type: "redact", patterns: ["email"] } } } as any);
  await storage.createLogPipelineRule({ tenantId: "t2", name: "other-tenant", enabled: true, priority: 1, definition: { id: "x", action: { type: "drop" } } } as any);
  assert(!!r1.id && r1.enabled === true && r1.priority === 30, "createLogPipelineRule persists row with fields");

  const t1 = await storage.getLogPipelineRules("t1");
  assert(t1.length === 2, "getLogPipelineRules is tenant-scoped");
  assert(t1[0].id === r2.id && t1[1].id === r1.id, "rows returned ascending by priority (r2=10 before r1=30)");

  await storage.updateLogPipelineRule(r2.id, { enabled: false });
  const enabledOnly = await storage.getLogPipelineRules("t1", true);
  assert(enabledOnly.length === 1 && enabledOnly[0].id === r1.id, "enabledOnly filter drops disabled rules");

  await storage.updateLogPipelineRule(r1.id, { priority: 5 });
  assert((await storage.getLogPipelineRules("t1"))[0].id === r1.id, "priority update reorders");

  await storage.deleteLogPipelineRule(r1.id, "t2");
  assert((await storage.getLogPipelineRules("t1")).length === 2, "delete refuses cross-tenant id/tenant mismatch");
  await storage.deleteLogPipelineRule(r1.id, "t1");
  assert((await storage.getLogPipelineRules("t1")).length === 1, "delete removes the row for its own tenant");
  assert((await storage.getLogPipelineRules("t2")).length === 1, "other tenant's rules untouched (isolation)");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Log-pipeline server tests: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════\n");
  if (failed > 0) {
    console.log("Failures:\n" + failures.map((f) => `  - ${f}`).join("\n"));
    process.exit(1);
  }
  console.log("✅ All log-pipeline server tests passed!");
}

main().catch((e) => { console.error(e); process.exit(1); });

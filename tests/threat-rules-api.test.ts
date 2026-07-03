/**
 * Threat-rules server-side tests
 *
 * Covers the server half of endpoint threat scanning without a live DB or full
 * Express app: the YARA-JSON + hash validators from server/threatScan.ts
 * (which mirror the agent validator), the config-pull assembly
 * (assembleThreatScanBlock over enabled rules), the RBAC gate that guards the
 * management routes (requireContentDev), and the storage-level rule lifecycle
 * against MemStorage.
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
    validateYaraRule,
    validateHashEntry,
    validateThreatRuleDefinition,
    assembleThreatScanBlock,
  } = await import("../server/threatScan");
  const { requireContentDev } = await import("../server/rbac");
  const { MemStorage } = await import("../server/storage");

  // ── YARA-JSON validator (valid / invalid schemas) ─────────────────────────
  section("YARA-JSON validation");
  assert(validateYaraRule({ id: "r", name: "R", strings: [{ id: "$a", text: "x" }], condition: "any" }).ok, "minimal valid rule accepted");
  assert(validateYaraRule({ id: "r", name: "R", strings: [{ id: "$a", hex: "4D 5A ?? 00" }, { id: "$b", regex: "e[0-9]+", nocase: true }], condition: "$a or $b" }).ok, "hex + regex + boolean condition accepted");
  assert(validateYaraRule({ id: "r", name: "R", strings: [{ id: "$a", text: "x" }, { id: "$b", text: "y" }, { id: "$c", text: "z" }], condition: "2 of them" }).ok, "'N of them' accepted");
  assert(!validateYaraRule({ name: "R", strings: [{ id: "$a", text: "x" }], condition: "any" }).ok, "missing id rejected");
  assert(!validateYaraRule({ id: "r", name: "R", strings: [], condition: "any" }).ok, "empty strings rejected");
  assert(!validateYaraRule({ id: "r", name: "R", strings: [{ id: "a", text: "x" }], condition: "any" }).ok, "string id without $ rejected");
  assert(!validateYaraRule({ id: "r", name: "R", strings: [{ id: "$a", regex: "(" }], condition: "any" }).ok, "invalid regex rejected (not thrown)");
  assert(!validateYaraRule({ id: "r", name: "R", strings: [{ id: "$a", hex: "ZZ" }], condition: "any" }).ok, "invalid hex rejected");
  assert(!validateYaraRule({ id: "r", name: "R", strings: [{ id: "$a", text: "x" }], condition: "$a and $missing" }).ok, "unknown id in condition rejected");
  assert(!validateYaraRule({ id: "r", name: "R", strings: [{ id: "$a", text: "x", hex: "41" }], condition: "any" }).ok, "two pattern kinds rejected");
  assert(!validateYaraRule("not an object").ok, "non-object rejected");

  // ── Hash validator ────────────────────────────────────────────────────────
  section("Hash validation");
  assert(validateHashEntry({ hash: "a".repeat(64) }).ok, "sha256 length inferred");
  assert(validateHashEntry({ hash: "b".repeat(32), algo: "md5" }).ok, "md5 accepted");
  assert(!validateHashEntry({ hash: "b".repeat(32), algo: "sha256" }).ok, "algo/length mismatch rejected");
  assert(!validateHashEntry({ hash: "nothex!!" }).ok, "non-hex rejected");
  assert(validateThreatRuleDefinition("hash", { hash: "c".repeat(40) }).ok, "kind=hash routes to hash validator (sha1)");
  assert(validateThreatRuleDefinition("yara", { id: "r", name: "R", strings: [{ id: "$a", text: "x" }], condition: "any" }).ok, "kind=yara routes to yara validator");
  assert(!validateThreatRuleDefinition("bogus", {}).ok, "unknown kind rejected");

  // ── Config-pull assembly ──────────────────────────────────────────────────
  section("assembleThreatScanBlock");
  {
    const rules: any[] = [
      { kind: "hash", name: "bad-a", severity: "critical", enabled: true, source: "feed-x", definition: { hash: "d".repeat(64) } },
      { kind: "hash", name: "disabled", severity: "high", enabled: false, definition: { hash: "e".repeat(64) } },
      { kind: "yara", name: "yara-a", severity: "high", enabled: true, definition: { id: "y1", name: "orig", strings: [{ id: "$a", text: "x" }], condition: "any" } },
      { kind: "yara", name: "invalid", severity: "high", enabled: true, definition: { id: "bad", strings: [] } },
    ];
    const block = assembleThreatScanBlock(rules);
    assert(block.hashes.length === 1, "only enabled valid hash rule included");
    assert(block.hashes[0].name === "bad-a" && block.hashes[0].severity === "critical" && block.hashes[0].source === "feed-x", "hash row fields surfaced");
    assert(block.yaraRules.length === 1, "only valid enabled yara rule included (invalid skipped)");
    assert(block.yaraRules[0].name === "yara-a", "row name overrides embedded rule name");
  }

  // ── RBAC gate (requireContentDev) on management routes ────────────────────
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

  // ── Storage lifecycle (MemStorage) ────────────────────────────────────────
  section("Threat-rule lifecycle (storage)");
  const storage = new MemStorage();
  const hashRule = await storage.createThreatRule({ tenantId: "t1", kind: "hash", name: "h1", severity: "high", enabled: true, definition: { hash: "f".repeat(64) } } as any);
  const yaraRule = await storage.createThreatRule({ tenantId: "t1", kind: "yara", name: "y1", severity: "critical", enabled: true, definition: { id: "y1", name: "y1", strings: [{ id: "$a", text: "x" }], condition: "any" } } as any);
  await storage.createThreatRule({ tenantId: "t2", kind: "hash", name: "other-tenant", severity: "low", enabled: true, definition: { hash: "0".repeat(64) } } as any);
  assert(!!hashRule.id && hashRule.enabled === true, "createThreatRule returns a persisted row");

  const t1 = await storage.getThreatRules("t1");
  assert(t1.length === 2, "getThreatRules is tenant-scoped");

  await storage.updateThreatRule(yaraRule.id, { enabled: false });
  const enabledOnly = await storage.getThreatRules("t1", true);
  assert(enabledOnly.length === 1 && enabledOnly[0].id === hashRule.id, "enabledOnly filter drops disabled rules");

  await storage.deleteThreatRule(hashRule.id, "t2");
  assert((await storage.getThreatRules("t1")).length === 2, "delete refuses cross-tenant id/tenant mismatch");
  await storage.deleteThreatRule(hashRule.id, "t1");
  assert((await storage.getThreatRules("t1")).length === 1, "delete removes the row for its own tenant");

  // ── Summary ────────────────────────────────────────────────────────────────
  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Threat-rules server tests: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════\n");
  if (failed > 0) {
    console.log("Failures:\n" + failures.map((f) => `  - ${f}`).join("\n"));
    process.exit(1);
  }
  console.log("✅ All threat-rules server tests passed!");
}

main().catch((e) => { console.error(e); process.exit(1); });

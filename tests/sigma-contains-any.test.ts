/**
 * Engine-level any-of operator for long Sigma value-lists.
 *
 * A Sigma `Field|contains: [v1, v2, … v40]` is an OR. The importer collapsed it
 * into one alternation regex, which the correlation engine rejects past 500 chars
 * — so a long LOLBin/value-list imported as a permanently-dead (or failed) rule.
 * Now a long LITERAL list becomes an engine `contains_any` operator (O(N)
 * substring OR, no length cap). Pins the engine operator AND the import path.
 *
 * Env before the server module loads.
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { parseAnyList, compileRule } = await import("../server/realtimePipeline.ts");
  const { parseSigmaYaml, convertSigmaToCorrelationRule } = await import("../server/sigmaImporter.ts");

  console.log("\n=== parseAnyList: JSON array + comma fallback, lowercased ===");
  ok(JSON.stringify(parseAnyList('["whoami","net user"]')) === JSON.stringify(["whoami", "net user"]), "JSON array parsed");
  ok(JSON.stringify(parseAnyList("Whoami, NET USER")) === JSON.stringify(["whoami", "net user"]), "comma string parsed + lowercased");
  ok(parseAnyList('["A,B","c"]').length === 2, "JSON preserves values containing commas (no naive split)");
  ok(parseAnyList("   ").length === 0, "blank → empty");

  console.log("\n=== compileRule contains_any / not_contains_any ===");
  const rule = compileRule({
    id: "r1", name: "lolbins", tenantId: "t1", severity: "high", enabled: true,
    conditions: [{ field: "message", operator: "contains_any", value: JSON.stringify(["whoami", "certutil", "mshta"]) }],
    timeWindowMs: 0, threshold: 1, groupByField: null,
  } as any);
  ok(rule({ message: "user ran whoami /all" } as any, {}) === true, "fires when message contains one needle (whoami)");
  ok(rule({ message: "CertUtil -decode payload" } as any, {}) === true, "match is case-insensitive (CertUtil)");
  ok(rule({ message: "just a normal login" } as any, {}) === false, "does not fire when no needle is present");

  const notRule = compileRule({
    id: "r2", name: "not-lolbins", tenantId: "t1", severity: "low", enabled: true,
    conditions: [{ field: "message", operator: "not_contains_any", value: JSON.stringify(["whoami", "certutil"]) }],
    timeWindowMs: 0, threshold: 1, groupByField: null,
  } as any);
  ok(notRule({ message: "normal traffic" } as any, {}) === true, "not_contains_any fires when no needle present");
  ok(notRule({ message: "ran whoami" } as any, {}) === false, "not_contains_any does not fire when a needle is present");

  console.log("\n=== a long Sigma value-list now imports as contains_any (not a rejected regex) ===");
  const lolbins = Array.from({ length: 40 }, (_, i) => `suspicious_tool_number_${i}.exe --run-quietly`);
  const yaml = [
    "title: Long LOLBin contains list",
    "id: 11111111-2222-3333-4444-555555555555",
    "logsource:",
    "  product: windows",
    "detection:",
    "  selection:",
    "    CommandLine|contains:",
    ...lolbins.map((l) => `      - '${l}'`),
    "  condition: selection",
  ].join("\n");

  let converted: any = null;
  let threw = false;
  try {
    const sigma = parseSigmaYaml(yaml);
    converted = convertSigmaToCorrelationRule(sigma, "t1");
  } catch { threw = true; }
  ok(!threw, "a 40-entry literal contains-list no longer throws on import");
  const conds: any[] = converted?.ruleLogic?.conditions ?? [];
  const anyCond = conds.find((c) => c.operator === "contains_any");
  ok(!!anyCond, "the long value-list imported as a contains_any condition");
  const vals = anyCond ? parseAnyList(anyCond.value) : [];
  ok(vals.length === 40, "all 40 alternatives are preserved (no truncation)");
  // And that condition is actually detectable through the engine.
  if (anyCond) {
    const importedRule = compileRule({
      id: "r3", name: "imported", tenantId: "t1", severity: "high", enabled: true,
      conditions: [{ field: anyCond.field, operator: "contains_any", value: anyCond.value }],
      timeWindowMs: 0, threshold: 1, groupByField: null,
    } as any);
    const probe: any = {}; probe[anyCond.field] = "cmd: suspicious_tool_number_37.exe --run-quietly now";
    ok(importedRule(probe, {}) === true, "the imported rule actually fires on a matching command line");
  }

  console.log(`\n=== sigma-contains-any: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("Long Sigma value-lists are detectable via the engine-level contains_any operator.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });

/**
 * Sigma import must never produce an enabled-but-dead rule (silent detection blackout).
 *
 * The flat-AND correlation engine can't represent boolean grouping or "N of"
 * semantics, and compileRule turns an empty condition list into () => false. So a
 * Sigma condition the importer can't faithfully translate — a parenthesized group
 * like `selection and not (filter)`, or one that strips down to zero matchable
 * conditions like `not filter` — must FAIL LOUDLY (throw → recorded in
 * importSigmaRules' errors[]) rather than import an enabled rule that silently
 * matches nothing. This class silently kills a large fraction of real SigmaHQ
 * packs, so it's pinned here.
 *
 * Guards the two throws in parseDetection (via the exported, DB-free
 * convertSigmaToCorrelationRule). Usage: npx tsx tests/sigma-dead-rule-guard.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@127.0.0.1:1/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
function threwWith(fn: () => unknown, re: RegExp): { threw: boolean; msg: string } {
  try { fn(); return { threw: false, msg: "" }; }
  catch (e: any) { return { threw: true, msg: String(e?.message ?? e) }; }
}

async function main() {
  const { convertSigmaToCorrelationRule } = await import("../server/sigmaImporter.ts");
  const TID = "t-guard";

  console.log("\n=== a parenthesized condition fails loudly (not imported dead) ===");
  for (const cond of ["selection and not (filter)", "(sel1 or sel2) and sel3", "1 of (a, b)"]) {
    const rule = { title: `paren:${cond}`, detection: { selection: { EventID: 4688 }, sel1: { EventID: 1 }, sel2: { EventID: 2 }, sel3: { EventID: 3 }, a: { EventID: 4 }, b: { EventID: 5 }, filter: { CommandLine: "x" }, condition: cond } };
    const r = threwWith(() => convertSigmaToCorrelationRule(rule as any, TID), /paren/i);
    ok(r.threw && /paren/i.test(r.msg), `parenthesized "${cond}" throws (→ errors[], not a dead enabled rule)`);
  }

  console.log("\n=== a condition that resolves to zero matchable conditions fails loudly ===");
  // "not filter": the negation strips to empty, so with a selection present it
  // resolves to [] → would compile to () => false. Must throw, not import.
  const zero = { title: "zero", detection: { filter: { CommandLine: "safe" }, condition: "not filter" } };
  const rz = threwWith(() => convertSigmaToCorrelationRule(zero as any, TID), /no matchable|resolved to no/i);
  ok(rz.threw && /no matchable|resolved to no/i.test(rz.msg), "a condition resolving to zero conditions throws (no silent blackout)");

  console.log("\n=== a representable condition still converts, disabled for review unless enabled on import ===");
  const good = { title: "good", level: "high", detection: { selection: { EventID: 4688, Image: "\\\\powershell.exe" }, condition: "selection" } };
  let built: any = null, buildThrew = false;
  try { built = convertSigmaToCorrelationRule(good as any, TID); } catch { buildThrew = true; }
  ok(!buildThrew, "a valid single-selection rule converts without throwing");
  // Imports default to DISABLED now (tests/sigma-import-warns-and-imports-disabled.test.ts);
  // the explicit choice is what makes a rule live.
  ok(built && built.isEnabled === false, "the imported rule is disabled by default");
  ok(convertSigmaToCorrelationRule(good as any, TID, { isEnabled: true }).isEnabled === true, "…and enabled when the import asks for it");
  ok(built && Array.isArray(built.conditions) && built.conditions.length > 0,
     "an enabled imported rule has a NON-empty condition list (would actually fire)");

  // Belt-and-suspenders: an enabled rule with zero conditions must never be produced.
  ok(!(built && built.isEnabled === true && (built.conditions?.length ?? 0) === 0),
     "the importer never yields an enabled rule with an empty condition list");

  console.log(`\n=== sigma-dead-rule-guard: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("Untranslatable Sigma conditions fail into errors[] instead of importing a silent-blackout rule.");
  process.exit(0);
}

main().catch((e) => { console.error("FATAL", e); process.exit(1); });

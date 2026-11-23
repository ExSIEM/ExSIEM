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

  // A parenthesized condition used to be refused whole: the old splitter ignored
  // parentheses, so reading one would have imported a partial or dead rule. The
  // importer now parses the expression, so these import — as what they say.
  console.log("\n=== a parenthesized condition imports as what it says ===");
  const det = { selection: { EventID: 4688 }, sel1: { EventID: 1 }, sel2: { EventID: 2 }, sel3: { Image: "x.exe" }, a: { EventID: 4 }, b: { User: "bob" }, filter: { CommandLine: "x" } };
  const { convertSigmaWithWarnings } = await import("../server/sigmaImporter.ts");
  const shape = (cond: string) => convertSigmaWithWarnings({ title: `paren:${cond}`, detection: { ...det, condition: cond } } as any, TID)
    .rules.map((r: any) => r.conditions.map((c: any) => `${c.field} ${c.operator} ${c.value}`));
  {
    const r = shape("selection and not (filter)");
    ok(r.length === 1 && r[0].length === 2 && r[0].includes("event_id equals 4688") && r[0].some((c: string) => /^cmdline not_/.test(c)),
      `"selection and not (filter)" is the selection with the filter excluded  [${JSON.stringify(r)}]`);
  }
  {
    const r = shape("(sel1 or sel2) and sel3");
    ok(r.length === 1 && r[0].some((c: string) => c === 'event_id in ["1","2"]') && r[0].some((c: string) => /^process_path /.test(c)),
      `"(sel1 or sel2) and sel3" is one rule: either event id, and the image  [${JSON.stringify(r)}]`);
  }
  {
    const r = shape("(a or b) and sel3");
    ok(r.length === 2 && r.every((b: string[]) => b.some((c) => /^process_path /.test(c))) && r[0].some((c: string) => /^event_id /.test(c)) && r[1].some((c: string) => /^user /.test(c)),
      `"(a or b) and sel3" ORs two different fields, so it is two rules, each with the image  [${JSON.stringify(r)}]`);
  }

  console.log("\n=== a condition that cannot be read still fails loudly ===");
  for (const [cond, why] of [["(selection", /unclosed/i], ["selection)", /closes nothing|could not be read/i], ["1 of (a, b)", /could not be read|expected/i],
                             ["selection and missing", /does not define/i], ["selection and", /expected/i], ["selection | count() > 5", /aggregation|could not be read/i]] as Array<[string, RegExp]>) {
    const r = threwWith(() => convertSigmaWithWarnings({ title: `bad:${cond}`, detection: { ...det, condition: cond } } as any, TID), why);
    ok(r.threw && why.test(r.msg), `"${cond}" throws (→ errors[], not a dead enabled rule)  [${r.msg.slice(0, 70)}]`);
  }

  console.log("\n=== more alternatives than can be reviewed is refused, not imported as a truth table ===");
  {
    const many: Record<string, unknown> = {};
    for (let k = 0; k < 10; k++) many[`s${k}`] = { [`Field${k}`]: `v${k}`, EventID: k };
    const r = threwWith(() => convertSigmaWithWarnings({ title: "many", detection: { ...many, condition: "1 of s*" } } as any, TID), /alternatives/i);
    ok(r.threw && /more than 8 alternatives/i.test(r.msg), `ten alternatives on different fields throws  [${r.msg.slice(0, 80)}]`);
    ok(threwWith(() => convertSigmaToCorrelationRule({ title: "two", detection: { ...det, condition: "a or b" } } as any, TID), /imports as 2 rules/).threw,
      "the single-rule converter refuses a detection that imports as two, rather than returning the first");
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

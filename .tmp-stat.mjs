process.env.EXSIEM_OFFLINE ||= "true";
const fs = await import("fs");
const ledger = JSON.parse(fs.readFileSync("tests/fixtures/rule-verification-ledger.json","utf8"));
const oob = await import("./server/outOfBoxRules.ts");
const { isSafeRegexShape } = await import("./server/customParserEngine.ts");
const cloud = await import("./server/cloudDetectionRules.ts");
const ai = await import("./server/aiSecurityRules.ts");
const lib = [...oob.resolveRuleLibrary(oob.OUT_OF_BOX_RULES, isSafeRegexShape), ...cloud.ALL_CLOUD_RULES, ...ai.ALL_AI_SECURITY_RULES];
for (const w of process.argv.slice(2)) {
  const r = lib.find(x => x.name === w);
  const stt = String(ledger.byRule?.[w] ?? "ABSENT");
  if (!r) { console.log(`!! not found: ${w}`); continue; }
  console.log(`\n### ${r.name}   [${r.outputSeverity ?? "?"}]  ${stt}  logic=${JSON.stringify(r.ruleLogic ?? {})}`);
  for (const c of (r.conditions ?? [])) console.log(`    [${c.field}|${c.operator}] ${String(c.value).slice(0, 300)}`);
}
process.exit(0);

process.env.EXSIEM_OFFLINE ||= "true";
const oob = await import("/home/user/ExSIEM-fixed/server/outOfBoxRules.ts");
const { isSafeRegexShape } = await import("/home/user/ExSIEM-fixed/server/customParserEngine.ts");
const cloud = await import("/home/user/ExSIEM-fixed/server/cloudDetectionRules.ts");
const ai = await import("/home/user/ExSIEM-fixed/server/aiSecurityRules.ts");
const lib = [...oob.resolveRuleLibrary(oob.OUT_OF_BOX_RULES, isSafeRegexShape), ...cloud.ALL_CLOUD_RULES, ...ai.ALL_AI_SECURITY_RULES];
for (const w of process.argv.slice(2)) {
  const r = lib.find(x => x.name === w);
  if (!r) { console.log(`!! not found: ${w}`); continue; }
  console.log(`\n### ${r.name}`);
  console.log(`    desc: ${(r.description||"").slice(0,150)}`);
  for (const c of (r.conditions ?? [])) console.log(`    [${c.field}|${c.operator}] ${c.value}`);
}
process.exit(0);

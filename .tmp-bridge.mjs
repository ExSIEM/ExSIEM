process.env.EXSIEM_OFFLINE ||= "true";
const oob = await import("/home/user/ExSIEM-fixed/server/outOfBoxRules.ts");
const { isSafeRegexShape } = await import("/home/user/ExSIEM-fixed/server/customParserEngine.ts");
const cloud = await import("/home/user/ExSIEM-fixed/server/cloudDetectionRules.ts");
const ai = await import("/home/user/ExSIEM-fixed/server/aiSecurityRules.ts");
const lib = [...oob.resolveRuleLibrary(oob.OUT_OF_BOX_RULES, isSafeRegexShape), ...cloud.ALL_CLOUD_RULES, ...ai.ALL_AI_SECURITY_RULES];
// An UNBOUNDED bridge: `.*` or `.+` between two literals inside one alternative.
// `.{0,40}` is bounded and fine. `[^\n]{0,40}` is fine.
const hits = [];
for (const r of lib) {
  for (const c of (r.conditions ?? [])) {
    const v = String(c.value ?? "");
    if (!/(regex)/i.test(String(c.operator))) continue;
    const n = (v.match(/\.\*|\.\+/g) ?? []).length;
    if (n > 0) hits.push({ name: r.name, sev: r.severity, n, field: c.field, v });
  }
}
hits.sort((a,b)=>b.n-a.n);
console.log(`conditions containing an unbounded .* / .+ : ${hits.length}  across ${new Set(hits.map(h=>h.name)).size} rules`);
const bySev = {}; for (const h of hits) bySev[h.sev??"?"] = (bySev[h.sev??"?"]||0)+1;
console.log("by severity:", bySev);
console.log("\nworst 25 (most bridges in one condition):");
for (const h of hits.slice(0,25)) console.log(`  ${h.n}x  [${h.sev}] ${h.name}\n        ${h.v.slice(0,150)}`);
process.exit(0);

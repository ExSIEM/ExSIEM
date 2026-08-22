process.env.EXSIEM_OFFLINE ||= "true";
const fs = await import("fs");
const oob = await import("/home/user/ExSIEM-fixed/server/outOfBoxRules.ts");
const { isSafeRegexShape } = await import("/home/user/ExSIEM-fixed/server/customParserEngine.ts");
const cloud = await import("/home/user/ExSIEM-fixed/server/cloudDetectionRules.ts");
const ai = await import("/home/user/ExSIEM-fixed/server/aiSecurityRules.ts");
const lib = [...oob.resolveRuleLibrary(oob.OUT_OF_BOX_RULES, isSafeRegexShape), ...cloud.ALL_CLOUD_RULES, ...ai.ALL_AI_SECURITY_RULES];
const ledger = JSON.parse(fs.readFileSync("/home/user/ExSIEM-fixed/tests/fixtures/rule-verification-ledger.json","utf8"));
const st = (n) => ledger.byRule?.[n]?.status ?? ledger.byRule?.[n] ?? null;
const bridged = (r) => (r.conditions ?? []).some(c => /\.\*|\.\+/.test(String(c.value ?? "")));
// A PROSE CHAIN: three or more literals joined by unbounded bridges in one alternative.
const prose = (r) => (r.conditions ?? []).some(c => /[A-Za-z]{3,}(\.\*|\.\+)[A-Za-z]{3,}(\.\*|\.\+)[A-Za-z]{3,}/.test(String(c.value ?? "")));
const tab = {};
for (const r of lib) {
  const s = String(st(r.name) ?? "ABSENT");
  const k = prose(r) ? "prose-chain" : bridged(r) ? "bridged" : "bounded";
  tab[k] ??= {}; tab[k][s] = (tab[k][s] ?? 0) + 1;
}
for (const [k,v] of Object.entries(tab)) {
  const tot = Object.values(v).reduce((a,b)=>a+b,0);
  const proven = v.PROVEN ?? 0;
  console.log(`${k.padEnd(12)} n=${String(tot).padStart(5)}   PROVEN ${String(proven).padStart(4)} (${(100*proven/tot).toFixed(1)}%)   ${JSON.stringify(v)}`);
}
process.exit(0);

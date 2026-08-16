import fs from "fs";
// The rule definitions were mechanically split out of server/outOfBoxRules.ts
// into server/rules/packNN-*.ts; scan the barrel plus every pack.
const src = ["server/outOfBoxRules.ts",
  ...fs.readdirSync("server/rules").filter((f) => /^pack\d+.*\.ts$/.test(f)).sort().map((f) => `server/rules/${f}`)]
  .map((f) => fs.readFileSync(f, "utf8")).join("\n");
const chunks = src.split(/\n  \{\n    name: "/).slice(1);
const rules = chunks.map(c => {
  const name = c.slice(0, c.indexOf('"'));
  const end = c.indexOf("\n  },");
  const body = c.slice(0, end < 0 ? c.length : end);
  const conds = [...body.matchAll(/\{ field: "([^"]+)", operator: "([^"]+)", value: "((?:[^"\\]|\\.)*)"/g)]
    .map(m => ({ field: m[1], op: m[2], value: m[3] }));
  const mitre = (body.match(/mitreTechniqueIds: \[([^\]]*)\]/) || [,""])[1].replace(/["\s]/g,"");
  const sev = (body.match(/outputSeverity: "([^"]+)"/) || [,""])[1];
  const thr = (body.match(/threshold: (\d+)/) || [,"1"])[1];
  return { name, mitre, sev, threshold: Number(thr), conds };
}).filter(r => r.conds.length);
fs.writeFileSync("/tmp/rule-inventory.json", JSON.stringify(rules, null, 0));
console.log(`inventory: ${rules.length} rules -> /tmp/rule-inventory.json`);
console.log(`avg conditions/rule: ${(rules.reduce((a,r)=>a+r.conds.length,0)/rules.length).toFixed(2)}`);
console.log(`single-condition rules: ${rules.filter(r=>r.conds.length===1).length}`);

// Scan shipped correlation rules for patterns that describe the ANALYST'S
// CONCLUSION rather than log evidence. A rule phrased that way can only fire if
// something upstream already made the detection — it looks like coverage in the
// UI and the rule count, but detects nothing.
import fs from "fs";
// The rule definitions were mechanically split out of server/outOfBoxRules.ts
// into server/rules/packNN-*.ts; scan the barrel plus every pack.
const src = ["server/outOfBoxRules.ts",
  ...fs.readdirSync("server/rules").filter((f) => /^pack\d+.*\.ts$/.test(f)).sort().map((f) => `server/rules/${f}`)]
  .map((f) => fs.readFileSync(f, "utf8")).join("\n");

// Split rule objects on the `name:` anchor.
const chunks = src.split(/\n  \{\n    name: "/).slice(1);
const rules = chunks.map(c => {
  const name = c.slice(0, c.indexOf('"'));
  const vals = [...c.matchAll(/operator: "(regex|contains|equals|starts_with|ends_with)", value: "((?:[^"\\]|\\.)*)"/g)]
    .map(m => ({ op: m[1], v: m[2] }));
  const body = c.slice(0, c.indexOf("\n  },"));
  return { name, vals, body };
}).filter(r => r.vals.length);

// Words that name a FINDING, not something a log line contains.
const CONCLUSION = /\b(algorithmically|machine[._\\s-]*generated|high[._\\s-]*entropy|entropy[._\\s-]*(high|score)|consonant|hallmark|suspicious[._\\s-]*(pattern|behavio|activity)|anomalous[._\\s-]*(pattern|behavio)|abnormal[._\\s-]*(pattern|behavio)|unusual[._\\s-]*(pattern|behavio)|beacon[._\\s-]*(interval|jitter)|jitter|periodic[._\\s-]*connection|regular[._\\s-]*interval|consistent[._\\s-]*heartbeat|lateral[._\\s-]*movement[._\\s-]*detect|exfiltration[._\\s-]*detect|privilege[._\\s-]*escalation[._\\s-]*detect|c2[._\\s-]*detect|dga[._\\s-]*(domain|detect)|attack[._\\s-]*detect|threat[._\\s-]*actor|kill[._\\s-]*chain|mitre|ttp\b)/i;

const flagged = [];
for (const r of rules) {
  const hits = r.vals.filter(x => CONCLUSION.test(x.v));
  if (hits.length) flagged.push({ name: r.name, hits: hits.map(h => h.v.slice(0, 150)) });
}
console.log(`total rules parsed: ${rules.length}`);
console.log(`rules containing conclusion-style patterns: ${flagged.length}`);
if (process.argv[2] === "--list") for (const f of flagged) console.log(`\n### ${f.name}\n   ${f.hits.join("\n   ")}`);

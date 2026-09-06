/**
 * Does a threshold rule's PIVOT actually exist on the events it will see?
 *
 * A threshold rule counts within a group: `groupBy` picks the bucket, and
 * `uniqueField` — when present — counts DISTINCT values of a field instead of
 * counting events. Both are resolved at run time by resolveGroupKey, which
 * returns "" for a field nothing populates.
 *
 * That "" is the whole problem, and it fails in two directions at once:
 *
 *   groupBy that never resolves   → every event in the tenant shares one
 *   bucket, so unrelated activity is counted together and the alert names a
 *   scope that does not exist.
 *
 *   uniqueField that never resolves → the distinct count is `new Set([...])`
 *   after `.filter(Boolean)`, which is EMPTY. The count is 0, the threshold is
 *   never met, and the rule cannot fire at all.
 *
 * Neither shows up anywhere else. The rule compiles, seeds, is listed as
 * enabled, and the verification ledger can still call it PROVEN — because
 * PROVEN on a threshold rule means its PATTERN matched a real attack line, and
 * the window is not simulated there. Three separate rules were found inert
 * this way (a `url` pivot on a phishing-campaign rule, and `file_path` on two
 * critical ransomware rules) before this audit existed to look for the rest.
 *
 * Ground truth, not a guess: every line in the detection-efficacy corpus and
 * the benign corpus is parsed exactly as ingest would, and a field counts as
 * resolvable if it comes back non-empty on at least ONE of them.
 */
import { readFileSync, readdirSync, existsSync } from "fs";
import { join } from "path";

const ROOT = process.cwd();
const rp = await import(join(ROOT, "server/realtimePipeline.ts"));
const { parseLogLine } = await import(join(ROOT, "server/logParsers.ts"));

/* ── the pivots the shipped library uses ─────────────────────────────────── */
const files = ["server/outOfBoxRules.ts", "server/cloudDetectionRules.ts", "server/aiSecurityRules.ts",
  ...readdirSync(join(ROOT, "server/rules")).filter((f) => /^pack\d+.*\.ts$/.test(f)).sort()
    .map((f) => "server/rules/" + f)];
const uses = [];
for (const f of files) {
  if (!existsSync(join(ROOT, f))) continue;
  const src = readFileSync(join(ROOT, f), "utf8").replace(/^[ \t]*\/\/[^\n]*$/gm, "");
  for (const m of src.matchAll(/name: "((?:[^"\\]|\\.)*)",\s*\n\s*description:/g)) {
    const name = JSON.parse('"' + m[1] + '"');
    const nx = src.indexOf('name: "', m.index + 5);
    const blk = src.slice(m.index, nx < 0 ? src.length : nx);
    if (/isEnabled:\s*false/.test(blk)) continue;           // parked on purpose
    const logic = /ruleLogic: \{([^}]*)\}/.exec(blk)?.[1] ?? "";
    const sev = /outputSeverity: "(\w+)"/.exec(blk)?.[1] ?? "?";
    for (const kind of ["groupBy", "uniqueField"]) {
      const v = new RegExp(kind + ':\\s*"([^"]+)"').exec(logic)?.[1];
      if (v) uses.push({ name, kind, field: v, sev, file: f.split("/").pop() });
    }
  }
}

/* ── every line the corpora produce, parsed as ingest would ──────────────── */
const lines = [];
const scen = readFileSync(join(ROOT, "tests/detection-efficacy.scenarios.ts"), "utf8");
for (const m of scen.matchAll(/line: "((?:[^"\\]|\\.)*)"/g)) lines.push(JSON.parse('"' + m[1] + '"'));
const ben = readFileSync(join(ROOT, "tests/fixtures/benign-corpus.ts"), "utf8");
for (const m of ben.matchAll(/line: `([^`]*)`/g)) lines.push(m[1].replace(/\{i\}/g, "3").replace(/\{user\}/g, "bob"));

const events = [];
for (const raw of lines) {
  const p = parseLogLine(raw);
  events.push({ ...(p ?? {}), tenantId: "default", message: p?.message ?? raw, rawPayload: { raw } });
}

const resolvable = new Map();
for (const { field } of uses) {
  if (resolvable.has(field)) continue;
  let hits = 0;
  for (const ev of events) { if (rp.resolveGroupKey(ev, field)) { hits++; if (hits > 2) break; } }
  resolvable.set(field, hits);
}

/* ── report ──────────────────────────────────────────────────────────────── */
const dead = uses.filter((u) => !resolvable.get(u.field));
const RANK = { critical: 0, high: 1, medium: 2, low: 3 };
dead.sort((a, b) => (RANK[a.sev] ?? 9) - (RANK[b.sev] ?? 9) || a.name.localeCompare(b.name));

console.log("───────────────────────────────────────────────────────────────");
console.log(`  Pivot fields in use: ${resolvable.size}   across ${uses.length} rule/pivot pairs`);
console.log(`  Corpus events parsed: ${events.length}`);
console.log("───────────────────────────────────────────────────────────────");
const ok = [...resolvable].filter(([, n]) => n).map(([f]) => f).sort();
console.log(`\n  RESOLVES (${ok.length}): ${ok.join(", ")}`);
const bad = [...resolvable].filter(([, n]) => !n).map(([f]) => f).sort();
console.log(`\n  NEVER RESOLVES (${bad.length}): ${bad.join(", ") || "none"}`);

const inert = dead.filter((d) => d.kind === "uniqueField");
if (inert.length) {
  console.log("\n  ── uniqueField that never resolves: THE RULE CANNOT FIRE ──");
  for (const d of inert) console.log(`    [${d.sev.padEnd(8)}] ${d.name}  (uniqueField "${d.field}")`);
}
const wide = dead.filter((d) => d.kind === "groupBy");
if (wide.length) {
  console.log("\n  ── groupBy that never resolves: one shared bucket ──");
  for (const d of wide) console.log(`    [${d.sev.padEnd(8)}] ${d.name}  (groupBy "${d.field}")`);
}
console.log("\n───────────────────────────────────────────────────────────────");
console.log("  Read before quoting: a field counts as resolvable if ANY corpus");
console.log("  event populates it. That is a floor — a field can resolve here");
console.log("  and still be absent from the vendor format a given rule targets.");
console.log("  It cannot be the other way round: a field nothing populates");
console.log("  anywhere is inert wherever that rule is used.");
console.log("───────────────────────────────────────────────────────────────");
// A RATCHET, not a ban. Fourteen rules count distinct values of a field nothing
// populates, and most need a parser or a schema column before they can be made
// real — `hostname` is not a security_logs column at all, so eleven groupBy
// "host" rules cannot be repaired by editing a rule. Failing the build on all of
// them today would help nobody. What must not happen is the number GROWING,
// because a new rule in this shape ships enabled, counts toward the advertised
// total, and cannot fire.
const CEILING = 14;
if (inert.length > CEILING) {
  console.log(`\n❌ ${inert.length} rule(s) count DISTINCT values of a field nothing populates (ceiling ${CEILING}). They cannot fire.`);
  process.exit(1);
}
if (inert.length < CEILING - 3) {
  console.log(`\n❌ the ceiling has drifted: ${inert.length} inert pivots against a ceiling of ${CEILING}. Lower it to ${inert.length}.`);
  process.exit(1);
}
console.log(`\n⚠ ${inert.length} rule(s) still count a field nothing populates (ceiling ${CEILING}); ${wide.length} more group by one.`);
console.log("  Not a pass. The backlog did not grow, which is all this gate asserts.");

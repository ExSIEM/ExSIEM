/**
 * Dead-branch audit — how much of a rule can actually fire?
 *
 * WHY THE EARLIER SWEEP MISSED THIS. A verdict-vocabulary sweep already existed
 * and asked whether EVERY top-level branch of a rule needs the log to state a
 * conclusion. It reported 2 rules library-wide, and that reading was too coarse.
 * The common shape is a rule with ONE real branch — `\bPPLdump`, `mimidrv.sys`,
 * `CVE-2023-34362` — and five that each wait for a product to say "detect",
 * "unauthorized" or "anomaly" about itself. Such a rule passes the sweep, passes
 * reachability, and still only ever fires through the one branch that works.
 *
 * Counting per BRANCH instead of per rule turned "2 rules" into 2,411 dead
 * branches across 963 rules — 40% of the alternation branches in them — and
 * surfaced 21 rules where every branch was dead. Fourteen of those were
 * CRITICAL. All 21 are fixed or withdrawn; the gate keeps that at zero.
 *
 * WHY REACHABILITY DOES NOT CATCH IT. tools/rule-reachability-audit.mjs builds a
 * record that satisfies the rule's own conditions and checks that it fires — so
 * for a verdict-dependent rule it builds a record CONTAINING the verdict word.
 * The rule is genuinely reachable; it is just not reachable by anything a device
 * emits. Two audits, two different questions.
 *
 * WHAT IS GATED, AND WHAT IS NOT. Zero rules may have every branch dead — that
 * is a rule which cannot fire, and it fails the build. The partial count is
 * reported and NOT gated: a verdict branch alongside working ones is not a
 * defect, because a product that genuinely does say "unauthorized Modbus write"
 * is real evidence. Deleting those branches would lose detections to make a
 * number look better.
 *
 * READ BEFORE QUOTING: "dead" here means the branch needs a verdict word, judged
 * from its literal text. A vendor whose product emits exactly that phrasing
 * makes the branch live for that vendor. The claim is narrow — the branch cannot
 * fire on a log that merely describes what happened.
 *
 *   DATABASE_URL=…  npx tsx tools/rule-dead-branch-audit.mjs [SHOW=n]
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "fs";
import { randomBytes } from "crypto";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";
if (!process.env.DATABASE_URL) { console.log("⚠️  DATABASE_URL not set — skipping."); process.exit(0); }
const ROOT = new URL("..", import.meta.url).pathname.replace(/\/$/, "");
const rp = await import(ROOT + "/server/realtimePipeline.ts");
await rp.ensureRulesLoaded(60000);
const all = rp._compiledRulesSnapshot().filter((r) => (r.tenantId || "") === "default");
let led = {};
try { led = JSON.parse(readFileSync(ROOT + "/tests/fixtures/rule-verification-ledger.json","utf8")).byRule ?? {}; } catch {}

// Words that state a CONCLUSION about an event rather than describe it. A log
// line carries these only when the product has already decided — which for most
// of these techniques no product does.
const VERDICT = /\b(detect(ed|ion|s)?|unauthoriz(ed|ation)|malicious|anomal(y|ous|ies)|attack(s|ed)?|exploit(ed|ation)?|suspicious|abuse|violation|bypass(ed)?|compromis(e|ed)|breach|tamper(ed|ing)?|spoof(ed|ing)?|hijack(ed|ing)?|\bevil\b|\bbad\b|illegitimate|rogue|unusual|unexpected|abnormal|threat|intrusion|\bmass\b|\bbulk\b|excessive)\b/i;

// Split on TOP-LEVEL `|` only.
function branches(src) {
  const out = []; let depth = 0, cls = false, cur = "";
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === "\\") { cur += c + (src[++i] ?? ""); continue; }
    if (cls) { cur += c; if (c === "]") cls = false; continue; }
    if (c === "[") { cls = true; cur += c; continue; }
    if (c === "(") depth++;
    if (c === ")") depth--;
    if (c === "|" && depth === 0) { out.push(cur); cur = ""; continue; }
    cur += c;
  }
  out.push(cur);
  return out;
}
// literal text a branch demands, with regex syntax stripped
const literals = (b) => b.replace(/\\[dwsSWDbBAZznrt]/g, " ").replace(/\[[^\]]*\]/g, " ")
  .replace(/\{\d+(,\d*)?\}/g, " ").replace(/[()^$?*+.|\\]/g, " ");

const rows = [];
for (const r of all) {
  for (const c of r.conditions ?? []) {
    if (c.field !== "message" || c.operator !== "regex" || !c.value) continue;
    let body = String(c.value).replace(/^\(\?i\)/, "");
    // peel one wrapping group so the alternation inside is visible
    // `^\(\?:?` requires a LITERAL `?` after the paren — it never matched a plain
    // `(alt|alt)` group, so the peel never ran and every rule looked like one
    // branch. The `?:` is what is optional, not the `?`.
    while (/^\((\?:)?/.test(body) && body.endsWith(")")) {
      const inner = body.replace(/^\((\?:)?/, "").slice(0, -1);
      if (branches(inner).length <= 1 && !/^\(/.test(inner)) break;
      body = inner;
    }
    const bs = branches(body).filter((b) => b.trim());
    if (bs.length < 2) continue;
    const dead = bs.filter((b) => VERDICT.test(literals(b)));
    if (!dead.length) continue;
    rows.push({ name: r.name, sev: r.outputSeverity ?? r.severity ?? "?",
                led: led[r.name] ?? "UNTESTED", total: bs.length, dead: dead.length,
                sample: dead[0].trim().slice(0, 76) });
  }
}
const RANK = { critical: 0, high: 1, medium: 2, low: 3 };
rows.sort((a, b) => (b.dead / b.total) - (a.dead / a.total) || (RANK[a.sev] ?? 9) - (RANK[b.sev] ?? 9));
const totalBranches = rows.reduce((s, r) => s + r.total, 0);
const totalDead = rows.reduce((s, r) => s + r.dead, 0);
const allDead = rows.filter((r) => r.dead === r.total);
console.log(`\n  ${rows.length} rules have at least one branch that cannot fire without a verdict word`);
console.log(`  ${totalDead} dead branches out of ${totalBranches} in those rules (${((totalDead/totalBranches)*100).toFixed(0)}%)`);
console.log(`  ${allDead.length} rules where EVERY branch needs one — those cannot fire at all\n`);
if (process.env.ONLY_ALL_DEAD) {
  for (const r of allDead) console.log(`  [${r.sev}/${r.led}] ${r.total} branches, all dead  ${r.name}`);
} else {
  for (const r of rows.slice(0, Number(process.env.SHOW ?? 24)))
    console.log(`  [${r.sev}/${r.led}] ${r.dead}/${r.total} dead  ${r.name}\n        e.g. ${JSON.stringify(r.sample)}`);
}
console.log("\n───────────────────────────────────────────────────────────────");
console.log("  Read before quoting: \"dead\" means the branch needs a VERDICT word,");
console.log("  judged from its literal text. A vendor whose product emits exactly");
console.log("  that phrasing makes the branch live for that vendor. The partial");
console.log("  count is NOT gated — a verdict branch alongside working ones is not");
console.log("  a defect, and deleting those would lose detections to improve a");
console.log("  number. Only a rule with NO live branch fails the build.");
console.log("───────────────────────────────────────────────────────────────");
if (allDead.length > 0) {
  console.log(`\n❌ ${allDead.length} rule(s) cannot fire without a verdict word on EVERY branch.\n`);
  process.exit(1);
}
console.log("\n✅ Every rule has at least one branch that can fire on a log that merely describes what happened.\n");
process.exit(0);

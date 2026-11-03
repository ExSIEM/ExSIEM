/** ExSIEM — release regression test. */
/**
 * The correlation prefilter indexes every rule under a REQUIRED LITERAL SET —
 * substrings of which at least one must occur for the rule to match — and
 * evaluates a rule against an event only when one of them is present. A rule
 * with no sound set is "always-evaluate": it runs on every event. That bucket
 * is the prefilter's floor, and tools/bench-rules.ts measured it at 333 of
 * 1,311 shipped rules on 2026-11-01: the prefilter skipped 98 % of rules per
 * event yet only sped the engine up 1.7×, because the floor dominated.
 *
 * Every one of the 333 was a regex on `message`, written the way the library
 * writes them — one group around a top-level alternation, with a `(?i)`
 * prefix — and the extractor read literals at the top level only, so it saw
 * nothing. It now walks the pattern recursively (server/lib/literalPrefilter.ts,
 * extractRegexRequiredSets).
 *
 * Three pins:
 *   1. shapes the library uses yield the sets a reader would expect;
 *   2. SOUNDNESS over the shipped library against real lines: for every
 *      shipped regex rule and every corpus line (the benign corpus, the attack
 *      scenarios, and each set member on its own), if the regex matches the
 *      line then one of the extracted members occurs in it. A violation would
 *      be a detection the prefilter silently drops — the one failure mode that
 *      must never ship;
 *   3. the always-evaluate floor over the shipped library is at most the
 *      baseline in tests/fixtures/prefilter-floor-baseline.json, which only
 *      shrinks (`--write` tightens it; it refuses to grow).
 *
 * Shown to fail: with the previous top-level-only extractor the shape pins go
 * red and the floor is 333, far above the baseline.
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { extractRegexRequiredSets, extractRequiredSet } from "../server/lib/literalPrefilter";

// server/outOfBoxRules.ts transitively imports ./db, which throws at load
// without DATABASE_URL; nothing here touches a database (a stub, as the other
// library-loading tests do).
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";

const here = dirname(fileURLToPath(import.meta.url));
const BASELINE = join(here, "fixtures", "prefilter-floor-baseline.json");
const WRITE = process.argv.includes("--write");

let passed = 0;
let failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); }
}
const setOf = (pattern: string): string[] | null => { const s = extractRegexRequiredSets(pattern)[0]; return s ? [...s].sort() : null; };
const same = (a: string[] | null, b: string[] | null) => JSON.stringify(a) === JSON.stringify(b);

console.log("\n── 1. the shapes the shipped library uses ──");
{
  const audit = String.raw`(?i)((?:^|Event\s?ID\D{0,4})(4719|4739|4713)\b|system audit policy was changed|auditpol[^\n]{0,40}disable)`;
  ok(same(setOf(audit), ["4713", "4719", "4739", "auditpol", "system audit policy was changed"]),
    `a group around a top-level alternation: one sound set per branch, unioned → ${JSON.stringify(setOf(audit))}`);
  ok(same(setOf(String.raw`(?i)(mimikatz|sekurlsa|lsadump)`), ["lsadump", "mimikatz", "sekurlsa"]), "a plain alternation is its members");
  ok(same(setOf(String.raw`(?i)\b(?:select|union)\s+[^\n]{0,80}\bfrom\b`), ["select", "union"]) || same(setOf(String.raw`(?i)\b(?:select|union)\s+[^\n]{0,80}\bfrom\b`), ["from"]),
    "a mandatory non-capturing group competes with the literal run on selectivity");
  ok(same(setOf("foo(bar)?baz"), ["foo"]) || same(setOf("foo(bar)?baz"), ["baz"]), "an optional group contributes nothing; the runs around it do");
  ok(setOf(String.raw`(?:x|y)`) === null, "an alternation of members shorter than the minimum has no sound set");
  ok(same(setOf(String.raw`(?!abc)defghi`), ["defghi"]), "a negative lookahead is ignored");
  ok(same(setOf(String.raw`(?=[^\n]*evil)[^\n]*`), ["evil"]), "a positive lookahead's body is required text");
  ok(same(setOf(String.raw`a{3}bcd`), ["aaabcd"]), "an exact repeat of a literal expands");
  ok(same(setOf(String.raw`(?i)((?:^|\s)powershell(?:\.exe)?\s+[^\n]{0,80}-enc(?:odedcommand)?\b)`), ["powershell"]) || (setOf(String.raw`(?i)((?:^|\s)powershell(?:\.exe)?\s+[^\n]{0,80}-enc(?:odedcommand)?\b)`) ?? []).includes("powershell"),
    "optional suffix groups do not break the mandatory literal before them");
  ok(same(setOf(String.raw`(?i)\\host\\ipc\$ share`), ["\\host\\ipc$ share"]), "escaped metacharacters are literal characters, and the run continues through them");
  const cond = [{ field: "message", operator: "regex", value: audit }, { field: "message", operator: "not_regex", value: "(?i)changes" }];
  ok((extractRequiredSet(cond, new Set(["message"])) ?? []).length === 5, "extractRequiredSet carries the regex set through a condition list (not_regex adds nothing)");
}

console.log("\n── 2. soundness over the shipped library against real lines ──");
const oob = await import("../server/outOfBoxRules");
const cloud = await import("../server/cloudDetectionRules");
const ai = await import("../server/aiSecurityRules");
const { isSafeRegexShape } = await import("../server/customParserEngine");
const { BENIGN_TEMPLATES } = await import("./fixtures/benign-corpus");
const { SCENARIOS } = await import("./detection-efficacy.scenarios");
const COVERED = new Set(["source", "level", "category", "sourceIp", "destinationIp", "user", "action", "protocol", "message"]);
const library: any[] = [
  ...oob.resolveRuleLibrary(oob.OUT_OF_BOX_RULES as any, isSafeRegexShape),
  ...((cloud as any).ALL_CLOUD_RULES ?? []),
  ...((ai as any).ALL_AI_SECURITY_RULES ?? []),
];
const render = (t: string, i: number) => t.replace(/\{ip\}/g, `10.${i % 250}.${(i * 7) % 250}.${(i * 13) % 250}`).replace(/\{i\}/g, String(i)).replace(/\{user\}/g, `user${i}`).replace(/\{host\}/g, `host${i}`).replace(/\{port\}/g, String(1024 + i)).replace(/\{[a-z_]+\}/g, "x");
const corpus: string[] = [
  ...BENIGN_TEMPLATES.map((t: any, i: number) => render(String(t.line), i)),
  ...SCENARIOS.map((s: any) => String(s.line)),
];
{
  let regexRules = 0, withSet = 0, violations = 0, checks = 0;
  const examples: string[] = [];
  for (const rule of library) {
    const conds: any[] = Array.isArray(rule.conditions) ? rule.conditions : [];
    for (const c of conds) {
      if (c.operator !== "regex" || typeof c.value !== "string") continue;
      regexRules++;
      const set = extractRegexRequiredSets(c.value)[0];
      if (!set) continue;
      withSet++;
      let re: RegExp;
      try { re = new RegExp(c.value.replace(/^\(\?[imsx]+\)/i, ""), "i"); } catch { continue; }
      const members = set.map((m) => m.toLowerCase());
      const lines = [...corpus, ...members, ...members.map((m) => `prefix ${m.toUpperCase()} suffix`)];
      for (const line of lines) {
        checks++;
        if (!re.test(line)) continue;
        if (!members.some((m) => line.toLowerCase().includes(m))) {
          violations++;
          if (examples.length < 5) examples.push(`${rule.name}: /${c.value.slice(0, 70)}/ matched "${line.slice(0, 80)}" but none of ${JSON.stringify(members.slice(0, 6))} is in it`);
        }
      }
    }
  }
  ok(regexRules > 300 && withSet > 0, `${withSet} of ${regexRules} shipped regex conditions yield a sound set`);
  ok(violations === 0, `${checks.toLocaleString()} regex-vs-line checks, ${violations} unsound (a match with no member present)`);
  for (const e of examples) console.log(`     ${e}`);
}

console.log("\n── 3. the always-evaluate floor only shrinks ──");
{
  const floor = library.filter((r) => !extractRequiredSet(Array.isArray(r.conditions) ? r.conditions : [], COVERED)).length;
  const prev = existsSync(BASELINE) ? JSON.parse(readFileSync(BASELINE, "utf8")) : null;
  if (WRITE) {
    if (prev && floor > prev.alwaysEvaluate) { ok(false, `--write refuses to raise the floor (${floor} > ${prev.alwaysEvaluate})`); }
    else { writeFileSync(BASELINE, JSON.stringify({ libraryRules: library.length, alwaysEvaluate: floor, written: new Date().toISOString().slice(0, 10) }, null, 2) + "\n"); ok(true, `baseline written: ${floor} of ${library.length} rules always-evaluate`); }
  } else {
    ok(prev !== null, `baseline exists at ${BASELINE} (run with --write to create it)`);
    if (prev) {
      ok(floor <= prev.alwaysEvaluate, `always-evaluate rules: ${floor} of ${library.length} (baseline ${prev.alwaysEvaluate})${floor > prev.alwaysEvaluate ? " — a new rule has no extractable literal; give it one" : ""}`);
      if (floor < prev.alwaysEvaluate) console.log(`     fewer than the baseline — tighten it: npx tsx tests/prefilter-reads-literals-inside-groups.test.ts --write`);
    }
  }
  const names = library.filter((r) => !extractRequiredSet(Array.isArray(r.conditions) ? r.conditions : [], COVERED)).slice(0, 8).map((r) => r.name);
  if (names.length) console.log(`     still always-evaluate (first ${names.length}): ${names.join(" | ")}`);
}

console.log(`\n${failed ? "❌" : "✅"} prefilter-reads-literals-inside-groups: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);

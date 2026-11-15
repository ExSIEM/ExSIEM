/** ExSIEM — release regression test. */
/**
 * The detection library reads prose, so it could not see 90% of the failed
 * logins the normalizer had already classified.
 *
 * Measured over the shipped library — `resolveRuleLibrary(OUT_OF_BOX_RULES,
 * isSafeRegexShape)`, which is what the seeder inserts — against the
 * 3,255-record corpus:
 *
 *     1,249 correlation rules, 1,483 conditions
 *     1,450 of those conditions (98%) match on `message`
 *     1,220 of the rules (98%) match on `message` ALONE
 *     the whole structured surface is named by FIVE conditions:
 *       destinationIp, action, user, url.full, threat.indicator.file.hash.sha256
 *
 * `Brute Force - 5 Failed Logins in 5 Minutes` asked `message` for the words
 * "failed" and "login" ADJACENT. The corpus holds 93 records that are an
 * authentication failure BY COLUMN — `event.outcome: failure` with an
 * authentication category — and they come from 55 different parsers carrying
 * 81 distinct message prefixes: "Authentication failure for user jdoe", "An
 * account failed to log on", "sign-in failure", "Invalid credentials
 * supplied". One regex cannot be every vendor's sentence, which is the whole
 * reason the normalizer fills those columns. The rule reached NINE.
 *
 * Re-pointed at the columns: 9 records across 4 parsers -> 94 across 55.
 *
 * REPLACED, NOT ADDED ALONGSIDE, and the overlap was measured before deciding.
 * A threshold rule's conditions are ANDed, so keeping the regex as a second
 * condition would have made the rule STRICTER, not broader. Of the 9 the regex
 * matched, 8 are in the structured set; the 1 that was not is a failed sudo —
 *
 *     bob : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/home/bob ;
 *     USER=root ; COMMAND=/bin/cat /etc/shadow
 *
 * — whose outcome the authlog parser never stated, so it is fixed in the same
 * change and nothing the regex reached is lost.
 *
 * THAT SUDO RECORD WAS TWO DEFECTS IN ONE LINE. A sudo line's `action` is the
 * COMMAND (`sudo: /bin/cat /etc/shadow`), which is what that branch is for — so
 * the parser's failure branches never run and `_deriveOutcome`, which reads the
 * action, has nothing to work with. And `isFailed`, which sets the level, tested
 * for fail/invalid/error/denied — none of which appears in "3 incorrect
 * password attempts". An attempt to read the shadow file was therefore stored
 * as `level: info` with no outcome at all.
 *
 * The vocabulary that fixes it is not invented: the shipped rule library's own
 * sudo-abuse rule already enumerates `user NOT in sudoers`, `is not allowed to
 * execute`, `command not allowed`, `N incorrect password attempts`,
 * `pam_unix(sudo:auth) … authentication failure`, `a password is required`,
 * `no tty present` and the doas forms. This reads that list.
 *
 * Usage: npx tsx tests/the-brute-force-rule-can-see-a-failed-login.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const { parseLogLine } = await import("../server/logParsers");
const { normalizeParsedLine } = await import("../server/logNormalizer");
const rp = await import("../server/realtimePipeline");
const { resolveEntryField, compileRule, buildLowerCache, _compileRuleRegexForTests } = rp;
const oob = await import("../server/outOfBoxRules");
const parserEngine = await import("../server/customParserEngine");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\nthe brute force rule can see a failed login\n");

// The library the SEEDER inserts, not the raw array — resolveRuleLibrary merges
// same-named entries and drops conditions whose regex fails the shape gate.
const rules: any[] = (oob as any).resolveRuleLibrary(
  (oob as any).OUT_OF_BOX_RULES, (parserEngine as any).isSafeRegexShape);
ok(rules.length > 1000, `0: the shipped rule library loaded (${rules.length} rules)`);

type Entry = Record<string, unknown> & { parser: string };
const entries: Entry[] = [];
{
  const dir = join(ROOT, "tests", "fixtures", "parser-corpus");
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
    let j: any;
    try { j = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    const arr: any[] = Array.isArray(j) ? j : (j.cases || j.samples || []);
    if (!Array.isArray(arr)) continue;
    for (const c of arr) {
      const line = typeof c === "string" ? c : (c?.line ?? c?.raw ?? c?.input);
      if (typeof line !== "string") continue;
      let p: any;
      try { p = parseLogLine(line); } catch { continue; }
      if (!p) continue;
      let np: any;
      try { np = normalizeParsedLine(p, undefined, line); } catch { np = undefined; }
      entries.push({
        normalizedPayload: np, action: p.action, user: p.user, sourceIp: p.sourceIp,
        destinationIp: p.destinationIp, hostname: p.hostname, port: p.port,
        protocol: p.protocol, category: p.category, message: p.message, source: p.source,
        parser: String(p.parserUsed ?? ""),
      });
    }
  }
}
ok(entries.length > 3000, `0: the corpus parsed (${entries.length} entries)`);

const R = (e: Entry, f: string): string => {
  try { return String((resolveEntryField as any)(e, f) ?? ""); } catch { return ""; }
};
// THE REAL MATCHER, NOT AN EMULATION OF IT.
//
// This used to re-implement evaluateCondition's semantics for "the operators
// these rules use" — equals, contains, regex — with `default: return false`
// underneath. That default is a false-alarm generator, and it fired: when a
// later round added two `not_regex` suppressions to both brute-force rules
// (the Conditional Access and MFA-denial exclusions), every operator the switch
// did not know evaluated to false, the AND collapsed, and this gate reported
// the rules matching 0 of 3,255 records. Nothing was wrong with the rules —
// measured through compileRule they still match 94, which is this section's own
// floor. A gate that cannot fail is not protection; a gate that fails for a
// reason it invented is worse, because the next person spends the round
// chasing it.
//
// So the rules are run through compileRule + buildLowerCache, which IS the
// pipeline. One thing the caller must do that the engine does not: a regex
// operator's pattern is compiled through the safety gate when the rule is
// LOADED and reaches compileRule as `c.regex`. Handing it a raw condition
// leaves `c.regex` undefined, and the not_regex branch then correctly refuses
// to invert "there is no regex" — `checks.push(() => false)`, the V89-003
// behaviour — which looks exactly like the rule matching nothing. Compile it
// here the way the loader does.
const prepared = (c: any) => (/regex/.test(String(c.operator))
  ? { ...c, regex: (_compileRuleRegexForTests as any)(c.value) }
  : c);
const ruleHits = (r: any): Entry[] => {
  const match = (compileRule as any)({
    ...r, id: String(r.id ?? "r"), tenantId: "t",
    conditions: (r.conditions ?? []).map(prepared),
  });
  return entries.filter((e) => {
    try { return match(e as any, (buildLowerCache as any)(e)); } catch { return false; }
  });
};
// …and a condition whose regex the safety gate REFUSES is a real defect, not a
// measurement artefact, so it is checked rather than silently counted as zero.
{
  const bad: string[] = [];
  for (const r of rules) {
    for (const c of r.conditions ?? []) {
      if (!/regex/.test(String(c.operator))) continue;
      if (!(_compileRuleRegexForTests as any)(c.value)) bad.push(`${r.name}: ${c.operator} ${c.field}`);
    }
  }
  ok(bad.length === 0,
    `0: every regex condition in the library compiles through the safety gate (${bad.join("; ")})`);
}

// ── 1. The two brute-force rules reach the failed logins ──────────────────
{
  const targets = rules.filter((r) => /^Brute Force - (5|20) Failed Logins/.test(String(r.name)));
  ok(targets.length === 2, `1: both brute-force rules are in the shipped library (${targets.length})`);
  for (const r of targets) {
    const hits = ruleHits(r);
    const parsers = new Set(hits.map((e) => e.parser));
    ok(hits.length >= 94, `1: "${r.name}" matches ${hits.length} records (floor 94, was 9)`);
    ok(parsers.size >= 50, `1: …across ${parsers.size} parsers (floor 50, was 4)`);
    // A threshold rule is useless if its group key does not resolve.
    const gb = String(r.ruleLogic?.groupBy ?? "");
    const keyed = hits.filter((e) => R(e, gb) !== "");
    ok(keyed.length >= 86, `1: …and ${keyed.length} resolve groupBy=${gb} (floor 86)`);
  }
}

// ── 2. Nothing the prose regex reached is lost ────────────────────────────
//
// The regex the rules used to carry, run against the same corpus: every record
// it matched must still be matched by the rule that replaced it.
{
  const PROSE = /(?:\bfailed|\binvalid|\bincorrect)\s+(?:\blogin|\blogon|\bauth|\bpassword)/i;
  const proseHits = entries.filter((e) => PROSE.test(String(e.message ?? "")));
  ok(proseHits.length >= 9, `2: the old regex matched ${proseHits.length} records`);
  const rule = rules.find((r) => String(r.name) === "Brute Force - 5 Failed Logins in 5 Minutes");
  const nowHits = new Set(ruleHits(rule));
  const lost = proseHits.filter((e) => !nowHits.has(e));
  ok(lost.length === 0,
    `2: every one of them is still matched (${lost.length} lost: ${lost.slice(0, 3).map((e) => `${e.parser}: ${String(e.message).slice(0, 50)}`).join(" | ")})`);
}

// ── 3. The rules ASK in columns; they may still SUPPRESS in prose ─────────
// The invariant is about the question, not the field. A positive operator on
// `message` is the rule asking an analyst's sentence — the defect this whole
// file exists for, where one regex has to be every vendor's English. A
// NEGATION on `message` is the opposite: it narrows a match the columns already
// made, and the thing it excludes (an Entra `errorCode=53003`, a 4625 whose
// Status is 0xC0000072) has no column of its own to be excluded by.
//
// The first version of this check forbade the field outright, and when a later
// round added exactly those two suppressions it went red on a correct change.
// Over-broad, and recorded here because the cost of an assertion that is
// stricter than the rule it encodes is a round spent proving the code was fine.
const POSITIVE_ON_MESSAGE = (c: any) =>
  String(c.field) === "message" && !/^not_/.test(String(c.operator));
{
  const targets = rules.filter((r) => /^Brute Force - (5|20) Failed Logins/.test(String(r.name)));
  for (const r of targets) {
    const conds = (r.conditions ?? []) as any[];
    const asked = conds.filter(POSITIVE_ON_MESSAGE);
    ok(asked.length === 0,
      `3: "${r.name}" asks no question of message (${asked.map((c) => `${c.operator} ${String(c.value).slice(0, 40)}`).join("; ") || conds.map((c: any) => `${c.field} ${c.operator}`).join(", ")})`);
    // …and at least one condition reads a column the normalizer fills, so the
    // rule cannot become all-suppression and no question.
    ok(conds.some((c: any) => String(c.field) !== "message" && !/^not_/.test(String(c.operator))),
      `3: "${r.name}" still asks a positive question of a column`);
    const fields = conds.map((c: any) => String(c.field));
    ok(fields.includes("event.outcome") && fields.some((f: string) => /category/.test(f)),
      `3: …it reads the outcome and the category (${fields.join(", ")})`);
  }
}

// ── 4. A failed sudo is a failure ─────────────────────────────────────────
//
// Two defects in one line: the action is the COMMAND so the parser's failure
// branches never run, and `isFailed` did not know the word "incorrect".
{
  const line = "Oct 15 14:26:03 web01 sudo:    bob : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/cat /etc/shadow";
  const p: any = parseLogLine(line);
  ok(String(p?.parserUsed) === "authlog", `4: the sudo line reaches the authlog parser (${p?.parserUsed})`);
  ok(p?.fields?.outcome === "failure", `4: a failed sudo is a failure (got ${JSON.stringify(p?.fields?.outcome)})`);
  ok(p?.level === "warn", `4: …and is not graded info (got ${JSON.stringify(p?.level)})`);
  const np: any = normalizeParsedLine(p, undefined, line);
  ok(np?.event?.outcome === "failure", `4: …which reaches the column (got ${JSON.stringify(np?.event?.outcome)})`);
  // The command it tried is still the action — that branch exists for a reason.
  ok(String(p?.action ?? "").startsWith("sudo:"), `4: the command is still the action (${JSON.stringify(p?.action)})`);
  ok(p?.fields?.commandLine === "/bin/cat /etc/shadow", `4: …and the command line survives (${JSON.stringify(p?.fields?.commandLine)})`);
  // The rest of the vocabulary, from the shipped sudo-abuse rule's own list.
  for (const body of ["bob : user NOT in sudoers ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/sh",
                      "bob : command not allowed ; TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/sh",
                      "sudo: a password is required ; TTY=pts/0 ; USER=root ; COMMAND=/bin/sh",
                      "sudo: no tty present and no askpass program specified"]) {
    const q: any = parseLogLine(`Oct 15 14:26:03 web01 sudo:    ${body}`);
    ok(q?.fields?.outcome === "failure", `4: ${body.slice(0, 34)}… is a failure (got ${JSON.stringify(q?.fields?.outcome)})`);
  }
  // …and a sudo line that is NOT a failure stays one.
  const okLine: any = parseLogLine("Oct 15 14:26:03 web01 sudo:    bob : TTY=pts/1 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/id");
  ok(okLine?.fields?.outcome === undefined,
    `4: a successful sudo is not marked failed (got ${JSON.stringify(okLine?.fields?.outcome)})`);
  ok(okLine?.level === "info", `4: …and stays info (got ${JSON.stringify(okLine?.level)})`);
}

// ── 5. The library-wide measurement that motivated this ──────────────────
//
// Not a ratchet on the prose rules — new prose rules are legitimate. A FLOOR on
// how many conditions name a structured field, which may only grow: the
// normalizer fills ninety columns and the detection content should be able to
// reach them.
{
  let total = 0, onMessage = 0, structured = 0;
  const structuredFields = new Set<string>();
  for (const r of rules) {
    for (const c of r.conditions ?? []) {
      total++;
      if (String(c.field) === "message") { onMessage++; continue; }
      structured++;
      structuredFields.add(String(c.field));
    }
  }
  ok(total > 1250, `5: ${total} conditions in the shipped library (floor was 1400 before 204 rules that could not fire were retired on 2026-11-14)`);
  ok(structured >= 7,
    `5: ${structured} of them name a field other than message, across ${structuredFields.size} fields — floor 7, may only grow (${[...structuredFields].sort().join(", ")})`);
  console.log(`      (for the record: ${onMessage} conditions still match on message)`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ the brute force rule can see a failed login");

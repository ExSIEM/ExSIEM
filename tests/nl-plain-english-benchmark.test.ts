/** ExSIEM — release regression test. */
/**
 * Plain-English search, measured: a corpus of the ways analysts actually
 * phrase a question, each run through the built-in translator (the path every
 * search takes when no AI model is consulted) and read back through the
 * ENGINE's own parser — so what is checked is what the query will do, not the
 * string it happens to be.
 *
 * Measured on 2026-12-11 before the change this gate shipped with, 33 of the
 * 60 phrasings below came out wrong, and some of them dangerously so:
 *
 *   - "failed logins except from 10.0.0.5" searched for that address ONLY;
 *     "all traffic not from 10.0.0.0/8" searched inside that network.
 *   - "sudo commands run by root" grouped by a column called `root`.
 *   - "processes spawned by winword.exe" lost the binary: the words after
 *     "by" were skipped as an aggregation that was never emitted.
 *   - "were there any account lockouts this morning", "users added to domain
 *     admins", "connections from china or north korea" became an OR of every
 *     word in the sentence ("account OR lockouts OR morning").
 *   - "ssh logins as root", "logins by svc_backup", "alerts for jdoe" dropped
 *     the account; "logs for user alice.smith from monday" dropped the day;
 *     "show events where the destination is 8.8.8.8" matched either end.
 *   - "apache 500 errors" required level=error, which an access log never
 *     writes for a 500.
 *
 * Each case passes only if the parse has NO errors, carries the filters the
 * question asked for, and carries no filter on a word of grammar. The
 * "honest limits" section pins what the engine cannot express (clock time of
 * day, sequences, distinct-count thresholds): those degrade to the topic and
 * the window, never to a keyword soup.
 *
 * DB-free. Run: npx tsx tests/nl-plain-english-benchmark.test.ts
 */
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";

process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

let passed = 0;
let failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

import { CASES, CASES_2, CASES_3, CASES_4, FOUND_BY_MODEL_CHECKS, HONEST_LIMITS, allFilters as all, scoreTranslation, type Parsed, type Want } from "./fixtures/nl-corpus";

async function main(): Promise<void> {
  const T = await import("../server/nlHeuristicTranslator");
  const E = await import("../server/exqlEngine");

  const check = (q: string, w: Want): string[] => scoreTranslation(T.translateNaturalLanguageToExQL(q, { timeRange: "24h" }), w, E);

  console.log(`\n── 1. ${CASES.length} analyst phrasings, read back through the engine ──`);
  let right = 0;
  for (const [q, w] of CASES) {
    const why = check(q, w);
    if (!why.length) right++;
    ok(why.length === 0, `"${q}"${why.length ? "  " + why.join(" | ") : ""}`);
  }
  console.log(`\n  benchmark: ${right}/${CASES.length} phrasings understood`);

  console.log(`\n── 1b. round two: ${CASES_2.length} held-out phrasings ──`);
  let right2 = 0;
  for (const [q, w] of CASES_2) {
    const why = check(q, w);
    if (!why.length) right2++;
    ok(why.length === 0, `"${q}"${why.length ? "  " + why.join(" | ") : ""}`);
  }
  console.log(`\n  benchmark round two: ${right2}/${CASES_2.length} phrasings understood`);

  console.log(`\n── 1c. round three: ${CASES_3.length} held-out phrasings ──`);
  let right3 = 0;
  for (const [q, w] of CASES_3) {
    const why = check(q, w);
    if (!why.length) right3++;
    ok(why.length === 0, `"${q}"${why.length ? "  " + why.join(" | ") : ""}`);
  }
  console.log(`\n  benchmark round three: ${right3}/${CASES_3.length} phrasings understood`);

  console.log(`\n── 1d. round four: ${CASES_4.length} held-out phrasings ──`);
  let right4 = 0;
  for (const [q, w] of CASES_4) {
    const why = check(q, w);
    if (!why.length) right4++;
    ok(why.length === 0, `"${q}"${why.length ? "  " + why.join(" | ") : ""}`);
  }
  console.log(`\n  benchmark round four: ${right4}/${CASES_4.length} phrasings understood`);

  console.log(`\n── 1e. ${FOUND_BY_MODEL_CHECKS.length} misreadings found while building the model-answer checks ──`);
  for (const [q, w] of FOUND_BY_MODEL_CHECKS) {
    const why = check(q, w);
    ok(why.length === 0, `"${q}"${why.length ? "  " + why.join(" | ") : ""}`);
  }

  console.log("\n── 2. honest limits: the topic and the window, never a keyword soup ──");
  for (const [q, lead, reason] of HONEST_LIMITS) {
    const why = check(q, { src: lead });
    ok(why.length === 0, `"${q}" (${reason})${why.length ? "  " + why.join(" | ") : ""}`);
  }

  console.log("\n── 3. the rule tables ──");
  for (const r of T.NL_ACTIVITY_RULES) {
    const probe = r.filter ? `${r.lead ?? ""} ${r.filter} last 1h ${r.pipe ? "| " + r.pipe : ""}` : `${r.lead} last 1h | ${r.pipe}`;
    const p = E.parseExQLQuery(probe.trim()) as Parsed;
    ok(!p.parseErrors?.length && (all(p).length > 0 || (p.pipes ?? []).length > 0), `activity rule ${r.re.source.slice(0, 40)}… parses to filters: ${probe.trim()}`);
    // Beside an ip: filter too — the engine refuses a BARE keyword as one OR alternative there.
    const withIp = E.parseExQLQuery(r.filter ? `${r.lead ?? ""} ip:10.1.1.1 ${r.filter} last 1h`.trim() : `${r.lead} ip:10.1.1.1 last 1h | ${r.pipe}`) as Parsed;
    ok(!withIp.parseErrors?.length, `activity rule still parses beside ip: (${r.filter || r.pipe})`);
  }

  console.log("\n── 4. the front door says so ──");
  const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");
  const para = readme.split(/\n\s*\n/).find((x) => x.includes("tests/nl-plain-english-benchmark.test.ts")) ?? "";
  ok(/\bexcept\b/.test(para) && /\bexcluding\b/.test(para) && /account lockouts/i.test(para) && /this morning/.test(para),
    "README has one paragraph naming the benchmark, negation, account activity and the new time phrases");

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) { console.log("\nFailures:"); for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });

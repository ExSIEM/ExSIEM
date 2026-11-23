/** ExSIEM — release regression test. */
/**
 * Whatever a Sigma condition says — OR across fields, parentheses, an exclusion
 * of several conditions, "1 of", "all of" — the rules it imports as fire on
 * exactly the events the condition describes. Not more, not fewer.
 *
 * WHY. The correlation engine ANDs a rule's conditions; it has no OR and no
 * grouping. The importer used to refuse what one AND-list cannot hold:
 * "Parenthesized Sigma condition not supported", "OR … cannot be represented".
 * In one public rule set that was 15 of 59 rules, and SigmaHQ writes the same
 * idioms constantly. Worse, an exclusion of two conditions ("not filter" where
 * the filter has two keys) was DROPPED with a warning, importing a rule wider
 * than its author wrote.
 *
 * The importer now parses the expression and resolves it to alternatives, each
 * an AND-list, and imports one rule per alternative. That is a rewrite of the
 * boolean logic of every imported rule, so the proof has to be about meaning,
 * not shape:
 *
 *   For each condition below, and for each of 48 events covering every
 *   combination of the five selections' ingredients, the truth of the
 *   condition is computed twice — once by an evaluator written here, straight
 *   from the Sigma semantics, and once by compiling the imported rules with the
 *   engine's own compileRule and asking whether ANY of them matches.
 *   The two must agree on all 48.
 *
 * It also checks what the split costs: the alternatives of an exclusion never
 * both match one event (one detection must not raise two alerts for it), and a
 * condition that one rule can hold still imports as one.
 *
 * Run: npx tsx tests/a-sigma-condition-means-what-it-says.test.ts   (no database)
 */
import { randomBytes } from "node:crypto";

if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://unused:unused@127.0.0.1:1/unused";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("base64");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

const { compileRule, buildLowerCache } = await import("../server/realtimePipeline");
const { convertSigmaWithWarnings, SIGMA_MAX_VARIANTS } = await import("../server/sigmaImporter");

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

// ── The selections, and what each means, said twice ───────────────────────────
// `Zzfield` is a name no field catalogue knows, so it folds into `message`.
const SELECTIONS: Record<string, unknown> = {
  sel_a: { "Zzfield|contains": "alpha" },
  sel_b: { User: "bob" },
  sel_c: { SourceIp: "10.0.0.1" },
  sel_d: { DestinationIp: "10.0.0.2" },
  flt_e: { "Zzfield|contains": "echo", User: "eve" },          // two conditions, together
  flt_f: [{ User: "zed" }, { SourceIp: "10.9.9.9" }],           // a list of maps: either
};
interface Ev { message: string; user: string; sourceIp: string; destinationIp: string }
const TRUTH: Record<string, (e: Ev) => boolean> = {
  sel_a: (e) => e.message.includes("alpha"),
  sel_b: (e) => e.user === "bob",
  sel_c: (e) => e.sourceIp === "10.0.0.1",
  sel_d: (e) => e.destinationIp === "10.0.0.2",
  flt_e: (e) => e.message.includes("echo") && e.user === "eve",
  flt_f: (e) => e.user === "zed" || e.sourceIp === "10.9.9.9",
};
const EVENTS: Ev[] = [];
for (const message of ["nothing here", "has alpha", "has echo", "has alpha and echo"])
  for (const user of ["bob", "eve", "zed"])
    for (const sourceIp of ["10.0.0.1", "10.9.9.9"])
      for (const destinationIp of ["10.0.0.2", "10.8.8.8"])
        EVENTS.push({ message, user, sourceIp, destinationIp });

// ── Reference evaluator: the condition, read the way Sigma defines it ─────────
function reference(condition: string, e: Ev): boolean {
  const names = Object.keys(SELECTIONS);
  const of = (all: boolean, pattern: string): string => {
    const raw = pattern.replace(/\*/g, "");
    const hit = raw === "" || raw === "them" ? names : names.filter((n) => n.startsWith(raw));
    return `(${hit.map((n) => String(TRUTH[n](e))).join(all ? " && " : " || ") || (all ? "true" : "false")})`;
  };
  const js = condition
    .replace(/\b(1|all) of (\S+?)(?=[\s)]|$)/g, (_m, q: string, pat: string) => of(q === "all", pat))
    .replace(/\b(sel_[a-d]|flt_[ef])\b/g, (n) => String(TRUTH[n](e)))
    .replace(/\band\b/g, "&&").replace(/\bor\b/g, "||").replace(/\bnot\b/g, "!");
  if (!/^[\s()!&|truefals]+$/.test(js)) throw new Error(`reference could not read "${condition}" → "${js}"`);
  return Boolean(new Function(`return (${js});`)());
}

// ── The importer's answer: compile every rule it produced, OR them ────────────
function imported(condition: string): { fns: Array<(e: Ev) => boolean>; count: number; warnings: string[] } {
  const r = convertSigmaWithWarnings({ title: "t", logsource: { product: "test" }, detection: { ...SELECTIONS, condition } } as any, "t");
  const fns = r.rules.map((rule: any) => {
    const compiled: any = {
      id: "r", name: "r", tenantId: "t", severity: "low", timeWindowMs: 1, threshold: 1,
      conditions: (rule.conditions as any[]).map((c) => ({
        field: c.field, operator: c.operator, value: c.value,
        regex: (c.operator === "regex" || c.operator === "not_regex")
          ? new RegExp(String(c.value).replace(/^\(\?[imsx]+\)/i, ""), "i") : undefined,
      })),
    };
    const fn = compileRule(compiled);
    return (e: Ev) => { const log: any = { tenantId: "t", ...e }; return fn(log, buildLowerCache(log)); };
  });
  return { fns, count: r.rules.length, warnings: r.warnings };
}

const CONDITIONS: Array<[string, number | null]> = [
  // [condition, how many rules it should import as — null where it is not the point]
  ["sel_a", 1],
  ["sel_a and sel_b", 1],
  ["sel_a or sel_b", 2],                                   // an OR across two fields
  ["sel_b or sel_c or sel_d", 3],
  ["(sel_a or sel_b) and sel_c", 2],                       // parentheses
  ["sel_a and (sel_b or sel_c)", 2],
  ["(sel_a or sel_b) and (sel_c or sel_d)", 4],
  ["sel_a and not sel_b", 1],
  ["sel_a and not (sel_b)", 1],
  ["sel_a and not flt_e", 2],                              // an exclusion of two conditions, exact
  ["sel_a and not (sel_b or sel_c)", 1],                   // not (x or y) is two exclusions in one rule
  ["sel_a and not (sel_b and sel_c)", 2],
  ["sel_a and not flt_f", 1],                              // a list-of-maps filter: neither may hold
  ["(sel_a or sel_c) and not flt_e", 4],
  ["sel_a and not flt_e and not flt_f", 2],
  ["1 of sel_*", 4],
  ["all of sel_*", 1],
  ["1 of sel_* and not 1 of flt_*", null],
  ["sel_a and not 1 of flt_*", 2],
  ["sel_a and not all of flt_*", null],
  ["not flt_e and sel_d", 2],
  ["sel_a and (sel_b or (sel_c and sel_d))", 2],
  ["(sel_a and sel_b) or (sel_c and sel_d)", 2],
  ["flt_f and sel_a", 2],                                   // a list of maps used positively
  ["sel_a and not not sel_b", 1],
];

console.log(`\n=== every condition agrees with its definition on all ${EVENTS.length} events ===`);
for (const [condition, want] of CONDITIONS) {
  let got: ReturnType<typeof imported>;
  try { got = imported(condition); } catch (e: any) { ok(false, `"${condition}" imports  [${String(e?.message).slice(0, 90)}]`); continue; }
  const wrong: string[] = [];
  let wouldFire = 0;
  for (const e of EVENTS) {
    const ref = reference(condition, e);
    const eng = got.fns.some((f) => f(e));
    if (ref) wouldFire++;
    if (ref !== eng) wrong.push(`${JSON.stringify(e)} — the condition says ${ref}, the imported rules say ${eng}`);
  }
  ok(wrong.length === 0, `"${condition}" → ${got.count} rule${got.count === 1 ? "" : "s"}, right on ${EVENTS.length - wrong.length}/${EVENTS.length} (it is true of ${wouldFire})${wrong.length ? `\n      first disagreement: ${wrong[0]}` : ""}`);
  ok(wouldFire > 0 && wouldFire < EVENTS.length, `…and the events tell it apart: true of some, false of others  [${wouldFire}/${EVENTS.length}]`);
  if (want !== null) ok(got.count === want, `…as ${want} rule${want === 1 ? "" : "s"}, no more  [${got.count}]`);
  ok(!got.warnings.some((w) => /WIDER/.test(w)), "…with nothing dropped");
}

console.log("\n=== the alternatives of an exclusion never both match ===");
for (const condition of ["sel_a and not flt_e", "sel_a and not (sel_b and sel_c)", "sel_d and not flt_e and not (sel_b and sel_c)"]) {
  const got = imported(condition);
  const most = Math.max(...EVENTS.map((e) => got.fns.filter((f) => f(e)).length));
  ok(got.count >= 2 && most === 1, `"${condition}": ${got.count} rules, and no event matches more than one  [most ${most}]`);
}

console.log("\n=== what cannot be imported says so ===");
{
  const threw = (condition: string, extra: Record<string, unknown> = {}): string => {
    try { convertSigmaWithWarnings({ title: "t", detection: { ...SELECTIONS, ...extra, condition } } as any, "t"); return ""; }
    catch (e: any) { return String(e?.message ?? e); }
  };
  ok(/no matchable conditions/.test(threw("not sel_a")), "an exclusion with nothing to exclude from is refused (it would fire on everything else)");
  ok(/no matchable conditions/.test(threw("sel_a or not sel_b")), "…and so is an OR one side of which is only an exclusion");
  ok(/does not define/.test(threw("sel_a and sel_zz")), "a selection the detection does not define is refused, not skipped");
  const many: Record<string, unknown> = {};
  for (let k = 0; k < SIGMA_MAX_VARIANTS + 2; k++) many[`w${k}`] = { [`Wide${k}`]: `v${k}`, User: `u${k}` };
  ok(/more than \d+ alternatives/.test(threw("1 of w*", many)), `more than ${SIGMA_MAX_VARIANTS} alternatives is refused`);
  // Past the limit only because of an exclusion: the old behaviour, said out loud.
  const big: Record<string, unknown> = {};
  for (let k = 0; k < SIGMA_MAX_VARIANTS + 1; k++) big[`Wide${k}`] = `v${k}`;
  const r = convertSigmaWithWarnings({ title: "t", detection: { ...SELECTIONS, flt_big: big, condition: "sel_a and not flt_big" } } as any, "t");
  ok(r.rules.length === 1 && r.warnings.some((w: string) => /WIDER/.test(w) && /flt_big/.test(w)),
    `an exclusion of ${SIGMA_MAX_VARIANTS + 1} conditions is dropped with the warning that the rule is wider  [${r.rules.length} rule]`);
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);

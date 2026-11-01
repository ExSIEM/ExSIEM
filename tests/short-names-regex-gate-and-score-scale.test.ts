/** ExSIEM — release regression test. */
/**
 * Five rule-engine findings from the 2026-10-12 rules audit, fixed 2026-10-13.
 *
 *  1. The field picker offers ExNorm SHORT names, and eight of them are list
 *     fields (email_from, email_to, event_type, event_category, host_ip,
 *     registry_data, attachment_name, tags). Member semantics were keyed on the
 *     dotted catalogue names only, so the short spelling went down the scalar
 *     path, where an array scalarises to "": `email_from contains "@evil.test"`
 *     never matched, the save guard judged the short name a scalar and let
 *     `email_from not_contains "@corp.com"` through, and that matched every event.
 *  2. The save-time regex gate was customParserEngine.isSafeRegex, stricter
 *     than the engine's own (shape + execution budget): `login.*from.*different
 *     .*country`, the shape ~1,700 shipped rules use, was refused with "unsafe or
 *     invalid regex pattern", so a shipped rule could not be re-saved.
 *  3. The backtest required a resolvable distinct value even at threshold 1,
 *     where the engine skips the count gate: 0 firings for a rule live fires.
 *  4. POST /api/siem/alerts accepted threatScore 0–100 into the 0–10 column
 *     beside the engine's 9/7/5, and the engine scored low like medium while
 *     agent alerts scored it 3.
 *  5. ExQL's "threats" virtual source tested level ILIKE critical/high, values
 *     the store never holds (error/warn/info/debug).
 *
 * Run: npx tsx tests/short-names-regex-gate-and-score-scale.test.ts   (no DB)
 */
import { randomBytes } from "crypto";
process.env.SESSION_SECRET ||= randomBytes(32).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { EXNORM_FIELDS } = await import("../shared/exnorm");
  const { fieldCapability, unsupportedRuleFieldUses } = await import("../server/dataFieldCatalog");
  const rtp: any = await import("../server/realtimePipeline");
  const { compileRule, _evaluateRuleForTests, nonScalarCatalogName } = rtp;
  const { inertConditionIssues } = await import("../server/correlationRuleValidation");
  const { compileRuleBody, simulateFirings } = await import("../server/ruleEvaluator");

  const PROBE = "member-7d3a";
  function entryWith(path: string, value: unknown): any {
    const np: any = {};
    const segs = path.split(".");
    let node = np;
    for (let i = 0; i < segs.length - 1; i++) node = node[segs[i]] = {};
    node[segs[segs.length - 1]] = value;
    return { id: "probe", tenantId: "t-gate", source: "gate", level: "info", category: "gate", message: "capability probe", normalizedPayload: np, rawPayload: {} };
  }
  const cond = (field: string, operator: string, value: string) => ({ id: "gate-rule", tenantId: "t-gate", conditions: [{ field, operator, value }] });
  const compiled = (r: any, entry: any) => compileRule(r)(entry, {});
  const interpreted = (r: any, entry: any) => _evaluateRuleForTests(entry, r);

  console.log("\n=== 1. a list field matches by member under its short name and its aliases ===");
  {
    const lists = EXNORM_FIELDS.filter((f) => f.type === "array" && !f.column);
    ok(lists.length >= 8, `${lists.length} ExNorm list fields (email_from, event_type, host_ip, …)`);
    const cFail: string[] = [], iFail: string[] = [], negFail: string[] = [], capFail: string[] = [], aliasFail: string[] = [];
    for (const f of lists) {
      const e = entryWith(f.name, ["alpha", PROBE, "omega"]);
      if (!compiled(cond(f.short, "contains", PROBE), e)) cFail.push(f.short);
      if (!interpreted(cond(f.short, "contains", PROBE), e)) iFail.push(f.short);
      if (compiled(cond(f.short, "contains", "not-a-member-2c9e"), e) || interpreted(cond(f.short, "contains", "not-a-member-2c9e"), e)) negFail.push(f.short);
      if (fieldCapability(f.short).operators !== "member") capFail.push(f.short);
      const alias = f.aliases.find((a) => a.toLowerCase() !== f.short.toLowerCase() && a.toLowerCase() !== f.name.toLowerCase());
      if (alias && !compiled(cond(alias, "contains", PROBE), e)) aliasFail.push(`${f.short}/${alias}`);
    }
    ok(cFail.length === 0, `compiled matcher, short names: ${lists.length - cFail.length}/${lists.length} (${cFail.join(", ") || "none failing"})`);
    ok(iFail.length === 0, `interpreted recount, short names: ${lists.length - iFail.length}/${lists.length} (${iFail.join(", ") || "none failing"})`);
    ok(negFail.length === 0, `a non-member does NOT match: ${lists.length - negFail.length}/${lists.length}`);
    ok(capFail.length === 0, `the save guard knows each short name holds a list: ${lists.length - capFail.length}/${lists.length} (${capFail.join(", ") || "none failing"})`);
    ok(aliasFail.length === 0, `an alias spelling matches by member too (${aliasFail.join(", ") || "none failing"})`);
    ok(nonScalarCatalogName("email_from") === "email.from.address" && nonScalarCatalogName("user") === undefined,
      "nonScalarCatalogName maps the short name to the catalogue entry and leaves a scalar alone");
    const neg = unsupportedRuleFieldUses([{ field: "email_from", operator: "not_contains", value: "@corp.com" }]);
    ok(neg.length === 1 && /holds a list/.test(neg[0].reason), "`email_from not_contains` is refused at save (it matched EVERY event before)");
    const grp = unsupportedRuleFieldUses([], "email_to");
    ok(grp.length === 1 && grp[0].use === "groupBy", "…and a list short name cannot be a grouping key");
    ok(unsupportedRuleFieldUses([{ field: "email_from", operator: "contains", value: "@evil.test" }]).length === 0, "a positive member operator is fine");
  }

  console.log("\n=== 2. the save-time regex gate is the engine's gate ===");
  {
    const shipped = inertConditionIssues([{ field: "message", operator: "regex", value: "login.*from.*different.*country" }]);
    ok(shipped.length === 0, "the multi-anchor shape ~1,700 shipped rules use is accepted at save (it was refused as unsafe)");
    const nested = inertConditionIssues([{ field: "message", operator: "regex", value: "^(a+)+$" }]);
    ok(nested.length === 1 && /unsafe or invalid regex/.test(nested[0].message), "a nested quantifier is still refused");
    const broken = inertConditionIssues([{ field: "message", operator: "not_regex", value: "([a-z" }]);
    ok(broken.length === 1, "an invalid pattern is still refused");
    const src = read("server/correlationRuleValidation.ts");
    ok(/safeRegex\(value\) === undefined/.test(src) && !/isSafeRegex/.test(src.replace(/^\s*\/\/.*$/gm, "")),
      "…through realtimePipeline.safeRegex, not customParserEngine.isSafeRegex (comments aside)");
  }

  console.log("\n=== 3. backtest and live agree at threshold 1 with a distinct field ===");
  {
    const body = { id: "t1", tenantId: "", name: "t", conditions: [{ field: "message", operator: "contains", value: "failed" }], ruleLogic: { threshold: 1, uniqueField: "user" }, timeWindowMinutes: 5 };
    const rule = compileRuleBody(body as any);
    const noUser = [{ id: "e1", tenantId: "", message: "login failed", timestamp: new Date("2026-10-13T00:00:00Z") }] as any;
    ok(simulateFirings(rule, noUser).length === 1, "threshold 1 + uniqueField fires on one matching event with NO user (live fires; the backtest said 0)");
    const two = compileRuleBody({ ...body, ruleLogic: { threshold: 2, uniqueField: "user" } } as any);
    const sameUser = [
      { id: "a", tenantId: "", message: "login failed", user: "jdoe", timestamp: new Date("2026-10-13T00:00:00Z") },
      { id: "b", tenantId: "", message: "login failed", user: "jdoe", timestamp: new Date("2026-10-13T00:01:00Z") },
    ] as any;
    ok(simulateFirings(two, sameUser).length === 0, "…while threshold 2 still needs two DISTINCT users (one user twice: 0 firings)");
    const twoUsers = [sameUser[0], { ...sameUser[1], user: "asmith" }] as any;
    ok(simulateFirings(two, twoUsers).length === 1, "…and fires on two distinct users");
  }

  console.log("\n=== 4. one alert score scale ===");
  {
    const ps = read("server/routes/productionSiem.ts");
    ok(/threatScore: z\.number\(\)\.min\(0\)\.max\(10\)\.optional\(\),/.test(ps), "POST /api/siem/alerts takes threatScore on the column's 0–10 scale (0–100 was stored raw)");
    const rp = read("server/realtimePipeline.ts");
    ok(/rule\.severity === "critical" \? 9\.0 : rule\.severity === "high" \? 7\.0 : rule\.severity === "medium" \? 5\.0 : 3\.0/.test(rp), "the engine scores low 3, like agent alerts (it scored low like medium)");
    ok(/case "low":\s*return 3\.0;/.test(read("server/agentDetectionAlerts.ts")), "…which is what agent alerts write");
    ok(/"threatScore"\?: 0–10/.test(read("docs/API.md")), "docs/API.md says 0–10");
  }

  console.log("\n=== 5. ExQL compares level only to values the store holds ===");
  {
    // The family conditions moved out of the executor into their own module
    // (server/exqlVirtualSources.ts, 2026-10-22), and became a table read both
    // as SQL and against historical rows (EXSIEM-109-008) — so the level terms
    // are read from the table itself, not from a spelling of it. The engine is
    // still scanned for any level literal written there.
    const { VIRTUAL_SOURCE_FAMILIES } = await import("../server/exqlVirtualSources");
    const levelTerms = Object.entries(VIRTUAL_SOURCE_FAMILIES)
      .flatMap(([family, terms]) => terms.filter((t) => t.column === "level").map((t) => ({ family, value: t.value })));
    const threatLevels = levelTerms.filter((t) => t.family === "_virtual_threats").map((t) => t.value);
    ok(threatLevels.join() === "error",
      `the "threats" virtual source reads level = error (critical/high are never stored)  [${threatLevels.join() || "no level term"}]`);
    const ex = read("server/exqlEngine.ts");
    const literals = [...levelTerms.map((t) => t.value), ...[...ex.matchAll(/securityLogs\.level, "([a-z]+)"/g)].map((m) => m[1])];
    const bad = literals.filter((l) => !["error", "warn", "info", "debug"].includes(l));
    ok(literals.length > 0 && bad.length === 0, `every level literal in the engine is one the store holds (${literals.length} checked${bad.length ? `; bad: ${bad.join(", ")}` : ""})`);
    const rbo = read("client/src/lib/ruleBuilderOptions.ts");
    ok(/event_type:\s+\["start", "end", "creation", "deletion", "access", "change", "allowed", "denied"/.test(rbo) && !/event_type:\s+\["login"/.test(rbo),
      "the picker suggests ECS event.type values (login/logout were never stored)");
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} short-names-regex-gate-and-score-scale: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
  process.exit(failed === 0 ? 0 : 1);
}
main().catch((e) => { console.error("crash:", e); process.exit(2); });

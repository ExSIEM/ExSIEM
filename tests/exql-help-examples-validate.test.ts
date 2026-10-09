/** ExSIEM — release regression test. */
/**
 * The engine's own syntax-help examples must pass the engine's own validator,
 * and the validator must know the fields an aggregation produces.
 *
 * On 2026-10-09, 26 of the 352 examples in server/exqlSyntaxHelp.ts failed
 * validateExQL: every one a `where` on a field produced by an earlier pipe —
 * `stats count by sourceIp | where count > 50`, `stats distinct(sourceIp) as
 * ips by user | where ips > 5`, `ioclookup sourceIp | where ioc_match = true`.
 * The executor runs those exactly as written (a non-column `where` routes the
 * aggregation in memory and filters the aggregated rows), but the validator
 * read the field against the base columns and called it unknown. Two things
 * followed: the ExQL Explorer's help offered queries its own validator marked
 * invalid, and generateExQL — which refuses any model answer that fails
 * validation — could never return a threshold hunt, the single most common
 * shape of a detection question, while its few-shot prompt was teaching the
 * model exactly that shape from these examples.
 *
 * Sections:
 *   1. every syntax-help example validates (ground truth: the help itself)
 *   2. the validator knows aggregation and ioclookup output names, and still
 *      refuses a name no pipe produces
 *   3. the ioclookup list the helper carries matches the engine's own
 *
 * Run: npx tsx tests/exql-help-examples-validate.test.ts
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

async function main(): Promise<void> {
  const E = await import("../server/exqlEngine");
  const H = E.EXQL_SYNTAX_HELP as unknown as { examples: Array<{ query: string; category: string }> };

  console.log("\n=== 1. every syntax-help example validates ===");
  {
    const bad = H.examples.filter((e) => !E.validateExQL(e.query).valid).map((e) => e.query);
    ok(H.examples.length >= 300, `the help carries ${H.examples.length} examples (floor 300)`);
    ok(bad.length === 0, `all ${H.examples.length} examples pass validateExQL${bad.length ? ` — ${bad.length} do not: ${bad.slice(0, 3).join(" || ")}` : ""}`);
    const thresholdHunts = H.examples.filter((e) => /\|\s*(?:stats|count|multistats|top|rare|timechart)\b[^|]*\|\s*where\s/.test(e.query));
    ok(thresholdHunts.length >= 15, `the help teaches ${thresholdHunts.length} threshold hunts (a where after an aggregation; floor 15)`);
  }

  console.log("\n=== 2. the validator knows what an aggregation produces, and nothing more ===");
  {
    const valid = (q: string): boolean => E.validateExQL(q).valid;
    ok(valid("auth last 15m | stats count by sourceIp | where count > 50"), "stats count by X → count");
    ok(valid("auth last 4h | stats distinct(sourceIp) by user | where distinct_sourceIp > 5"), "stats fn(field) by X → fn_field");
    ok(valid("auth last 4h | stats distinct(sourceIp) as ips by user | where ips > 5"), "stats fn(field) as alias → alias");
    ok(valid("logs last 1h | stats avg(threatScore) by user | where avg_threatScore > 50"), "stats avg(field) → avg_field");
    ok(valid("auth last 24h | stats count as fails, distinct(user) as users by sourceIp | where users > 5 | sort fails desc"), "multistats aliases");
    ok(valid("auth last 24h | multistats count, avg(threatScore) by user, action | where count > 5"), "multistats bare count and avg_field");
    ok(valid("port:445 last 2h | count by sourceIp | where count > 20"), "count by X → count");
    ok(valid("logs last 1h | top 10 sourceIp | where count > 5"), "top N → count");
    ok(valid("logs last 1h | timechart span=1h count | where count > 100"), "timechart count → count");
    ok(valid("firewall last 4h | ioclookup sourceIp | where ioc_match = true"), "ioclookup → ioc_match");
    ok(valid("logs last 1h | ioclookup sourceIp | where ioc_threat_level = high | table timestamp,message,ioc_type"), "ioclookup → ioc_threat_level, ioc_type");
    ok(!valid("logs last 1h | where nosuchfield > 1"), "a field no pipe produces is still refused");
    ok(!valid("logs last 1h | stats count by sourceIp | where distinct_user > 1"), "…even after a stats that produces a different name");
    ok(!valid("logs last 1h | where ioc_match = true"), "…and ioc_match without an ioclookup is still refused");
    ok(!valid("logs last 1h | stats count by sourceIp | where users > 5"), "an alias that was never declared is refused");
  }

  console.log("\n=== 3. the helper's ioclookup list matches the engine's own ===");
  {
    const engine = readFileSync(new URL("../server/exqlEngine.ts", import.meta.url), "utf8");
    const m = /const IOC_VIRTUAL_FIELDS = new Set\(\[([^\]]+)\]\)/.exec(engine);
    const engineList = m ? Array.from(m[1].matchAll(/"([^"]+)"/g)).map((x) => x[1]).sort() : [];
    const helper = readFileSync(new URL("../server/exqlComputedFields.ts", import.meta.url), "utf8");
    const h = /case "ioclookup":\s*\n\s*for \(const f of \[([^\]]+)\]\)/.exec(helper);
    const helperList = h ? Array.from(h[1].matchAll(/"([^"]+)"/g)).map((x) => x[1]).sort() : [];
    ok(engineList.length >= 3 && JSON.stringify(engineList) === JSON.stringify(helperList),
      `IOC virtual fields agree: engine [${engineList.join(", ")}] vs helper [${helperList.join(", ")}]`);
  }

  console.log(`\n${failed ? "❌" : "✅"} exql-help-examples-validate: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); process.exit(1); });

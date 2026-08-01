/**
 * Regression guards for round-48 correctness/security fixes.
 *
 * DB-free: only the pure, dynamically-importable helpers are exercised here
 * (compiled-rule closures, the SOAR condition DSL evaluator). The DB-backed
 * fixes (ExQL offset pagination + alerts sort field + NULL-inclusive
 * not_between/not_in_numeric, ClickHouse fan-out full-range dedup, SOAR
 * enrichment block-target) are covered by the http-integration + fresh-db-smoke
 * suites; this file locks in what can be proven without Postgres.
 *
 * realtimePipeline/soarEngine transitively import ./db, which throws at load
 * without DATABASE_URL — provide a dummy DSN (no query is ever issued).
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log("  ❌ " + msg); }
}
function section(name: string) { console.log(`\n── ${name} ──`); }

async function main() {
  // ── 1. Compiled-rule regex is length-capped on the REAL hot path ────────────
  // The ReDoS mitigation (truncate rule-regex input to 4096) lived only in the
  // interpreted fallback (evaluateCondition), which never runs — compiled.match
  // is always set. An unbounded 64 KB message against a super-linear rule regex
  // stalled the synchronous ingest path for every tenant. The cap must be on the
  // compiled closure. We can't time it deterministically, so assert the cap's
  // OBSERVABLE effect: a marker past 4096 chars is not seen by the compiled regex.
  section("Detection — compiled rule regex input is capped at 4096 chars");
  {
    const { compileRule, buildLowerCache } = await import("../server/realtimePipeline");
    const rule: any = {
      id: "r1", name: "redos", tenantId: "t1", severity: "high",
      // Production compiles every rule regex through safeRegex() with the `i`
      // flag, and the compiled path matches message regexes against a LOWERCASED
      // message+raw search surface. A hand-built case-sensitive /MARKER/ is a
      // fixture no production rule can be — it stopped matching when the
      // lowercased surface landed. Model the real thing.
      conditions: [{ field: "message", operator: "regex", value: "MARKER", regex: /MARKER/i }],
      timeWindowMs: 60000, threshold: 1, groupByField: null, enabled: true,
    };
    const match = compileRule(rule);
    const withinCap: any = { message: "x".repeat(100) + "MARKER" };            // marker at ~100
    const pastCap: any = { message: "x".repeat(5000) + "MARKER" };             // marker at ~5000 (>4096)
    ok(match(withinCap, buildLowerCache(withinCap)) === true, "marker within 4096 is matched");
    ok(match(pastCap, buildLowerCache(pastCap)) === false, "marker PAST 4096 is not matched (input truncated → ReDoS bounded)");
  }

  // ── 2. Negation ops on non-cached fields don't match every log ──────────────
  // buildLowerCache pre-lowers only 9 fields; the compiled closures read lc[field]
  // which is undefined for anything else. not_contains/not_in then evaluated
  // !("".includes(x)) === true for EVERY log → a rule on `url`/`hostname` fired on
  // the whole stream. Reading the raw field fixes both the miss (positive ops)
  // and the false-positive (negation ops).
  section("Detection — string/negation ops read non-cached fields off the log");
  {
    const { compileRule, buildLowerCache } = await import("../server/realtimePipeline");
    const mk = (operator: string, value: string) => compileRule({
      id: "r", name: "n", tenantId: "t", severity: "low",
      conditions: [{ field: "url", operator, value }],
      timeWindowMs: 1, threshold: 1, groupByField: null, enabled: true,
    } as any);

    const trustedLog: any = { url: "https://trusted.example.com/x", message: "m" };
    const evilLog: any = { url: "https://evil.example.com/x", message: "m" };

    const notContainsTrusted = mk("not_contains", "trusted");
    ok(notContainsTrusted(trustedLog, buildLowerCache(trustedLog)) === false,
      "not_contains 'trusted' on a URL that CONTAINS trusted → false (was true for every log)");
    ok(notContainsTrusted(evilLog, buildLowerCache(evilLog)) === true,
      "not_contains 'trusted' on an evil URL → true (correctly fires)");

    const containsEvil = mk("contains", "evil");
    ok(containsEvil(evilLog, buildLowerCache(evilLog)) === true,
      "contains 'evil' on a non-cached field now MATCHES (was silently missed)");
    ok(containsEvil(trustedLog, buildLowerCache(trustedLog)) === false,
      "contains 'evil' on a trusted URL → false");

    const notInList = mk("not_in", "trusted.example.com,ok.example.com");
    const cachedLog: any = { user: "bob" }; // url absent entirely
    ok(notInList(cachedLog, buildLowerCache(cachedLog)) === true,
      "not_in on an absent field → true only because the value genuinely isn't in the list");
    // A cached field (message) still uses the fast pre-lowered path.
    const msgRule = compileRule({
      id: "r", name: "n", tenantId: "t", severity: "low",
      conditions: [{ field: "message", operator: "contains", value: "powershell" }],
      timeWindowMs: 1, threshold: 1, groupByField: null, enabled: true,
    } as any);
    const psLog: any = { message: "Suspicious PowerShell download" };
    ok(msgRule(psLog, buildLowerCache(psLog)) === true, "cached message field still matches (case-insensitive)");
  }

  // ── 3. SOAR condition string DSL evaluates and branches ─────────────────────
  // Out-of-box condition steps author "<path> <op> <value>" with trueAction:
  // escalate. The field/operator/value executor never understood this — it
  // compared severity===undefined and always took the false branch. The pure
  // evaluator must resolve dotted paths against context and honor the operators.
  section("SOAR — condition string DSL evaluates against context");
  {
    const { evaluateConditionExpr } = await import("../server/soarEngine");
    const ctx: any = {
      lateral_movement_hosts: { count: 3, hostnames: ["a", "b"] },
      triggerData: { severity: "high", port: 0 },
      status: "open",
    };
    ok(evaluateConditionExpr("lateral_movement_hosts.count > 0", ctx) === true, "count 3 > 0 → true (the escalate trigger)");
    ok(evaluateConditionExpr("lateral_movement_hosts.count > 5", ctx) === false, "count 3 > 5 → false");
    ok(evaluateConditionExpr("lateral_movement_hosts.count >= 3", ctx) === true, "count 3 >= 3 → true");
    ok(evaluateConditionExpr("lateral_movement_hosts.count == 3", ctx) === true, "count 3 == 3 → true");
    ok(evaluateConditionExpr("lateral_movement_hosts.count != 3", ctx) === false, "count 3 != 3 → false");
    ok(evaluateConditionExpr("status == open", ctx) === true, "string equality via triggerData/context path → true");
    ok(evaluateConditionExpr("status != resolved", ctx) === true, "string inequality → true");
    ok(evaluateConditionExpr("severity == high", ctx) === true, "path falls back to triggerData (severity) → true");
    ok(evaluateConditionExpr("triggerData.port > 0", ctx) === false, "port 0 > 0 → false (0 handled, not falsy-dropped)");
    // Unresolvable / malformed → false (never throws, never a truthy default).
    ok(evaluateConditionExpr("missing.deep.path > 0", ctx) === false, "unresolved path → false");
    ok(evaluateConditionExpr("garbage-without-operator", ctx) === false, "unparseable expr → false");
    ok(evaluateConditionExpr("__proto__.polluted == 1", ctx) === false, "prototype path is not walked → false");
    ok(evaluateConditionExpr("lateral_movement_hosts.count contains 3", ctx) === true, "contains on stringified number → true");
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Round-48 regression: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) {
    console.log("\nFailures:\n" + fails.map((f) => "  - " + f).join("\n"));
    process.exit(1);
  }
  console.log("\n✅ All round-48 regression guards hold!");
}

main().catch((e) => { console.error(e); process.exit(1); });

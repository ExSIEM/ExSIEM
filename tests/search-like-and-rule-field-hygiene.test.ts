/**
 * Two query-construction hygiene defects the SQL review found (no injection —
 * every value is a bound parameter — but wrong results and 500s):
 *
 * 1. Five ILIKE searches passed the user's term straight into `%term%`. LIKE
 *    metacharacters are interpreted: `?search=%` matches every row (a full scan
 *    on alerts.description), `_` fingerprints length, and a term ENDING in a
 *    backslash makes PostgreSQL raise "LIKE pattern must not end with escape
 *    character" — a 500 from a search box. `escapeLike` existed and was applied
 *    to /api/siem/logs, /ai-log-search and federated search only.
 *
 * 2. Two rule-field → column lookups were bare object indexes. A rule whose
 *    first condition field is "constructor" or "toString" hits Object.prototype:
 *    in the window-count clause `meta.col` is undefined and the clause renders
 *    `AND  ILIKE $1`, so the count query throws and the rule goes dark; in the
 *    backtest `sql.raw(Function)` is a syntax error swallowed into "No matches".
 *    The same file had already fixed groupByField with ownGet.
 *
 * Run: [DATABASE_URL=…] npx tsx tests/search-like-and-rule-field-hygiene.test.ts
 */
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { requireLiveDbConnection } from "./_require-live-db";

process.env.NODE_ENV ??= "test";
const DB_GIVEN = !!process.env.DATABASE_URL;
process.env.DATABASE_URL ??= "postgresql://gate:gate@127.0.0.1:1/gate_import_only";
process.env.SESSION_SECRET ??= "hygiene-gate-secret-0123456789abcdef0123456789abcdef";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

async function main() {
  console.log("\n=== rule fields that are Object.prototype keys ===");
  const rp = await import("../server/realtimePipeline");
  const chunksOf = (r: any) => (r?.queryChunks ?? []).length;
  for (const f of ["constructor", "toString", "hasOwnProperty", "__proto__"]) {
    const r: any = rp.firstConditionCountClause({ field: f, operator: "contains", value: "x" } as any, "t1");
    ok(chunksOf(r) === 0, `firstConditionCountClause(field="${f}") yields the EMPTY clause (count-all), not a broken "AND  ILIKE" fragment`);
  }
  ok(chunksOf(rp.firstConditionCountClause({ field: "message", operator: "contains", value: "x" } as any, "t1")) > 0, "…while a real column still yields a clause");
  const src = read("server/realtimePipeline.ts");
  ok(/const meta = ownGet\(COUNT_CLAUSE_COL, firstCond\.field\);/.test(src), "realtimePipeline: COUNT_CLAUSE_COL is read with ownGet");
  // The backtest moved out of routes.ts into server/ruleBacktest.ts and became
  // an in-process replay, so there is no field→column SQL map any more. It now
  // reads NO field of its own: matching is the engine's compiled closure
  // (server/ruleEvaluator.ts → compileRule), whose own-property discipline is
  // pinned above via COUNT_CLAUSE_COL/ownGet. The invariant is the same — a rule
  // field must never resolve through the prototype chain in a matcher the
  // engine does not run — so the backtest must keep no matcher at all.
  const backtest = read("server/ruleBacktest.ts");
  ok(/compileRuleBody\(/.test(backtest) && !/\[field\]/.test(backtest) && !/\(l as any\)\[field\]/.test(backtest),
    "ruleBacktest: no field read of its own — matching is delegated to the engine's compiled closure");

  console.log("\n=== every user-term ILIKE escapes %, _ and \\ ===");
  const st = await import("../server/storage");
  ok(st.escapeLike("100%_done\\") === "100\\%\\_done\\\\", "escapeLike escapes %, _ and backslash");
  // The alert list's search moved out of productionSiem.ts into
  // server/routes/alertListRoutes.ts (detection aggregation, 72ef5347); the raw-ILIKE
  // scan follows the code to both files.
  for (const f of ["server/routes/productionSiem.ts", "server/routes/alertListRoutes.ts"]) {
    const raw = read(f).match(/ilike\([^)]*`%\$\{(?!escapeLike)[^}]*\}%`\)/g) ?? [];
    ok(raw.length === 0, `${f.split("/").pop()} has no ilike(col, \`%\${raw}%\`) left${raw.length ? " — " + raw.join(" | ") : ""}`);
  }
  for (const [file, needle] of [
    ["server/routes/productionSiem.ts", "ilike(logIngestionSources.name, `%${escapeLike(String(search))}%`)"],
    ["server/routes/alertListRoutes.ts", "ilike(alerts.title, `%${escapeLike(String(search))}%`)"],
    // The rule list's search moved to server/correlationRuleList.ts (name,
    // description and technique ids share one escaped pattern).
    ["server/correlationRuleList.ts", "const like = `%${escapeLike(search)}%`;"],
    ["server/correlationRuleList.ts", "r.name ILIKE ${like} OR r.description ILIKE ${like}"],
    ["server/deceptionRoutes.ts", "ilike(deceptionEvents.sourceIp, `%${escapeLike(String(sourceIp))}%`)"],
    ["server/nlSearchExecutor.ts", "ilike(securityLogs.user, `%${escapeLike(String(it.user))}%`)"],
    ["server/nlSearchExecutor.ts", '"%" + escapeLike(String(it.freeText)) + "%"'],
    ["server/nlSearchExecutor.ts", "ilike(securityLogs.category, `%${escapeLike(String(it.category))}%`)"],
  ] as const) {
    ok(read(file).includes(needle), `${file}: ${needle.slice(0, 60)}…`);
  }
  const nl = read("server/nlSearchExecutor.ts");
  ok(!/`%\$\{it\.(user|source|category)\}%`/.test(nl) && !/"%" \+ it\.freeText \+ "%"/.test(nl), "nlSearchExecutor: no raw LLM-extracted term reaches a LIKE pattern");

  console.log("\n=== against a live database: the trailing-backslash term no longer errors ===");
  if (!DB_GIVEN) { console.log("  ⏭  DATABASE_URL not set — skipped"); }
  else {
    const pg = (await import("pg")).default;
    const c = new pg.Client({ connectionString: process.env.DATABASE_URL });
    try {
      await c.connect();
      // The unescaped term is put to a ONE-ROW INLINE RELATION, not to `alerts`.
      // PostgreSQL only evaluates a LIKE pattern when it has a row to compare,
      // so `... from alerts where title ilike '%\\'` raises nothing at all on an
      // empty table — it just returns 0. This assertion therefore passed only on
      // a database that happened to hold an alert, and FAILED in CI the first
      // time it ever ran (db-simulation, fresh schema, no alerts):
      //   "the unescaped term reproduces the PostgreSQL error (no error?)"
      // Measured both ways here: empty table → 0 rows, no error; one row → the
      // error, every time. The semantic being pinned is PostgreSQL's, not the
      // alerts table's, so it is pinned where it cannot be skipped.
      let rawErr = "";
      try {
        await c.query("select count(*) from (values ('x'::text)) as t(title) where t.title ilike $1", ["%\\"]);
      } catch (e: any) { rawErr = e.message; }
      ok(/must not end with escape character/.test(rawErr), `the unescaped term reproduces the PostgreSQL error (${rawErr || "no error?"})`);
      const r = await c.query("select count(*)::int as n from alerts where title ilike $1", ["%" + st.escapeLike("\\") + "%"]);
      ok(Number.isInteger(r.rows[0].n), "…and the escaped term runs (matches only titles containing a literal backslash)");
    } catch (e: any) { requireLiveDbConnection("the LIKE-escaping live probe", e); }
    finally { await c.end().catch(() => {}); }
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) process.exit(1);
  console.log("✅ search terms are LIKE-escaped everywhere and rule fields cannot hit Object.prototype.");
  process.exit(0);
}
main().catch((e) => { console.error(e); process.exit(1); });

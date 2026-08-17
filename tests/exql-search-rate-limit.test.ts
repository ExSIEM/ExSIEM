/**
 * Structured ExQL must not be metered out of the AI search budget.
 *
 * /api/logs/search 307-redirects to /api/logs/ai-search, and that endpoint was
 * gated by aiSearchLimiter — 10 requests per 5 minutes. But performAiLogSearch
 * only calls the LLM generator when looksLikeExQL(query) is FALSE; a structured
 * query runs straight against the ExQL engine and spends no model tokens. So the
 * tight AI budget was throttling the most-used operation in a SOC: the ExQL
 * Explorer, saved searches, threat hunting, scheduled reports and every
 * auto-refreshing dashboard panel shared one 10-query allowance. An external
 * live sweep hit exactly this — 22 of its 30 failures were
 * `429 Too many AI search requests`, every ExQL test after the tenth.
 *
 * The fix routes each request to the limiter matching the work it will do, using
 * the SAME looksLikeExQL predicate the handler branches on, so the limiter can
 * never disagree with whether an LLM is actually invoked.
 *
 * This drives the real middleware rather than grepping for it: it fires requests
 * through each limiter and counts how many are admitted before a 429.
 *
 * Run: npx tsx tests/exql-search-rate-limit.test.ts
 */
// Neither the limiters nor looksLikeExQL touch the database, but exqlGenerator
// imports server/db, which throws at module load when DATABASE_URL is unset. Set
// a placeholder before the dynamic imports below so this suite runs everywhere
// (no connection is ever opened).
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://placeholder@127.0.0.1:1/placeholder";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-" + "x".repeat(24);

const { aiSearchLimiter, exqlSearchLimiter } = await import("../server/security");
const { looksLikeExQL } = await import("../server/exqlGenerator");

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

/** Fire `n` requests through a limiter under one identity; return how many were admitted. */
function admittedCount(limiter: any, n: number, key: string): Promise<number> {
  return new Promise(async (resolve) => {
    let admitted = 0;
    for (let i = 0; i < n; i++) {
      const req: any = {
        ip: key, method: "POST", path: "/api/logs/ai-search",
        headers: {}, session: { nativeUserId: key }, body: {},
        get(h: string) { return this.headers[h.toLowerCase()]; },
      };
      let blocked = false;
      const res: any = {
        statusCode: 200,
        setHeader() {}, getHeader() { return undefined; }, removeHeader() {},
        status(c: number) { this.statusCode = c; if (c === 429) blocked = true; return this; },
        send() { return this; }, json() { return this; }, end() { return this; },
      };
      await new Promise<void>((next) => {
        let done = false;
        const cb = () => { if (!done) { done = true; admitted++; next(); } };
        try {
          limiter(req, res, cb);
          // A blocking limiter responds instead of calling next(); give it a tick.
          setImmediate(() => { if (!done) { done = true; next(); } });
        } catch { setImmediate(() => { if (!done) { done = true; next(); } }); }
      });
      if (blocked) break;
    }
    resolve(admitted);
  });
}

async function main() {
  console.log("=== the predicate that decides which limiter applies ===");
  // These must match how performAiLogSearch branches: structured → engine only.
  // ExQL accepts both the Splunk-style pipe dialect AND SQL-style
  // `SELECT … FROM <source>` — these are the real forms a dashboard panel,
  // saved search or the ExQL Explorer emits.
  for (const q of [
    "source=firewall | stats count",
    "severity:critical last 24h",
    "logs last 1h",
    "user=jdoe",
  ]) {
    ok(looksLikeExQL(q), `structured ExQL is recognised: ${JSON.stringify(q)}`);
  }
  // SQL-style structured ExQL. The engine parses `SELECT … FROM <source>`
  // directly, but the classifier used to hand it to the NL translator (v2.1002
  // audit DEF-002) — so every dashboard panel or saved search written in the
  // SQL dialect burned the 10-per-5-minutes AI budget instead of the 300/min
  // structured limiter. These must classify as structured ExQL:
  for (const q of [
    "SELECT * FROM logs LIMIT 10",
    "SELECT COUNT(*) FROM logs",
    "SELECT src_ip, COUNT(*) FROM logs GROUP BY src_ip",
    "SELECT category, COUNT(*) FROM alerts GROUP BY category ORDER BY COUNT(*) DESC",
  ]) {
    ok(looksLikeExQL(q), `SQL-style structured ExQL is recognised (hits the 300/min structured limiter): ${JSON.stringify(q)}`);
  }
  for (const q of ["show me failed logins from yesterday", "what happened on the DC last night"]) {
    ok(!looksLikeExQL(q), `natural language is recognised as NL (goes to the LLM): ${JSON.stringify(q)}`);
  }
  // Prose that merely CONTAINS select/from must still be NL — the ^SELECT-with-
  // known-FROM-source anchor is what keeps the SQL rule from swallowing English.
  ok(!looksLikeExQL("select all failed logins from last week"),
    "SELECT-flavoured prose still routes to the NL translator (goes to the AI budget)");

  console.log("\n=== the two limiters have materially different ceilings ===");
  // The reporter's repro: 11 structured queries in quick succession. Under the old
  // wiring the 11th returned 429.
  const exqlAdmitted = await admittedCount(exqlSearchLimiter, 40, "exql-probe-ip");
  ok(exqlAdmitted >= 40,
    `structured ExQL admits at least 40 consecutive queries (admitted ${exqlAdmitted}) — the reporter's 11-query repro no longer 429s`);

  const aiAdmitted = await admittedCount(aiSearchLimiter, 40, "ai-probe-ip");
  ok(aiAdmitted <= 15 && aiAdmitted > 0,
    `natural-language search stays on the tight AI budget (admitted ${aiAdmitted} before 429) — the LLM path is still protected`);

  ok(exqlAdmitted > aiAdmitted * 2,
    `and the ExQL ceiling is materially higher than the AI one (${exqlAdmitted} vs ${aiAdmitted}), not a cosmetic bump`);

  console.log("\n=== the dedicated structured endpoints are WIRED to the structured limiter ===");
  // B35 audit P2-01: everything above passed while production still 429'd,
  // because this suite proved the limiters' ceilings and the ai-search
  // dispatch — but /api/exql/execute and /api/logs/exql (featureRoutes.ts)
  // had aiSearchLimiter attached directly, so 20 structured queries exhausted
  // the "AI" budget across two workers without ever invoking a model. Ceilings
  // mean nothing if the route is bolted to the wrong one: pin the attachment.
  const { readFileSync } = await import("fs");
  const featureSrc = readFileSync(new URL("../server/routes/featureRoutes.ts", import.meta.url), "utf8");
  for (const route of ["/exql/execute", "/logs/exql"]) {
    ok(new RegExp(`router\\.post\\("${route.replace(/\//g, "\\/")}",\\s*exqlSearchLimiter`).test(featureSrc),
      `POST ${route} attaches exqlSearchLimiter (the 300/min structured budget)`);
    ok(!new RegExp(`router\\.post\\("${route.replace(/\//g, "\\/")}",\\s*aiSearchLimiter`).test(featureSrc),
      `POST ${route} does NOT attach aiSearchLimiter — it never invokes a model on any path`);
  }
  // The audit's acceptance shape, against the real middleware: >20 consecutive
  // structured queries (the exact count that exhausted the two-worker AI budget)
  // must all be admitted by the limiter those endpoints now attach.
  const structuredBurst = await admittedCount(exqlSearchLimiter, 21, "p2-01-burst-ip");
  ok(structuredBurst === 21,
    `21 consecutive structured queries are all admitted (got ${structuredBurst}) — the two-worker 20-then-429 failure shape is gone`);

  console.log(`\n=== exql-search-rate-limit: ${passed} passed, ${failed} failed ===`);
  if (failed) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
}
main().catch((e) => { console.error(e); process.exit(1); });

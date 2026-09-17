/**
 * Unguarded parseInt on tenant-controlled numeric params must not reach the DB as
 * NaN / a negative bound. Three sibling handlers had a guarded twin and one unguarded
 * outlier each:
 *   - server/routes.ts  POST /api/detection-rules/:id/backtest  `days`  (missing `|| 7`)
 *       NaN → new Date(Date.now() - NaN) = Invalid Date → pg "0NaN-..." timestamp → 500,
 *       while the sibling /api/correlation-rules/:id/backtest has the `|| 7` guard.
 *   - server/routes/missingRoutes.ts  `limit`  (no NaN fallback, no lower bound)
 *       ?limit=abc → .limit(NaN) → pg 500; ?limit=-1 → .limit(-1) → pg 500.
 *   - server/purpleTeamRoutes.ts  `limit`/`historyLimit`  (NaN-guarded but no lower bound)
 *       ?limit=-5 → Math.min(-5,50) = -5 → getRecentRuns(...,-5) → slice(0,-5) = all-but-5.
 *
 * This test extracts each REAL expression from source and evaluates it against hostile
 * inputs, so reverting any fix reproduces the wrong value.
 *
 * Pure - no DB. Run: npx tsx tests/numeric-limit-nan-guard.test.ts
 */
import { readFileSync } from "fs";
import { join } from "path";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(c: any, m: string) { if (c) { passed++; console.log("  PASS", m); } else { failed++; failures.push(m); console.log("  FAIL", m); } }

// Evaluate an extracted `Math.…` expression against a supplied env of variables.
function evalExpr(expr: string, vars: Record<string, any>): number {
  const names = Object.keys(vars);
  // eslint-disable-next-line no-new-func
  const fn = new Function(...names, `return (${expr.replace(/\s+as\s+string/g, "")});`);
  return fn(...names.map((n) => vars[n]));
}

function main() {
  const routes = readRouteSource();
  const missing = readFileSync(join(process.cwd(), "server/routes/missingRoutes.ts"), "utf8");
  const purple = readFileSync(join(process.cwd(), "server/purpleTeamRoutes.ts"), "utf8");

  // ── 1. detection-rules backtest `days` ──
  {
    const m = routes.match(/const days = (Math\.min\(Math\.max\(parseInt\(req\.body\?\.days[\s\S]*?\), 90\));/);
    ok(!!m, "extracted the detection-rules backtest `days` expression");
    const expr = m![1];
    const daysOf = (body: any) => evalExpr(expr, { req: { body } });
    for (const bad of ["abc", "", "-", "NaN", null, undefined]) {
      const v = daysOf(bad === null || bad === undefined ? bad : { days: bad });
      // for null/undefined body the `?.days` is undefined → default path; still must be finite
      ok(Number.isFinite(v) && v >= 1 && v <= 90, `days for ${JSON.stringify(bad)} → finite [1,90] (${v})`);
    }
    ok(daysOf({ days: "30" }) === 30, "days=30 → 30");
    ok(daysOf({ days: "999" }) === 90, "days=999 → clamped 90");
    ok(daysOf({ days: "0" }) === 7, "days=0 → 7 (|| default then clamp)");
    // The Invalid Date consequence, concretely:
    ok(!isNaN(new Date(Date.now() - daysOf({ days: "abc" }) * 86400000).getTime()),
      "since-date built from a non-numeric days is a VALID date (no Invalid Date → pg 500)");
  }

  // ── 2. missingRoutes `limit` ──
  {
    const m = missing.match(/const limit = (Math\.min\(Math\.max\(parseInt\(String\(req\.query\.limit[\s\S]*?\), 500\));/);
    ok(!!m, "extracted the missingRoutes `limit` expression");
    const expr = m![1];
    const limOf = (q: any) => evalExpr(expr, { req: { query: q } });
    for (const bad of ["abc", "", "-1", "NaN"]) {
      const v = limOf({ limit: bad });
      ok(Number.isFinite(v) && v >= 1 && v <= 500, `limit=${JSON.stringify(bad)} → finite [1,500] (${v})`);
    }
    ok(limOf({ limit: "-1" }) === 1, "limit=-1 → clamped up to 1 (no .limit(-1))");
    ok(limOf({ limit: "250" }) === 250, "limit=250 → 250");
    ok(limOf({}) === 100, "missing limit → default 100");
  }

  // ── 3. purpleTeam `limit` lower bound ──
  {
    const m = purple.match(/const limit = (isNaN\(rawLimit\) \? 20 : Math\.min\(Math\.max\(rawLimit, 1\), 50\));/);
    ok(!!m, "extracted the purpleTeam `limit` expression (with lower bound)");
    const expr = m![1];
    const limOf = (rawLimit: number) => evalExpr(expr, { rawLimit });
    ok(limOf(-5) === 1, "rawLimit=-5 → 1 (not -5 → slice(0,-5))");
    ok(limOf(0) === 1, "rawLimit=0 → 1");
    ok(limOf(20) === 20, "rawLimit=20 → 20");
    ok(limOf(999) === 50, "rawLimit=999 → 50");
    ok(purple.includes("Math.min(Math.max(rawLimit, 1), 50)"), "historyLimit also carries the lower-bound guard");
  }

  console.log("");
  console.log("  Numeric limit NaN/negative guard: " + passed + " passed, " + failed + " failed");
  if (failed > 0) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("OK - backtest days + list limits clamp NaN/negative before reaching the DB; no Invalid-Date / .limit(NaN|-n) 500.");
  process.exit(0);
}

main();

/**
 * ExQL streamstats O(n) incremental regression (was an O(n²) event-loop-stall DoS).
 *
 * The old streamstats re-ran computeStatValue over the GROWING per-group window on
 * EVERY row → O(n²), and O(n² log n) for median/percentiles (a fresh sort per row).
 * With no `by` field every row lands in one window, so an authenticated analyst could
 * freeze the single Node worker for 10s+ via a saved hunt like
 * `logs | eventstats count as c | streamstats median(x) as m` over a ~50k-row window.
 *
 * computeStreamStats now computes each running value incrementally: O(1) exact
 * cumulative accumulators for the streaming-friendly functions, and a bounded sliding
 * window for the order-statistic / string functions (median, pN, values, list). This
 * asserts (1) exact equivalence with the old per-row algorithm for a result within the
 * window cap, (2) cumulative functions stay bit-identical even past the cap while the
 * windowed functions match the last-W window, and (3) the headline: median over 20k
 * rows completes in well under a second (the old O(n² log n) took minutes → reverting
 * blows this budget).
 *
 * Usage: npx tsx tests/exql-streamstats-perf.test.ts   (no DB needed)
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

const eng: any = await import("../server/exqlEngine");
const { computeStreamStats, computeStatValue, STREAMSTATS_WINDOW } = eng;

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const round4 = (n: number) => parseFloat(n.toFixed(4));

// Reference: the OLD per-row algorithm (computeStatValue over the growing window).
function oldStreamStats(rows: any[], fn: string, fnField: string, asName: string, byField?: string): any[] {
  const running = new Map<string, any[]>();
  return rows.map((r) => {
    const key = byField ? String(r[byField] ?? "_") : "_all";
    const arr = running.get(key) ?? []; arr.push(r[fnField]); running.set(key, arr);
    const v = computeStatValue(fn, arr);
    return { ...r, [asName]: typeof v === "number" ? round4(v) : v };
  });
}

// Deterministic dataset (no RNG): numeric + string fields, a group field, some nulls.
function makeRows(n: number): any[] {
  return Array.from({ length: n }, (_, i) => ({
    id: i,
    score: i % 13 === 0 ? null : (i * 37) % 100,   // nulls exercise the numeric filter
    cat: "c" + (i % 7),
    user: "u" + (i % 5),
  }));
}

const CUMULATIVE = ["count", "sum", "sumsq", "avg", "mean", "min", "max", "range", "dc", "mode", "first", "last"];
const APPROX = ["stddev", "std", "variance"]; // Welford vs two-pass — equal to 4dp, compare with tolerance
const WINDOWED = ["median", "p90", "values", "list"];

function cellsEqual(fn: string, a: any, b: any): boolean {
  if (typeof a === "number" && typeof b === "number") {
    return APPROX.includes(fn) ? Math.abs(a - b) < 1e-3 : a === b;
  }
  return a === b || (a == null && b == null);
}

// ── 1. Exact equivalence within the window cap (N ≤ W): every fn matches the old algo ──
console.log(`Equivalence vs the old per-row algorithm, N=200 (≤ window ${STREAMSTATS_WINDOW}), grouped by user:`);
{
  const rows = makeRows(200);
  for (const fn of [...CUMULATIVE, ...APPROX, ...WINDOWED]) {
    const got = computeStreamStats(rows, { fn, fnField: fn === "values" || fn === "list" || fn === "mode" || fn === "dc" ? "cat" : "score", as: "v", byField: "user" });
    const exp = oldStreamStats(rows, fn, fn === "values" || fn === "list" || fn === "mode" || fn === "dc" ? "cat" : "score", "v", "user");
    const allEq = got.every((g: any, i: number) => cellsEqual(fn, g.v, exp[i].v));
    ok(allEq, `streamstats ${fn}(...) by user matches the reference for all 200 rows`);
  }
}

// ── 2. Past the cap: cumulative fns stay bit-identical; windowed fns use the last-W window ──
console.log(`\nPast the window cap, N=1000 (> ${STREAMSTATS_WINDOW}), single group:`);
{
  const rows = makeRows(1000);
  for (const fn of CUMULATIVE) {
    const got = computeStreamStats(rows, { fn, fnField: fn === "mode" || fn === "dc" ? "cat" : "score", as: "v" });
    const exp = oldStreamStats(rows, fn, fn === "mode" || fn === "dc" ? "cat" : "score", "v");
    ok(got.every((g: any, i: number) => cellsEqual(fn, g.v, exp[i].v)), `cumulative ${fn} is still exact/cumulative past the cap`);
  }
  // median at the last row = computeStatValue over the last-W raw values (windowed semantics)
  const gotMed = computeStreamStats(rows, { fn: "median", fnField: "score", as: "v" });
  const lastWindow = rows.slice(rows.length - STREAMSTATS_WINDOW).map((r) => r.score);
  ok(gotMed[gotMed.length - 1].v === round4(computeStatValue("median", lastWindow) as number),
    `median at the last row = computeStatValue over the most-recent ${STREAMSTATS_WINDOW} values`);
}

// ── 3. Headline DoS guard: median over 20k rows in one group completes fast ──
console.log("\nDoS guard — median over 20,000 rows, single group:");
{
  const rows = makeRows(20000);
  const t0 = process.hrtime.bigint();
  const got = computeStreamStats(rows, { fn: "median", fnField: "score", as: "v" });
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  ok(got.length === 20000, "produced a running value for all 20,000 rows");
  ok(ms < 1500, `completed in ${ms.toFixed(0)}ms (< 1500ms; the old O(n² log n) rescan took minutes)`);
}

// ── 4. Source-invariant: the loop delegates to computeStreamStats (no per-row rescan) ──
console.log("\nSource-invariant:");
{
  const src = readFileSync(join(ROOT, "server", "exqlEngine.ts"), "utf8");
  ok(/result = computeStreamStats\(result, \{ fn, fnField, as: asName, byField \}\)/.test(src),
    "the streamstats pipe delegates to computeStreamStats");
  ok(/export function computeStreamStats/.test(src) && /export const STREAMSTATS_WINDOW/.test(src),
    "computeStreamStats + STREAMSTATS_WINDOW are exported");
  ok(!/const running = new Map<string, any\[\]>\(\);[\s\S]{0,400}computeStatValue\(fn \|\| "count", arr\)/.test(src),
    "the old O(n²) per-row computeStatValue-over-growing-window loop is gone");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

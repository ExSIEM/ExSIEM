/** ExSIEM — release regression test. */
/**
 * One slow answer from the API is recorded; it does not open an offense.
 *
 * Found while walking every page of a freshly restarted server: the first load
 * of Log Management took over five seconds on cold caches, and a moment later
 * the offense queue had a CRITICAL "System Performance: Very slow API response:
 * GET /api/logs/management" sitting above the brute-force attempts. Every
 * answer over the threshold was raised as critical, critical performance alerts
 * are persisted to the alert table, and a critical alert opens an offense.
 *
 *   npx tsx tests/one-slow-page-is-not-an-incident.test.ts
 */
import { readFileSync } from "node:fs";
import { PerformanceMonitor } from "../server/middleware/performance-monitoring";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };
const t0 = 1_800_000_000_000;
const min = 60_000;

console.log("\n1. a single slow answer is a note");
{
  const s = PerformanceMonitor.verySlowSeverity("GET /api/one", t0);
  ok(s === "medium", `the first is medium  [${s}]`);
  ok(PerformanceMonitor.verySlowSeverity("GET /api/one", t0 + 10_000) === "medium", "the second too");
}

console.log("\n2. a pattern is an alert, said once");
{
  PerformanceMonitor.verySlowSeverity("GET /api/two", t0);
  PerformanceMonitor.verySlowSeverity("GET /api/two", t0 + 20_000);
  const third = PerformanceMonitor.verySlowSeverity("GET /api/two", t0 + 40_000);
  ok(third === "high", `the third inside five minutes is high  [${third}]`);
  ok(PerformanceMonitor.verySlowSeverity("GET /api/two", t0 + 60_000) === null, "the fourth says nothing more");
  ok(PerformanceMonitor.verySlowSeverity("GET /api/two", t0 + 90_000) === null, "…nor the fifth");
  ok(PerformanceMonitor.verySlowSeverity("GET /api/two", t0 + 40_000 + 5 * min + 1) !== null, "once the window has passed it may speak again");
}

console.log("\n3. endpoints are counted apart, and old answers expire");
{
  PerformanceMonitor.verySlowSeverity("GET /api/three", t0);
  PerformanceMonitor.verySlowSeverity("GET /api/three", t0 + 1000);
  ok(PerformanceMonitor.verySlowSeverity("GET /api/four", t0 + 2000) === "medium", "another endpoint starts its own count");
  ok(PerformanceMonitor.verySlowSeverity("GET /api/three", t0 + 6 * min) === "medium", "two slow answers six minutes ago do not make a third one a pattern");
}

console.log("\n4. nothing raises a very slow answer as critical any more");
{
  const src = readFileSync("server/middleware/performance-monitoring.ts", "utf8");
  const fn = src.slice(src.indexOf("private static checkPerformanceAlerts"), src.indexOf("private static checkSystemAlerts"));
  ok(/const severity = this\.verySlowSeverity\(/.test(fn) && /if \(!severity\) return;/.test(fn), "the request path asks how serious it is");
  ok(!/severity: 'critical'/.test(fn), "…and no longer answers `critical` itself");
  ok(/if \(alert\.severity !== 'critical' && alert\.severity !== 'high'\) return;/.test(src), "only high and critical performance alerts are written to the alert table");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} one-slow-page-is-not-an-incident: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);

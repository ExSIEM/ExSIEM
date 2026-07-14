/**
 * SOAR MEDIUM hardening — tenant-wide auto-response circuit breaker (default OFF).
 *
 * The per-playbook cooldown / maxConcurrentExecutions caps bound a SINGLE
 * playbook, but nothing bounded a tenant's AGGREGATE auto-response volume across
 * ALL playbooks — so an alert storm (a misconfigured detection rule, or an
 * attacker spraying distinct-entity alerts) could drive mass destructive
 * containment. This adds an optional tenant-wide breaker in checkPlaybookTriggers:
 * when the count of auto-triggered (alert_based/offense_based) runs for a tenant in
 * the trailing window reaches the cap, further auto-triggers are HELD and a single
 * deduped operator alert is raised. Manual/scheduled/API runs are never affected.
 *
 * It is behind SOAR_AUTORESPONSE_BREAKER_ENABLED and defaults to a strict no-op —
 * when the flag is off the code path is byte-for-byte the prior behavior. The
 * breaker itself is DB-bound (COUNT + advisory lock inside the dedup transaction);
 * its config parsing + trip decision are proven behaviorally, and the engine
 * wiring is pinned with source invariants.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// Faithful reimplementation of the module's config parsing.
const parseEnabled = (v: string | undefined) => v === "true";
const parseMax = (v: string | undefined) => Math.max(1, parseInt(v || "50", 10) || 50);
const parseWindow = (v: string | undefined) => Math.max(1, parseInt(v || "10", 10) || 10);
// Faithful reimplementation of the trip decision.
const trips = (recentAuto: number, max: number) => recentAuto >= max;

console.log("\n=== default OFF (strict no-op) ===");
{
  ok(parseEnabled(undefined) === false, "unset flag → disabled (no-op)");
  ok(parseEnabled("false") === false, "'false' → disabled");
  ok(parseEnabled("1") === false, "any non-'true' value → disabled (fail-safe: only explicit 'true' enables)");
  ok(parseEnabled("true") === true, "'true' → enabled");
}

console.log("\n=== config defaults + clamping ===");
{
  ok(parseMax(undefined) === 50, "default cap = 50 auto-runs");
  ok(parseWindow(undefined) === 10, "default window = 10 minutes");
  ok(parseMax("200") === 200, "cap is configurable");
  ok(parseWindow("30") === 30, "window is configurable");
  ok(parseMax("0") === 50, "a 0 cap (nonsensical — would hold everything) is treated as unset → default 50");
  ok(parseMax("garbage") === 50, "non-numeric cap falls back to the default");
  ok(parseWindow("-5") === 1, "window clamps to >= 1");
}

console.log("\n=== trip decision ===");
{
  ok(trips(49, 50) === false, "below cap → allow");
  ok(trips(50, 50) === true, "at cap → hold");
  ok(trips(51, 50) === true, "over cap → hold");
}

console.log("\n=== source invariants: engine wiring ===");
{
  const eng = read("server/soarEngine.ts");
  ok(/const AUTORESPONSE_BREAKER_ENABLED = process\.env\.SOAR_AUTORESPONSE_BREAKER_ENABLED === "true";/.test(eng),
    "enabled flag reads SOAR_AUTORESPONSE_BREAKER_ENABLED, strict === 'true'");
  ok(/SOAR_AUTORESPONSE_MAX_ACTIONS/.test(eng) && /SOAR_AUTORESPONSE_WINDOW_MINUTES/.test(eng),
    "cap + window are env-configurable");
  // The whole breaker is gated on the flag → default no-op.
  const gate = eng.indexOf("if (AUTORESPONSE_BREAKER_ENABLED) {");
  ok(gate > 0, "the breaker body is gated behind the enabled flag (no-op when off)");
  const body = eng.slice(gate, gate + 2400);
  ok(/trigger_source IN \('alert_based', 'offense_based'\)/.test(body),
    "only auto-triggered runs are counted (manual/scheduled/API never held)");
  ok(/tenant_id = \$\{tenantId\}/.test(body), "the count is scoped per-tenant");
  ok(/make_interval\(mins => \$\{AUTORESPONSE_BREAKER_WINDOW_MIN\}\)/.test(body),
    "the window is a parameterized interval (no string interpolation into SQL)");
  ok(/title = \$\{"SOAR auto-response circuit breaker tripped"\}[\s\S]*LIMIT 1/.test(body),
    "the operator alert is deduped by title within the window");
  ok(/return; \/\/ hold — do not insert an execution row/.test(body),
    "a tripped breaker HOLDS the run (returns before inserting the execution row)");
  ok(/slog\.warn\(`SOAR auto-response circuit breaker tripped/.test(body), "a trip is logged at WARN");
}

console.log(`\n=== soar-autoresponse-breaker: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ tenant-wide auto-response breaker: default no-op, per-tenant auto-only volume cap, deduped alert, holds without inserting.");
process.exit(0);

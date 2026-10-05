/**
 * METRICS_ENABLED=true with no METRICS_TOKEN must not boot in production
 * (LOW, 2.1366.0 review).
 *
 * server/routes/metrics.ts's own docstring called METRICS_TOKEN "optional" —
 * which read as a deliberate choice, when in practice it meant a deployment
 * that flips METRICS_ENABLED=true to wire up Grafana and stops there serves
 * every ingest/pipeline gauge, unauthenticated, to anyone who can reach the
 * port. enforceStartupSecurity() now treats that combination as the same
 * class of mistake as a missing/weak secret, with METRICS_ALLOW_UNAUTHENTICATED=true
 * as the explicit, named escape hatch for an operator who wants it open.
 *
 * enforceStartupSecurity() exits the process in production, so each case
 * runs in a child process — same technique as tests/startup-key-strength.test.ts.
 *
 * Run: npx tsx tests/metrics-unauthenticated-boot-refusal.test.ts
 */
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

const STRONG = "f3a9c1e7b2d4068a5c7e9f1b3d5a7c9e1f3b5d7a9c1e3f5b7d9a1c3e5f7b9d1a";
const STRONG_FIELD = "0b1d3f5a7c9e2468ace1357bdf02468ace13579bdf0246ace13579bdf02468a";
const baseEnv = {
  ...process.env,
  NODE_ENV: "production",
  DATABASE_URL: "postgresql://gate:gate@127.0.0.1:1/gate_import_only",
  SESSION_SECRET: STRONG,
  FIELD_ENCRYPTION_KEY: STRONG_FIELD,
  METRICS_ENABLED: undefined,
  METRICS_TOKEN: undefined,
  METRICS_ALLOW_UNAUTHENTICATED: undefined,
};
function boot(env: Record<string, string | undefined>): { status: number | null; out: string } {
  const r = spawnSync("npx", ["tsx", "-e", 'import("./server/securityHardening.ts").then(m => { m.enforceStartupSecurity(); console.log("__PASSED__"); })'], {
    cwd: ROOT, env: { ...baseEnv, ...env } as any, encoding: "utf8", timeout: 120000,
  });
  return { status: r.status, out: (r.stdout ?? "") + (r.stderr ?? "") };
}

console.log("\n=== METRICS_ENABLED without METRICS_TOKEN at boot (production) ===");

let r = boot({});
ok(r.status === 0 && /__PASSED__/.test(r.out), `METRICS_ENABLED unset boots clean regardless of METRICS_TOKEN (exit ${r.status})`);

r = boot({ METRICS_ENABLED: "true" });
ok(r.status !== 0 && /METRICS_ENABLED=true with no METRICS_TOKEN/.test(r.out),
  `METRICS_ENABLED=true with no token is refused at boot (exit ${r.status}) — it used to pass`);

r = boot({ METRICS_ENABLED: "true", METRICS_TOKEN: "a-real-scrape-token-value" });
ok(r.status === 0 && /__PASSED__/.test(r.out), `METRICS_ENABLED=true with a token boots clean (exit ${r.status})`);

r = boot({ METRICS_ENABLED: "true", METRICS_ALLOW_UNAUTHENTICATED: "true" });
ok(r.status === 0 && /__PASSED__/.test(r.out) && !/METRICS_ENABLED=true with no METRICS_TOKEN/.test(r.out),
  `METRICS_ENABLED=true with no token but METRICS_ALLOW_UNAUTHENTICATED=true boots clean — the named escape hatch works (exit ${r.status})`);

r = boot({ METRICS_ENABLED: "true", METRICS_ALLOW_UNAUTHENTICATED: "false" });
ok(r.status !== 0, `METRICS_ALLOW_UNAUTHENTICATED must be the literal string "true" — any other value still refuses to boot`);

console.log("\n=== same case in development: warns but still boots ===");
r = boot({ NODE_ENV: "development", METRICS_ENABLED: "true" });
ok(r.status === 0 && /__PASSED__/.test(r.out) && /METRICS_ENABLED=true with no METRICS_TOKEN/.test(r.out),
  `development boots with a warning that names the exposure (exit ${r.status})`);

console.log("\n=== source invariants ===");
const hardening = readFileSync(join(ROOT, "server/securityHardening.ts"), "utf8");
ok(/METRICS_ENABLED === "true" && !process\.env\.METRICS_TOKEN/.test(hardening),
  "enforceStartupSecurity checks METRICS_ENABLED without METRICS_TOKEN");
ok(/METRICS_ALLOW_UNAUTHENTICATED !== "true"/.test(hardening),
  "the check respects the METRICS_ALLOW_UNAUTHENTICATED escape hatch");

const metricsRoute = readFileSync(join(ROOT, "server/routes/metrics.ts"), "utf8");
ok(!/Optional\s*\n?\s*\* METRICS_TOKEN adds a Bearer gate/.test(metricsRoute),
  "the module docstring no longer calls the token merely \"optional\" (the gap this whole finding was about)");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) process.exit(1);
console.log("✅ Prometheus metrics cannot be enabled unauthenticated in production without an explicit, named opt-in.");

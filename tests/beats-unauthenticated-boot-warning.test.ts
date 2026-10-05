/**
 * An open Beats listener is named at boot.
 *
 * server/beatsReceiver.ts listens on 0.0.0.0:5044 by default (BEATS_ENABLED
 * is on unless set to "false") and, with none of BEATS_SHARED_TOKEN,
 * BEATS_TLS_CLIENT_CA or BEATS_REQUIRE_SOURCE_MATCH configured, accepts
 * events from any sender that can reach the port. That is a documented
 * posture — docs/CONFIGURATION.md says "bind it to a trusted network" — and
 * the one UDP syslog has by protocol design, so enforceStartupSecurity()
 * WARNS rather than refuses (a refusal would break every default install).
 * Before this the only mention was `token=optional` inside the listener's
 * own start line, and server/index.ts's comment claimed the listener was
 * off unless configured, which it never was.
 *
 * enforceStartupSecurity() exits the process on a real issue in production,
 * so each case runs in a child process — same technique as
 * tests/metrics-unauthenticated-boot-refusal.test.ts.
 *
 * Run: npx tsx tests/beats-unauthenticated-boot-warning.test.ts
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
  BEATS_ENABLED: undefined, BEATS_SHARED_TOKEN: undefined, BEATS_REQUIRE_TOKEN: undefined,
  BEATS_TLS_CLIENT_CA: undefined, BEATS_REQUIRE_SOURCE_MATCH: undefined, BEATS_BIND: undefined, BEATS_PORT: undefined,
};
function boot(env: Record<string, string | undefined>): { status: number | null; out: string } {
  const r = spawnSync("npx", ["tsx", "-e", 'import("./server/securityHardening.ts").then(m => { m.enforceStartupSecurity(); console.log("__PASSED__"); })'], {
    cwd: ROOT, env: { ...baseEnv, ...env } as any, encoding: "utf8", timeout: 120000,
  });
  return { status: r.status, out: (r.stdout ?? "") + (r.stderr ?? "") };
}
const WARN = /SECURITY: the Beats \(Lumberjack\) listener on \S+ accepts events from ANY sender/;

console.log("\n=== the default install is told its Beats listener is open ===");
let r = boot({});
ok(r.status === 0 && /__PASSED__/.test(r.out), `the default configuration still boots (exit ${r.status}) — this is a warning, not a refusal`);
ok(WARN.test(r.out), "…and the boot log names the open listener");
ok(/0\.0\.0\.0:5044/.test(r.out), "…with the address it binds by default");
ok(/BEATS_SHARED_TOKEN, BEATS_TLS_CLIENT_CA or BEATS_REQUIRE_SOURCE_MATCH/.test(r.out), "…and the three ways to close it");
r = boot({ BEATS_BIND: "10.0.0.5", BEATS_PORT: "5055" });
ok(/10\.0\.0\.5:5055/.test(r.out), "a configured bind address/port is the one named");

console.log("\n=== each way of closing it silences the warning ===");
for (const [label, env] of [
  ["BEATS_SHARED_TOKEN", { BEATS_SHARED_TOKEN: "a-shipper-token-value" }],
  ["BEATS_REQUIRE_TOKEN=1", { BEATS_REQUIRE_TOKEN: "1" }],
  ["BEATS_TLS_CLIENT_CA (mTLS)", { BEATS_TLS_CLIENT_CA: "/etc/exsiem/tls/beats-ca.pem" }],
  ["BEATS_REQUIRE_SOURCE_MATCH=1", { BEATS_REQUIRE_SOURCE_MATCH: "1" }],
  ["BEATS_ENABLED=false", { BEATS_ENABLED: "false" }],
] as const) {
  r = boot(env as Record<string, string>);
  ok(r.status === 0 && !WARN.test(r.out), `${label}: boots with no Beats warning (exit ${r.status})`);
}

console.log("\n=== both boot-time SECURITY warnings are visible in PRODUCTION ===");
{
  // In production the winston console transport passes only `error`, so a
  // log.warn reaches the JSON log file and nothing an operator tails. The
  // HTTPS warning had been invisible that way since it was written.
  r = boot({});
  ok(/SECURITY: running in production without HTTPS/.test(r.out), "no HTTPS configured: the warning reaches stdout/stderr under NODE_ENV=production");
  r = boot({ COOKIE_SECURE: "true" });
  ok(!/without HTTPS/.test(r.out), "COOKIE_SECURE=true (behind a TLS terminator) silences it");
  const hardening = readFileSync(join(ROOT, "server/securityHardening.ts"), "utf8");
  ok(/console\.warn\(`SECURITY: the Beats/.test(hardening) && /console\.warn\("SECURITY: running in production without HTTPS/.test(hardening),
    "both warnings are written with console.warn, not log.warn (which production's console transport drops)");
}

console.log("\n=== source invariants ===");
const index = readFileSync(join(ROOT, "server/index.ts"), "utf8");
ok(!/Off unless BEATS_ENABLED/.test(index), "server/index.ts no longer claims the listener is off unless configured");
ok(/ON by default \(BEATS_ENABLED=false turns it off\)/.test(index), "…it says what is true: on by default");
const beats = readFileSync(join(ROOT, "server/beatsReceiver.ts"), "utf8");
ok(/const BEATS_ENABLED = process\.env\.BEATS_ENABLED !== "false";/.test(beats), "the receiver's default really is on (the fact the warning exists for)");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) process.exit(1);
console.log("✅ an open Beats listener is named at boot, with the three ways to close it.");

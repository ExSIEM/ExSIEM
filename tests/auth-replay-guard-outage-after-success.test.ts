/**
 * A one-time artifact the shared store accepted is still refused by the
 * single-worker fallback after the store fails.
 *
 * L-01 made the replay guard fail closed: when auth_replay_guard is
 * unreachable, only a process that is provably alone (one worker, standalone,
 * no declared fleet) may fall back to its in-memory map, on the argument that
 * the map is then "the complete record". It was not. The map was written only
 * on the fallback path, so everything the process had accepted THROUGH the
 * store was missing from it: a TOTP code, SAML assertion id or OIDC jti
 * claimed at t0 could be replayed at t0+10 s if the store failed in between —
 * the fallback found no entry and answered "first".
 *
 * The success path now records the claim locally as well. This gate is the
 * live claim, against a real database: claim through the store, take the
 * table away (an outage the guard cannot tell from any other), present the
 * same artifact, and expect a refusal. Nothing but a live store can exercise
 * the success path, which is why the static gate beside this one only pins
 * the source.
 *
 * Run: DATABASE_URL=… npx tsx tests/auth-replay-guard-outage-after-success.test.ts
 */
import { requireLiveDb } from "./_require-live-db";
if (!requireLiveDb("replay refusal across a store outage")) process.exit(0);
process.env.SESSION_SECRET ||= "test-session-secret-at-least-32-chars-long";
process.env.FIELD_ENCRYPTION_KEY ||= "0".repeat(64);
process.env.SYSLOG_ENABLED = "false";

import pg from "pg";
const { claimOnce, _setReplayGuardTopologyForTests, _resetLocalReplayState } = await import("../server/authReplayGuard");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const client = new pg.Client({ connectionString: process.env.DATABASE_URL });
await client.connect();
_setReplayGuardTopologyForTests({ workerCount: 1, mode: "standalone", declaredNodeCount: 1 });
_resetLocalReplayState();
const stem = `totp:outage-${process.pid}-${Date.now()}`;
const key = `${stem}:123456`;

console.log("\n=== the store accepts, then disappears ===");
ok((await claimOnce(key, 120_000)) === true, "the shared store accepts the first presentation");
const held = await client.query("SELECT 1 FROM auth_replay_guard WHERE key = $1", [key]);
ok(held.rowCount === 1, "…and holds the claim (it went through Postgres, not the fallback)");

await client.query("ALTER TABLE auth_replay_guard RENAME TO auth_replay_guard_outage");
try {
  ok((await claimOnce(key, 120_000)) === false,
    "the SAME artifact presented during the outage is refused — the fallback remembers what the store accepted");
  ok((await claimOnce(`${stem}-fresh:654321`, 120_000)) === true,
    "…while a fresh artifact is still accepted (the single-worker fallback is a guard, not a lockout)");
  ok((await claimOnce(`${stem}-fresh:654321`, 120_000)) === false, "…exactly once");
} finally {
  await client.query("ALTER TABLE auth_replay_guard_outage RENAME TO auth_replay_guard");
}

console.log("\n=== the store returns ===");
ok((await claimOnce(key, 120_000)) === false, "the artifact is still a replay against the restored store");
ok((await claimOnce(`${stem}-later:111111`, 120_000)) === true, "…and a new one goes through it again");

await client.query("DELETE FROM auth_replay_guard WHERE key LIKE $1", [`${stem}%`]);
await client.end();
_setReplayGuardTopologyForTests(null);

console.log(`\n${failed === 0 ? "✅" : "❌"} auth-replay-guard-outage-after-success: ${passed} passed, ${failed} failed`);
if (failed) console.log("FAILURES:\n - " + failures.join("\n - "));
process.exit(failed === 0 ? 0 : 1);

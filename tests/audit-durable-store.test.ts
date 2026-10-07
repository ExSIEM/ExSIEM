/**
 * Audit-log/retention audit #3 — the audit trail was bifurcated (file-only).
 *
 * auditLog() wrote ONLY to rotating winston files; the durable, queryable
 * security_audit_events DB table (what the admin audit UIs + compliance queries read)
 * was written only by createSecurityAuditEvent from localAuth/securityRoutes. So the
 * ~90 mutating auditLog() events — user/offense/ioc/dashboard/retention/config changes,
 * data exports, lockdowns, MFA/security incidents — produced NOTHING in the audit API:
 * an admin destroying evidence left no queryable trace.
 *
 * Fix: auditLog() now dual-writes the compliance-critical events (DURABLE_AUDIT_EVENTS)
 * to security_audit_events — best-effort, non-blocking, lazy-imported (no import cycle),
 * actor/tenant server-derived. Login/session events are excluded (localAuth writes them
 * directly — no double write); high-volume telemetry (ai_search_query, rate_limit) stays
 * winston-only.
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

const sec = read("server/security.ts");

// Extract the DURABLE_AUDIT_EVENTS set literal and parse its string members.
const setBody = (() => {
  const m = sec.match(/DURABLE_AUDIT_EVENTS: ReadonlySet<string> = new Set\(\[([\s\S]*?)\]\)/);
  return m ? m[1] : "";
})();
const durable = new Set(Array.from(setBody.matchAll(/'([a-z_]+)'/g)).map((m) => m[1]));

console.log("\n=== the durable set covers compliance-critical mutations ===");
{
  for (const e of [
    "user_deleted", "offense_deleted", "ioc_deleted", "alert_deleted",
    "config_changed", "configuration_change", "system_config_updated",
    "data_export", "data_modified", "system_lockdown", "mfa_configuration",
    "tenant_isolation_violation", "unauthorized_access", "audit_log_accessed",
    "retention_policy_created", "retention_policy_updated", "retention_policy_deleted",
    "dashboard_shared",
  ]) {
    ok(durable.has(e), `durable store captures '${e}'`);
  }
}

console.log("\n=== login/session events are EXCLUDED (localAuth writes them directly — no double write) ===");
{
  for (const e of ["login_success", "login_failure", "logout"]) {
    ok(!durable.has(e), `'${e}' is NOT dual-written by auditLog (avoids duplicate rows)`);
  }
}

console.log("\n=== high-volume telemetry stays winston-only (no table flood) ===");
{
  for (const e of ["ai_search_query", "rate_limit_exceeded"]) {
    ok(!durable.has(e), `'${e}' is NOT dual-written (avoids flooding security_audit_events)`);
  }
}

console.log("\n=== source invariants: dual-write is best-effort, non-blocking, server-derived ===");
{
  const i = sec.indexOf("if (DURABLE_AUDIT_EVENTS.has(event)) {");
  ok(i !== -1, "auditLog gates the dual-write on DURABLE_AUDIT_EVENTS");
  // Wide enough to reach the catch. The window was 1600 chars, which stopped
  // short of the error handler once the AUDIT-001 attribution fallbacks were
  // added above it — so the "a store failure is caught" assertion started
  // failing on code that does catch. A gate whose window silently excludes what
  // it checks is worse than no gate.
  const block = sec.slice(i, i + 3200);
  ok(/void \(async \(\) => \{/.test(block), "the DB write is fire-and-forget (non-blocking; a DB blip can't break the request)");
  ok(/const \{ storage \} = await import\("\.\/storage"\);/.test(block), "storage is lazy-imported (no security↔storage import cycle)");
  // The write stays detached from the response, but it is no longer invisible:
  // each one is registered synchronously, released in a finally, and awaitable.
  // The tracking wraps the whole detached write, so its release sits at the far
  // end of the block, beyond the window the catch assertion reads.
  const whole = sec.slice(i, i + 4600);
  ok(/_pendingDurableAuditWrites\.add\(trackedAuditWrite\);[\s\S]{0,200}void \(async \(\) => \{/.test(whole)
     && /\} finally \{\s*_pendingDurableAuditWrites\.delete\(trackedAuditWrite\);\s*releaseAuditWrite\(\);/.test(whole),
    "each durable write is registered before it starts and released in a finally, whatever its outcome");
  ok(/export async function awaitPendingAuditWrites\(\): Promise<void> \{\s*while \(_pendingDurableAuditWrites\.size > 0\) await Promise\.allSettled/.test(sec),
    "awaitPendingAuditWrites() drains until nothing is in flight, and never throws on a failed write");
  ok(/await storage\.createSecurityAuditEvent\(\{/.test(block), "it writes to the durable security_audit_events store");
  // Assert the SOURCE of the value, not one spelling of it. These read through
  // named locals since AUDIT-001; what matters is that both prefer the
  // session-derived userInfo and fall back only to a value the calling handler
  // derived server-side — never to anything off the request body.
  ok(/const durableUserId = userInfo\?\.id \?\?/.test(block) && /userId: durableUserId,/.test(block),
    "the actor id is taken from server-derived userInfo first");
  ok(/const durableTenantId = userInfo\?\.tenantId \?\?/.test(block) && /tenantId: durableTenantId,/.test(block),
    "…as is the tenant");
  ok(!/req\.body/.test(block) && !/request\.body/.test(block),
    "…and nothing in the dual-write reads the request body");
  ok(/catch \(err: any\) \{[\s\S]{0,160}durable audit-event write failed/.test(block),
    "a store failure is caught + logged (winston line already captured the event)");
}

console.log(`\n=== audit-durable-store: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ Compliance-critical audit events dual-write to the durable/queryable store; login not duplicated; telemetry not flooded.");
process.exit(0);

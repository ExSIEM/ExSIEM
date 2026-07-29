/**
 * API-key READ floor must confine /api/security-logs to read:logs.
 *
 * HIGH confused-deputy read: /api/security-logs, its aliases (/api/siem/security-logs,
 * /api/audit/get-siem-logs → rewritten to /api/security-logs), and
 * /api/dashboard-data/security-logs all return storage.getSecurityLogs() — the SAME
 * security_logs table that /api/logs serves. The read floor gates /api/logs under
 * read:logs, but these alternate routes to the identical raw log data were NOT in the
 * read:logs prefix list, so they fell through to the lenient default: a key scoped to
 * anything (e.g. ["read:alerts"]) was correctly denied /api/logs yet could read the
 * exact same logs via /api/security-logs. The read floor's own comment even claimed
 * /api/security-logs was "gated by read:logs" — it wasn't. This makes read:logs
 * bypassable for the very data it protects.
 *
 * Fix: add /api/security-logs (+ /api/siem/security-logs and
 * /api/dashboard-data/security-logs) to the read:logs data-tier rule.
 *
 * Usage: npx tsx tests/api-key-security-logs-read-floor.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "x".repeat(40);

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { keyAllowsReadToPath } = await import("../server/apiKeyService");

// The canonical path the read floor sees (the URL rewriter maps the siem/audit
// spellings onto /api/security-logs before route auth runs), plus the siem spelling
// and the dashboard-data variant that carry the same getSecurityLogs() payload.
const SECURITY_LOG_PATHS = [
  "/api/security-logs",
  "/api/security-logs/",
  "/api/siem/security-logs",
  "/api/dashboard-data/security-logs",
];

console.log("\n=== a key WITHOUT read:logs cannot read the security_logs table via any route ===");
for (const path of SECURITY_LOG_PATHS) {
  // read:alerts is a legitimate, unrelated read scope: it must NOT leak log data.
  ok(keyAllowsReadToPath(["read:alerts"], path) === false,
    `read:alerts key is DENIED ${path} (same data as /api/logs)`);
  // parity check: the same key is (already) denied the canonical /api/logs.
}
ok(keyAllowsReadToPath(["read:alerts"], "/api/logs") === false,
  "sanity: read:alerts is denied the canonical /api/logs too");

console.log("\n=== read:logs (or manage:search) grants the security-logs routes ===");
for (const path of SECURITY_LOG_PATHS) {
  ok(keyAllowsReadToPath(["read:logs"], path) === true,
    `read:logs key is ALLOWED ${path}`);
  ok(keyAllowsReadToPath(["manage:search"], path) === true,
    `manage:search key is ALLOWED ${path}`);
}

console.log("\n=== unrestricted / admin keys unaffected ===");
ok(keyAllowsReadToPath([], "/api/security-logs") === true, "empty scope = owner-bounded, allowed");
ok(keyAllowsReadToPath(null, "/api/security-logs") === true, "null scope = unrestricted, allowed");
ok(keyAllowsReadToPath(["admin"], "/api/security-logs") === true, "admin scope grants it");

console.log("\n=== boundary: the audit rule must NOT swallow /api/security-logs ===");
// /api/security-audit-logs is the AUDIT trail (read:audit / manage:config), distinct
// from /api/security-logs (raw log data). Both must be gated, by their OWN scopes.
ok(keyAllowsReadToPath(["read:logs"], "/api/security-audit-logs") === false,
  "read:logs does NOT grant the audit trail /api/security-audit-logs");
ok(keyAllowsReadToPath(["read:audit"], "/api/security-audit-logs") === true,
  "read:audit grants /api/security-audit-logs");
// And a security_logs read must NOT require read:audit (it's log data, not audit).
ok(keyAllowsReadToPath(["read:audit"], "/api/security-logs") === false,
  "read:audit alone does NOT grant /api/security-logs (it's log data, needs read:logs)");

console.log(`\n=== api-key-security-logs-read-floor: ${passed} passed, ${failed} failed ===`);
if (failed > 0) process.exit(1);

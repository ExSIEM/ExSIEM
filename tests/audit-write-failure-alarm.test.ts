/**
 * Durable audit-write failure is surfaced, not silently swallowed (audit-log F2).
 *
 * Compliance-critical events (user/role/tenant deletion, MFA disable, retention
 * purge, data export) are dual-written to the queryable `security_audit_events`
 * table best-effort and NON-BLOCKING. The write's catch block previously only
 * logged to a child logger — so under DB pressure the queryable audit row the
 * audit UI / compliance queries read could be silently dropped while the action
 * succeeded, with no visible signal (exactly what an attacker covering tracks
 * wants).
 *
 * The fix keeps the write non-blocking (no action rollback) but makes the GAP
 * loud: it emits a distinct high-severity `audit_write_failed` security event into
 * the platform's own security-event stream and bumps a counter surfaced on
 * /metrics as `exsiem_audit_durable_write_failures_total`.
 *
 * Source-invariant on security.ts + routes/metrics.ts.
 *
 * Usage: npx tsx tests/audit-write-failure-alarm.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const security = readFileSync(join(__dirname, "..", "server", "security.ts"), "utf8");
const metrics = readFileSync(join(__dirname, "..", "server", "routes", "metrics.ts"), "utf8");

console.log("Durable audit-write failure alarm (security.ts):");

// A module counter + exported getter exist.
ok(
  /let\s+durableAuditWriteFailures\s*=\s*0/.test(security),
  "durableAuditWriteFailures counter declared",
);
ok(
  /export function getDurableAuditWriteFailures\(\)\s*:\s*number/.test(security),
  "getDurableAuditWriteFailures() is exported",
);

// The catch block bumps the counter and emits a critical audit_write_failed event.
const catchIdx = security.indexOf("durable audit-event write failed for");
const catchBlock = security.slice(catchIdx, catchIdx + 1200);
ok(catchIdx !== -1, "durable-write catch block located");
ok(
  /durableAuditWriteFailures\+\+/.test(catchBlock),
  "the failure counter is incremented on a dropped durable write",
);
ok(
  /structuredSecurityLog\(\s*["']audit_write_failed["'][\s\S]{0,200}?["']critical["']/.test(catchBlock),
  "emits a CRITICAL audit_write_failed security event",
);
ok(
  /failedEvent:\s*event/.test(catchBlock),
  "the alarm names which event's durable write was lost",
);
// The alarm itself must never throw out of the audit path.
ok(
  /structuredSecurityLog\([\s\S]{0,320}?\}\s*catch\s*\{/.test(catchBlock),
  "the alarm emission is itself guarded (can't throw out of the audit path)",
);

// Still non-blocking: the originating action is not awaited/rolled back — the
// whole durable write remains inside the fire-and-forget `void (async () => …)`.
const durableIdx = security.indexOf("void (async () =>");
ok(durableIdx !== -1 && durableIdx < catchIdx, "durable write remains fire-and-forget (non-blocking, no rollback)");

console.log("\nMetrics exposure (routes/metrics.ts):");
ok(
  /import\s*\{\s*getDurableAuditWriteFailures\s*\}\s*from\s*["']\.\.\/security["']/.test(metrics),
  "metrics imports the counter getter",
);
ok(
  /exsiem_audit_durable_write_failures_total[\s\S]{0,160}?getDurableAuditWriteFailures\(\)/.test(metrics),
  "exposes exsiem_audit_durable_write_failures_total",
);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

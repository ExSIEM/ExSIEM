/**
 * Audit-trail completeness for destructive/egress operations (audit-log F4 +
 * reporting F3).
 *
 *  F4 (LOW/MEDIUM) — the retention engine deletes records (security_logs, alerts,
 *  offenses, ioc_entries, reports, ueba_anomalies, soar_playbook_executions, and
 *  crucially `login_events` — the authentication-history trail) but emitted NO
 *  security-audit event. Only the retention *policy change* was auditable, so an
 *  admin could shorten retention (audited) and then have auth history quietly
 *  purged (unaudited). A per-tenant `retention_purge_executed` durable event is
 *  now recorded whenever a run actually deletes records.
 *
 *  F3 (LOW/defense) — the forensic export built its Content-Disposition filename
 *  from the raw offenseId; now sanitized like the other download routes.
 *
 * Source-invariant.
 *
 * Usage: npx tsx tests/retention-purge-audit.test.ts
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

const retention = readFileSync(join(__dirname, "..", "server", "retentionEngine.ts"), "utf8");
const forensic = readFileSync(join(__dirname, "..", "server", "forensicExporter.ts"), "utf8");

console.log("Retention purge is audited (retentionEngine.ts):");

ok(
  /createSecurityAuditEvent\(\{[\s\S]{0,200}?eventType:\s*["']retention_purge_executed["']/.test(retention),
  "emits a retention_purge_executed security-audit event",
);

// The audit must fire on the path where records were actually deleted
// (results.length > 0), carrying the per-table counts and tenant.
const auditIdx = retention.indexOf("retention_purge_executed");
const guardIdx = retention.lastIndexOf("results.length > 0", auditIdx);
ok(guardIdx !== -1 && guardIdx < auditIdx, "audit is inside the results.length > 0 branch (only when records were purged)");
ok(
  /details:\s*\{[\s\S]{0,120}?tables:\s*results/.test(retention),
  "records the per-table deleted counts in details.tables",
);
ok(
  /tenantId:\s*tenant\.id/.test(retention.slice(auditIdx, auditIdx + 600)),
  "the event is tenant-scoped",
);
// It must be best-effort (a logging failure must not abort the purge loop).
ok(
  /retention_purge_executed[\s\S]{0,700}?\.catch\(/.test(retention),
  "audit write is best-effort (.catch) — a logging failure can't abort retention",
);

console.log("\nForensic export filename is sanitized (forensicExporter.ts):");
ok(
  /safeOffenseId\s*=\s*String\(offenseId\)\.replace\(\/\[\^a-zA-Z0-9\._-\]\/g,\s*["']_["']\)/.test(forensic),
  "offenseId is defanged to [a-zA-Z0-9._-] before the filename",
);
ok(
  /baseFilename\s*=\s*`forensic_\$\{safeOffenseId\}/.test(forensic),
  "the sanitized id is used in the Content-Disposition filename",
);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

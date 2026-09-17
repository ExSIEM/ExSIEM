/**
 * Bulk-export authorization + audit-trail coverage.
 *
 * From two audits (reporting/export F1, audit-log F3):
 *
 *  F1 (LOW/MEDIUM) — three bulk-export routes were reachable by the read-only
 *  `viewer` role while every sibling export route requires analyst+:
 *    GET /api/logs/export, GET /api/logs/ocsf/export, GET /api/soar/playbooks/:id/export.
 *  A viewer could bulk-exfiltrate up to 10k raw logs / OCSF rows / detection
 *  playbooks. Each now carries `requireAnalyst`, matching the other exports.
 *
 *  F3 (MEDIUM) — the backup/table-export routes (full-tenant-dataset egress,
 *  including the security_audit_events table itself) produced NO audit event —
 *  a privileged insider could snapshot/exfiltrate everything with zero record.
 *  Backup create, backup download, and table export now emit
 *  auditLog(SecurityEvents.DATA_EXPORT, …).
 *
 * Source-invariant on routes.ts + backupRoutes.ts.
 *
 * Usage: npx tsx tests/export-authz-audit.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const routes = readRouteSource();
const backup = readFileSync(join(__dirname, "..", "server", "backupRoutes.ts"), "utf8");

console.log("Bulk-export routes require analyst+ (routes.ts):");

// Each route line must include requireAnalyst between isAuthenticated and the handler.
const EXPORT_ROUTES = [
  '"/api/logs/export"',
  '"/api/logs/ocsf/export"',
  '"/api/soar/playbooks/:id/export"',
];
for (const r of EXPORT_ROUTES) {
  const idx = routes.indexOf(`app.get(${r}`);
  ok(idx !== -1, `route ${r} located`);
  const line = routes.slice(idx, routes.indexOf("async", idx));
  ok(/requireAnalyst/.test(line), `${r} is gated with requireAnalyst`);
}

console.log("\nLog-DATA WRITE routes require analyst+ (a read-only viewer must not persist telemetry):");

// POST /api/logs/ocsf/import persists rows into the tenant's security_logs via
// processIngestedLogs — the same analyst+ gate its /export sibling and the
// /api/soc/logs/ingest/batch sibling carry. Without it a `viewer` could fabricate
// telemetry (skewing dashboards / compliance evidence) and inject events that fire
// alert_based correlation rules → auto-run SOAR response actions.
const WRITE_ROUTES = [
  '"/api/logs/ocsf/import"',
];
for (const r of WRITE_ROUTES) {
  const idx = routes.indexOf(`app.post(${r}`);
  ok(idx !== -1, `write route ${r} located`);
  const line = routes.slice(idx, routes.indexOf("async", idx));
  ok(/requireAnalyst/.test(line), `${r} is gated with requireAnalyst (viewer cannot write log data)`);
}

console.log("\nBulk-export/backup routes emit a DATA_EXPORT audit event (backupRoutes.ts):");

// The module imports auditLog + SecurityEvents.
ok(
  /import\s*\{\s*auditLog,\s*SecurityEvents\s*\}\s*from\s*['"]\.\/security['"]/.test(backup),
  "backupRoutes imports auditLog + SecurityEvents",
);

for (const [action, label] of [
  ["backup_downloaded", "backup download is audited"],
  ["table_exported", "per-table export is audited"],
] as const) {
  ok(
    new RegExp(`auditLog\\(\\s*SecurityEvents\\.DATA_EXPORT\\s*,[\\s\\S]{0,160}?action:\\s*["']${action}["']`).test(backup),
    label,
  );
}

// Backup creation audits its OUTCOME, not the attempt. The action used to be
// the literal "backup_created" for every call, including the ones that wrote
// nothing — a preflight failure is recorded by the service as a failed row and
// was still returned as HTTP 200 (B54-OPS-007), so the audit trail read as a
// successful full-tenant snapshot where none existed. Both spellings must be
// present, under one DATA_EXPORT call.
{
  const auditCall = backup.match(/auditLog\(\s*SecurityEvents\.DATA_EXPORT\s*,[\s\S]{0,300}?action:[^,]+,/);
  ok(!!auditCall && /backup_created/.test(auditCall[0]) && /backup_failed/.test(auditCall[0]),
    "backup creation is audited by outcome — 'backup_created' only when it completed, 'backup_failed' otherwise");
}

// The download audit must fire only after the ownership-scoped resolve (not on a 404).
const dlIdx = backup.indexOf("backup_downloaded");
const notFoundIdx = backup.lastIndexOf("Backup not found", dlIdx);
ok(
  notFoundIdx !== -1 && notFoundIdx < dlIdx,
  "download audit fires after the null-result 404 guard (only on a real egress)",
);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

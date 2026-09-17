/**
 * Reporting/export audit (final facet) — the report `:id/download` JSON branch used
 * to send `data: rows` (the full DB rows), while the CSV branch projected to the
 * report's explicit `columns` list. For a `/log/` report the rows come from
 * getSecurityLogs (ALL columns, including the full `rawData` payload), so the JSON
 * export over-disclosed the tenant's own raw fields beyond the intended column set
 * (within-tenant, analyst-gated — LOW). The JSON branch now projects each row to the
 * same `columns` the CSV branch uses.
 *
 * The rest of the reporting/export subsystem audited CLEAN (tenant scoping session-
 * derived + IDOR-safe, CSV formula-injection defanged, no secret/PII leak,
 * resource-bounded, no path traversal), so no other change was needed.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { readRouteSource } from "./_route-source";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// Faithful model of the FIXED projection.
function projectRows(rows: any[], columns: string[]): any[] {
  return rows.map((r) => Object.fromEntries(columns.map((c) => [c, r[c]])));
}

console.log("\n=== JSON export projects to the report's column set (no rawData over-disclosure) ===");
{
  const columns = ["id", "timestamp", "source", "level", "message", "sourceIp", "user", "category"];
  const rows = [{
    id: "l1", timestamp: "2026-01-01T00:00:00Z", source: "fw", level: "warn", message: "denied",
    sourceIp: "203.0.113.9", user: "alice", category: "network",
    // fields the column list intentionally omits — must NOT appear in the export:
    rawData: { secretHeader: "Authorization: Bearer sk-abc", cookie: "session=…" },
    tenantId: "t1", internalScore: 88,
  }];
  const out = projectRows(rows, columns);
  ok(Object.keys(out[0]).length === columns.length, "each row has exactly the projected columns");
  ok(!("rawData" in out[0]), "rawData is dropped from the JSON export");
  ok(!("tenantId" in out[0]) && !("internalScore" in out[0]), "other unlisted fields are dropped");
  ok(out[0].sourceIp === "203.0.113.9" && out[0].message === "denied", "the intended columns are preserved with their values");
}

console.log("\n=== a missing column projects to undefined (stable shape, no throw) ===");
{
  const columns = ["id", "type", "value", "threatLevel"];
  const out = projectRows([{ id: "i1", type: "IP", value: "1.2.3.4" }], columns);
  ok("threatLevel" in out[0] && out[0].threatLevel === undefined, "a column absent on the row is present-as-undefined (matches CSV cell behavior)");
}

console.log("\n=== source invariant: the JSON branch projects (does not send full rows) ===");
{
  const src = readRouteSource();
  const i = src.indexOf('if (ext === "json") {');
  const block = src.slice(i, i + 1200);
  ok(/const projected = rows\.map\(\(r\) => Object\.fromEntries\(columns\.map\(\(c\) => \[c, \(r as any\)\[c\]\]\)\)\);/.test(block),
    "the JSON branch builds a projected row set from `columns`");
  ok(/data: projected,/.test(block) && !/data: rows,/.test(block), "the JSON payload sends the projected rows, not the raw rows");
}

console.log(`\n=== report-download-projection: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ JSON report export is projected to the report's column set — no rawData/unlisted-field over-disclosure.");
process.exit(0);

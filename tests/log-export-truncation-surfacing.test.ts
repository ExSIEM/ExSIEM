/**
 * GET /api/logs/export must surface truncation (no capped log export masquerades
 * as complete).
 *
 * The bulk raw-security-log export caps its result set at maxLimit (10_000 rows)
 * but used to send that capped page as a plain HTTP 200 with NO truncation signal
 * — no header, no field. `getSecurityLogsPaginated` already returns `total` (the
 * full COUNT of matching rows, ignoring the LIMIT), yet the route ignored it. So a
 * >10k-match export pulled for a forensic timeline or a compliance evidence request
 * delivered a PARTIAL set that an analyst/auditor read as the complete period —
 * exactly the archetype every sibling export path (per-table export, report
 * download, backup, forensic bundle) already guards against.
 *
 * This drives the exact struct the route sends (server/logExportResponse.ts, which
 * the route delegates to verbatim) and asserts:
 *   - total > rowsReturned  →  truncated=true, exact rowCount/total reported
 *   - total == rowsReturned  →  truncated=false
 *   - a missing/garbage total never FALSELY claims truncation
 *   - both csv and json bodies carry the metadata; unsupported format → null (→400)
 *
 * Revert check: making the builder always report truncated=false (the old silent
 * behavior) turns the first block red.
 *
 * Usage: npx tsx tests/log-export-truncation-surfacing.test.ts
 */
import { buildLogExportResponse } from "../server/logExportResponse.ts";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// A deterministic CSV stub so we assert on structure, not on the real converter.
const toCsv = (rows: any[]) => `header\n${rows.map((r) => String(r.id)).join("\n")}`;

function rows(n: number) {
  return Array.from({ length: n }, (_, i) => ({ id: i, message: `m${i}` }));
}

console.log("\n=== a capped export (total > returned) is flagged truncated ===");
{
  // 10_000 rows returned, but 50_000 matched — classic cap.
  const built = buildLogExportResponse(rows(10_000), 50_000, "csv", toCsv, 111);
  ok(built !== null, "csv build returns a response");
  ok(built!.truncated === true, "truncated=true when total (50000) exceeds returned rows (10000)");
  ok(built!.rowCount === 10_000, "rowCount reports the rows actually returned (10000)");
  ok(built!.total === 50_000, "total reports the full matching count (50000)");
  ok(built!.contentType === "text/csv", "csv content-type");
  ok(built!.filename === "logs-111.csv", "csv filename uses the injected timestamp");
}

console.log("\n=== json path carries the same metadata; body stays a bare array ===");
{
  const built = buildLogExportResponse(rows(10_000), 12_345, "json", toCsv, 222);
  ok(built !== null && built.truncated === true, "json truncated=true when total exceeds returned");
  ok(built!.total === 12_345 && built!.rowCount === 10_000, "json reports exact rowCount/total");
  const parsed = JSON.parse(built!.body);
  ok(Array.isArray(parsed) && parsed.length === 10_000, "json body is the raw array of log rows (shape unchanged)");
  ok(built!.contentType === "application/json", "json content-type");
}

console.log("\n=== a complete export (total == returned) is NOT flagged ===");
{
  const built = buildLogExportResponse(rows(42), 42, "csv", toCsv);
  ok(built!.truncated === false, "truncated=false when every matching row fits under the cap");
  ok(built!.rowCount === 42 && built!.total === 42, "rowCount/total agree for a complete export");
}

console.log("\n=== an explicit small limit still honestly reports more rows exist ===");
{
  // Caller asked for limit=100 but 5000 match — the returned view is partial.
  const built = buildLogExportResponse(rows(100), 5000, "json", toCsv);
  ok(built!.truncated === true, "a partial (small-limit) view reports truncated=true so 'more exist' is not hidden");
}

console.log("\n=== a missing / non-finite total never FALSELY claims truncation ===");
{
  const b1 = buildLogExportResponse(rows(10), undefined as any, "csv", toCsv);
  ok(b1!.truncated === false && b1!.total === 10, "undefined total falls back to rowCount, truncated=false");
  const b2 = buildLogExportResponse(rows(10), NaN, "csv", toCsv);
  ok(b2!.truncated === false && b2!.total === 10, "NaN total falls back to rowCount, truncated=false");
  // A total SMALLER than returned (should never happen, but be safe) must not go negative-truncated.
  const b3 = buildLogExportResponse(rows(10), 3, "csv", toCsv);
  ok(b3!.truncated === false && b3!.total === 10, "an impossible total<rowCount falls back to rowCount");
}

console.log("\n=== unsupported format returns null (route -> 400) ===");
{
  const built = buildLogExportResponse(rows(5), 5, "xml", toCsv);
  ok(built === null, "unsupported format -> null so the route can 400");
}

console.log(`\n=== log-export-truncation-surfacing: ${passed} passed, ${failed} failed ===`);
if (failed > 0) process.exit(1);

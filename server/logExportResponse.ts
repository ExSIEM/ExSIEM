/**
 * Shared response builder for the bulk security-log export (GET /api/logs/export).
 *
 * The export caps its result set (maxLimit 10_000 rows) but used to send the
 * capped page as a plain 200 with NO truncation signal — so a >10k-match export
 * pulled for a forensic timeline or a compliance evidence request delivered a
 * PARTIAL log set that an analyst/auditor read as the complete period. Every
 * sibling egress path already surfaces truncation (the per-table export's
 * X-Export-Truncated header, the report download's X-Export-Truncated/-Row-Count,
 * the backup's truncatedTables, the forensic bundle's aiInsightsTruncated); the
 * raw-log export was the one that didn't.
 *
 * `getSecurityLogsPaginated` already computes `total` (the full COUNT of matching
 * rows, ignoring the LIMIT), so truncation is exact — not a >=cap heuristic:
 * truncated = total > rowsReturned.
 *
 * Extracted (and pure) so the truncation decision + emitted bytes are unit-testable
 * without standing up the whole Express app + DB — the route delegates to this
 * verbatim, so a test asserting on the returned struct asserts on exactly what the
 * client receives.
 *
 * #StumpIndustriesLLC;)
 */

export interface LogExportResponse {
  contentType: string;
  filename: string;
  body: string;
  rowCount: number;
  total: number;
  truncated: boolean;
}

/**
 * Build the serialized body + metadata for a log export. Returns null for an
 * unsupported format (caller should 400). `toCsv` is injected so this module
 * stays dependency-free and importable in isolation.
 */
export function buildLogExportResponse(
  exportLogs: any[],
  total: unknown,
  format: string,
  toCsv: (rows: any[]) => string,
  now: number = Date.now(),
): LogExportResponse | null {
  const rowCount = exportLogs.length;
  // `total` is the full matching-row count from the paginated query (no LIMIT).
  // A non-finite/absent total falls back to rowCount so we never FALSELY claim
  // truncation, but a known total greater than what we returned means rows were
  // withheld at the cap — surface it.
  const totalNum = Number(total);
  const safeTotal = Number.isFinite(totalNum) && totalNum >= rowCount ? totalNum : rowCount;
  const truncated = safeTotal > rowCount;

  if (format === "csv") {
    return { contentType: "text/csv", filename: `logs-${now}.csv`, body: toCsv(exportLogs), rowCount, total: safeTotal, truncated };
  }
  if (format === "json") {
    // Keep the historical body shape (a bare array of log rows) so existing
    // consumers don't break; truncation rides in the X-Export-* headers, matching
    // the per-table export. A `_meta` field is NOT injected into the array.
    return { contentType: "application/json", filename: `logs-${now}.json`, body: JSON.stringify(exportLogs), rowCount, total: safeTotal, truncated };
  }
  return null;
}

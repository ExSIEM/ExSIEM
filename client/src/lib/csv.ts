/**
 * CSV cell encoding for client-side exports.
 *
 * Mirrors the server's exporters (server/backupService.ts, the log/alert CSV
 * routes): a cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage
 * return is executed as a formula by Excel, LibreOffice and Google Sheets, and
 * log lines, login usernames, IOC descriptions and audit-event fields are all
 * attacker-controlled. Prefix such cells with a tab (the conventional defang
 * that keeps the value readable), then quote per RFC 4180 — including a bare
 * `\r`, which many parsers treat as a record terminator and which otherwise
 * lets one field forge an extra row.
 */
export function csvCell(value: unknown): string {
  if (value === null || value === undefined) return "";
  const s = typeof value === "object" ? JSON.stringify(value) : String(value);
  const safe = /^[=+\-@\t\r]/.test(s) ? `\t${s}` : s;
  return /[",\n\r]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
}

/** Encode one row of cells. */
export function csvRow(cells: unknown[]): string {
  return cells.map(csvCell).join(",");
}

/** Encode a header row plus data rows into a CSV document. */
export function toCsv(header: string[], rows: unknown[][]): string {
  return [csvRow(header), ...rows.map(csvRow)].join("\n");
}

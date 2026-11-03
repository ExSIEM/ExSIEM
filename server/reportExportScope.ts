/**
 * Which granular API-key read scope a report DOWNLOAD needs, decided from what
 * the download actually materialises — for every format, before any render or
 * cached artifact is touched (AC-03).
 *
 * The /api/reports read floor only asks for read:analytics (or manage:reports),
 * but a report download renders tenant data from a specific namespace. The CSV /
 * JSON branch of GET /api/reports/:id/download checked the granular scope; the
 * PDF branch returned before that check, so a read:analytics key that is denied
 * /api/vulnerabilities could download the vulnerability findings (host, package,
 * CVE detail) as a PDF, and likewise the executive briefing and compliance PDFs.
 *
 * Returned list = "any one of these scopes suffices" (keyHasScope semantics:
 * unrestricted and admin keys always pass). `null` = nothing beyond the
 * route's read floor is exported (report-table metadata only).
 */
export interface ReportExportShape {
  /** reports.type as stored. */
  type: string;
  /** csv | json | pdf */
  format: string;
  /** A compliance report with a recognised ?framework= renders the framework report. */
  complianceFramework: boolean;
}

/** The same dispatch the download handler uses, so the two cannot disagree. */
export const OFFENSE_REPORT_TYPE_RE = /incident|summary|offense|executive|weekly|monthly|threat|compliance/;

export function reportExportRequiredScopes(shape: ReportExportShape): string[] | null {
  const type = String(shape.type ?? "").toLowerCase();
  const format = String(shape.format ?? "").toLowerCase();
  // Vulnerability findings: every format renders the same host/package/CVE rows
  // GET /api/vulnerabilities serves.
  if (/vulnerab/.test(type)) return ["read:vulnerabilities", "read:assets"];
  // A framework compliance report is what /api/compliance serves.
  if (shape.complianceFramework) return ["read:compliance", "manage:compliance"];
  if (OFFENSE_REPORT_TYPE_RE.test(type)) return ["read:offenses"];
  // Every other PDF renders the executive briefing (reportGenerator.generateReport):
  // offense and alert figures for the period — never just the metadata row the
  // CSV fallback emits. Fail closed to the offense scope the briefing's own
  // report types take.
  if (format === "pdf") return ["read:offenses"];
  if (/alert/.test(type)) return ["read:alerts"];
  if (/log/.test(type)) return ["read:logs", "manage:search"];
  if (/ioc/.test(type)) return ["read:ioc", "write:ioc", "manage:threat-intel"];
  return null;
}

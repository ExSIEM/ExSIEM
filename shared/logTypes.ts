/**
 * The log types Log Management's tabs offer, and what each one selects.
 *
 * Read by the page (client/src/pages/log-management.tsx renders one tab per
 * entry, in this order) and by the server (server/logManagementFilters.ts
 * turns an entry into the condition the list, the analytics cards and the
 * export all apply). One list, so a tab cannot exist that the server does not
 * narrow by.
 *
 * Why it exists: the six tabs along the top of Log Management sent
 * `logType=` and nothing used it. GET /api/logs/management never read the
 * parameter, GET /api/logs/analytics and GET /api/logs/export accepted it and
 * dropped it, so "Errors" listed INFO, WARN and DEBUG rows under a heading that
 * said "Viewing error logs", above the same four numbers "All Logs" showed.
 * Beta testers reported them as buttons along the top that do not work.
 *
 * What a type selects from security_logs:
 *   · `level`        — the row's level is exactly this (Errors → error).
 *   · `categoryWord` — the row's category contains this as a WHOLE WORD once
 *     its spelling is folded the way shared/logCategory.ts folds it (case,
 *     hyphens and spaces → underscores). So Audit matches `audit` and
 *     `cloud_audit`; Security matches `security`, `cloud_security` and
 *     `email_security`; Application matches `application` and
 *     `application_security`. A whole word, so `auditd` is not Audit.
 *     A category with two such words is listed under both tabs.
 *
 * #StumpIndustriesLLC;)
 */

export interface LogTypeDef {
  value: string;
  label: string;
  /** Shown as the tab's tooltip: what the tab actually selects. */
  selects: string;
  level?: "error";
  categoryWord?: string;
}

export const LOG_TYPES = [
  { value: "all", label: "All Logs", selects: "Every log in the time range" },
  { value: "application", label: "Application", categoryWord: "application",
    selects: "Logs whose category names application (application, application_security, …)" },
  { value: "audit", label: "Audit", categoryWord: "audit",
    selects: "Logs whose category names audit (audit, cloud_audit, …)" },
  { value: "security", label: "Security", categoryWord: "security",
    selects: "Logs whose category names security (security, cloud_security, email_security, …)" },
  { value: "performance", label: "Performance", categoryWord: "performance",
    selects: "Logs whose category names performance" },
  { value: "error", label: "Errors", level: "error", selects: "Logs at level error, whatever their category" },
] as const satisfies readonly LogTypeDef[];

export type LogTypeValue = (typeof LOG_TYPES)[number]["value"];

/** The definition for a `logType` value, or undefined for anything not in LOG_TYPES. */
export function findLogType(value: unknown): LogTypeDef | undefined {
  return typeof value === "string" ? LOG_TYPES.find((t) => t.value === value) : undefined;
}

/**
 * Does a category belong to a type's word? The same rule the server's SQL
 * applies (server/logManagementFilters.ts), written out for readers and tests.
 */
export function categoryHasWord(category: unknown, word: string): boolean {
  if (typeof category !== "string") return false;
  return category.trim().toLowerCase().split(/[\s_-]+/).includes(word.toLowerCase());
}

/**
 * Which edits to a case are timeline-worthy, and what their rows say.
 *
 * PATCH /api/cases/:id logged exactly three things: a status change, an
 * assignment and an SLA breach. Priority, severity, SLA deadline, tags,
 * title, category and the linked offense changed with no row at all, and
 * the case page's Escalate button — a priority write to critical — left
 * nothing either, although the `escalation` activity type existed. A case is
 * a forensic record; an edit it does not remember is an edit nobody can
 * explain later.
 *
 * This is the pure half: given the case before the write, the updates the
 * route is about to apply and the request body, it returns the rows to
 * write. The route writes them AFTER the case row changes (same rule as the
 * status and assignment rows: the timeline never asserts a change that did
 * not land).
 */

export interface CaseChangeRow {
  activityType: "field_change" | "escalation";
  content: string;
  oldValue: string;
  newValue: string;
}

/** The fields a PATCH may change that deserve a row, with how they are named. */
const TRACKED: Array<{ key: string; label: string }> = [
  { key: "title", label: "Title" },
  { key: "priority", label: "Priority" },
  { key: "severity", label: "Severity" },
  { key: "category", label: "Category" },
  { key: "tags", label: "Tags" },
  { key: "slaDeadline", label: "SLA deadline" },
  { key: "offenseId", label: "Linked offense" },
];

function render(key: string, v: unknown): string {
  if (v === null || v === undefined || v === "") return "—";
  if (key === "tags") return Array.isArray(v) ? (v.length ? v.map(String).join(", ") : "—") : String(v);
  if (key === "slaDeadline") {
    const d = v instanceof Date ? v : new Date(String(v));
    return Number.isFinite(d.getTime()) ? d.toISOString() : String(v);
  }
  return String(v);
}

function same(key: string, a: unknown, b: unknown): boolean {
  return render(key, a) === render(key, b);
}

/**
 * Rows for every tracked field whose rendered value changes in this update.
 * `escalation` in the body marks the page's Escalate button: its priority
 * change becomes an `escalation` row (the type the schema declared and
 * nothing wrote) rather than a plain field change.
 */
export function caseFieldChangeRows(
  prev: Record<string, any>,
  updates: Record<string, any>,
  body: Record<string, any> | null | undefined,
): CaseChangeRow[] {
  const rows: CaseChangeRow[] = [];
  const escalating = body?.escalation === true && "priority" in updates && !same("priority", prev.priority, updates.priority);
  for (const { key, label } of TRACKED) {
    if (!(key in updates)) continue;
    if (same(key, prev[key], updates[key])) continue;
    const oldValue = render(key, prev[key]);
    const newValue = render(key, updates[key]);
    if (key === "priority" && escalating) {
      rows.push({
        activityType: "escalation",
        content: `Escalated: priority ${oldValue} → ${newValue}`,
        oldValue, newValue,
      });
      continue;
    }
    rows.push({ activityType: "field_change", content: `${label} changed from ${oldValue} to ${newValue}`, oldValue, newValue });
  }
  return rows;
}

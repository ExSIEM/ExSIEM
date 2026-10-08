/**
 * The offense's own record of what changed.
 *
 * offense_activities has existed since the schema was written, and
 * GET /api/offenses/:id/activities serves it — but PATCH /api/offenses/:id
 * wrote only the audit log, so the table stayed empty and the page's "Case
 * Activity Feed" was the notes list and nothing else. A status change, a
 * severity change or a reassignment left no trace where the offense is read.
 *
 * recordOffenseChanges diffs the row before the write against the update
 * the route applied and writes one row per change. It never throws: the
 * update has already landed by the time it runs, and a logging failure must
 * not turn a successful PATCH into a 400.
 */
import { db } from "./db";
import { offenseActivities } from "@shared/schema";
import { createChildLogger } from "./logger";

const log = createChildLogger("offense-activity");

export interface OffenseBefore {
  status?: string | null;
  severity?: string | null;
  assignedTo?: string | null;
}

export interface OffenseActivityRow {
  activityType: "status_changed" | "updated" | "assigned";
  description: string;
  metadata: Record<string, unknown>;
}

/** The pure half: which rows an update deserves. */
export function offenseChangeRows(before: OffenseBefore, updateData: Record<string, any>, source: string): OffenseActivityRow[] {
  const rows: OffenseActivityRow[] = [];
  if ("status" in updateData && updateData.status !== before.status) {
    rows.push({
      activityType: "status_changed",
      description: `Status changed from ${before.status ?? "—"} to ${updateData.status}`,
      metadata: { field: "status", from: before.status ?? null, to: updateData.status, source },
    });
  }
  if ("severity" in updateData && updateData.severity !== before.severity) {
    rows.push({
      activityType: "updated",
      description: `Severity changed from ${before.severity ?? "—"} to ${updateData.severity}`,
      metadata: { field: "severity", from: before.severity ?? null, to: updateData.severity, source },
    });
  }
  if ("assignedTo" in updateData && (updateData.assignedTo ?? null) !== (before.assignedTo ?? null)) {
    rows.push({
      activityType: "assigned",
      description: updateData.assignedTo ? `Assigned to ${updateData.assignedTo}` : "Unassigned",
      metadata: { field: "assignedTo", from: before.assignedTo ?? null, to: updateData.assignedTo ?? null, source },
    });
  }
  return rows;
}

/**
 * Write the rows for `updateData` against `before`. `userId` must be a
 * users.id or null (the column is a foreign key; "system" is not a value it
 * can hold). Returns how many rows were written; 0 on a logging failure.
 */
export async function recordOffenseChanges(
  offenseId: string,
  userId: string | null | undefined,
  before: OffenseBefore,
  updateData: Record<string, any>,
  source = "patch",
): Promise<number> {
  const rows = offenseChangeRows(before, updateData, source);
  if (rows.length === 0) return 0;
  try {
    await db.insert(offenseActivities).values(rows.map((r) => ({
      offenseId,
      activityType: r.activityType,
      description: r.description,
      userId: userId || null,
      metadata: r.metadata,
    })));
    return rows.length;
  } catch (err: any) {
    log.warn(`offense_activities write failed for ${offenseId}: ${err?.message ?? String(err)}`);
    return 0;
  }
}

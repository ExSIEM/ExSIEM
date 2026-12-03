/**
 * The offense status transition — the one piece of PATCH /api/offenses/:id
 * that is pure logic, moved out of server/routes.ts verbatim so the route
 * layer gets smaller (tests/module-size-ratchet.test.ts) and the rule can be
 * read on its own:
 *
 *   - the accepted set, with `in_progress` as an alias of `investigating`;
 *   - closed / false_positive are terminal: no transition out;
 *   - resolvedAt is stamped on the FIRST resolution and preserved across a
 *     later resolved→closed (MTTR measures time to resolve), and CLEARED on
 *     reopen.
 *
 * Writes into `updateData` exactly as the handler did and returns the 400
 * message when the request is refused, or null when the change was applied.
 *
 * #StumpIndustriesLLC;)
 */
export function applyOffenseStatusChange(
  existingOffense: { status?: string | null; resolvedAt?: Date | null },
  status: string,
  updateData: Record<string, any>,
): string | null {
  // `in_progress` is what the UI's "In Progress" button sends and
  // matches the analyst lifecycle most users describe; kept alongside
  // `investigating` for back-compat with consumers that already pin
  // to the older naming.
  const validStatuses = ["open", "in_progress", "investigating", "resolved", "closed", "false_positive"];
  if (!validStatuses.includes(status)) {
    return `Invalid status. Must be one of: ${validStatuses.join(", ")}`;
  }
  // Enforce forward-only state transitions (closed/false_positive are terminal)
  const terminalStatuses = ["closed", "false_positive"];
  if (terminalStatuses.includes(existingOffense.status ?? '') && existingOffense.status !== status) {
    return `Offense is ${existingOffense.status} and cannot be transitioned`;
  }
  // `in_progress` is accepted from legacy/mobile callers but is NOT a member
  // of the offenses.status enum (open/investigating/resolved/closed/
  // false_positive), so persisting it left the offense counted by NOTHING —
  // every ('open','investigating') dashboard/metric bucket omits it, so
  // openOffenses+resolvedOffenses < totalOffenses and active work went
  // invisible. Normalize to the canonical active status the offense UI and
  // all buckets already use.
  const canonicalStatus = status === "in_progress" ? "investigating" : status;
  updateData.status = canonicalStatus;
  if (canonicalStatus === "resolved" || canonicalStatus === "closed") {
    // Stamp resolvedAt only on the FIRST resolution and PRESERVE it across a
    // later resolved→closed transition. MTTR = resolvedAt − createdAt
    // measures time to *resolve*; overwriting it when an already-resolved
    // offense is closed hours later inflated the sample (resolved@10:30 then
    // closed@14:00 read as 240min instead of 30min). Only stamp when the
    // offense isn't already resolved (direct open/investigating → closed).
    updateData.resolvedAt = existingOffense.resolvedAt ?? new Date();
  } else {
    // Reopening a resolved offense must CLEAR resolvedAt. MTTR keys on
    // resolvedAt presence (not status), so a reopened offense would keep
    // contributing an MTTR sample while the same report counts it as open —
    // an inconsistent, inflated MTTR over offenses treated as unresolved.
    updateData.resolvedAt = null;
  }
  return null;
}

/** The fields PATCH /api/offenses/:id may write, as the request names them → the offense column they land in. */
const PATCHABLE: Record<string, string> = {
  title: "title", description: "description", severity: "severity", category: "category", source: "source",
  assignedTo: "assignedTo", offenseData: "offenseData", tags: "mispTags", mispTags: "mispTags", riskScore: "riskScore",
  impactAssessment: "impactAssessment", responseActions: "responseActions", firstSeen: "firstSeen", resolvedAt: "resolvedAt",
};

function sameValue(field: string, sent: unknown, stored: unknown): boolean {
  const blank = (v: unknown) => v === null || v === undefined || v === "" || (Array.isArray(v) && v.length === 0);
  if (blank(sent) && blank(stored)) return true;
  if (field === "firstSeen" || field === "resolvedAt") {
    const a = sent == null ? NaN : new Date(sent as any).getTime(), b = stored == null ? NaN : new Date(stored as any).getTime();
    return a === b;
  }
  if (field === "riskScore") return Number(sent) === Number(stored);
  if (field === "tags" || field === "mispTags") sent = Array.isArray(sent) ? sent : [sent];
  if (typeof sent === "object" || typeof stored === "object") return JSON.stringify(sent ?? null) === JSON.stringify(stored ?? null);
  return sent === stored;
}

/**
 * A closed / false_positive offense is frozen. The status machine above has no
 * transition out of a terminal state, so the only request it accepts is one
 * that re-sends the SAME status — and that request used to be a key to the
 * whole record: `{status:"closed", severity:"high", title, assignedTo}` passed
 * the "status was sent" check, rewrote every field, and the severity made
 * autoCreateCaseForOffense open a case for an offense that was already closed.
 *
 * Returns null for a live offense (the PATCH proceeds), `{ refuse }` with the
 * 400 message, or `{ noop: true }` for a same-status re-send that changes
 * nothing (a full-object save of the record as it stands) — answered with the
 * offense as it is, nothing written, no case created.
 */
export function frozenOffensePatch(
  existing: Record<string, any>,
  body: Record<string, any>,
): { refuse: string } | { noop: true } | null {
  const current = existing.status ?? "";
  const terminalStates = ["closed", "false_positive"];
  if (!terminalStates.includes(current)) return null;
  if (body.status === undefined) return { refuse: `Offense is ${current} and cannot be modified` };
  const wanted = body.status === "in_progress" ? "investigating" : body.status;
  if (wanted !== current) return { refuse: `Offense is ${current} and cannot be transitioned` };
  const changed = Object.keys(PATCHABLE).filter((f) => body[f] !== undefined && !sameValue(f, body[f], existing[PATCHABLE[f]]));
  if (changed.length > 0) return { refuse: `Offense is ${current}: its ${changed.join(", ")} cannot be changed` };
  return { noop: true };
}

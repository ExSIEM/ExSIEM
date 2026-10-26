/**
 * One Comments thread per object, and the history beside it.
 *
 * "Notes are the same as comments" (beta report). They always were: each
 * object an analyst works keeps what people wrote in exactly one store —
 *
 *   offense  offense_notes                GET/POST /api/offenses/:id/notes
 *   case     case_activities "comment"    GET /api/cases/:id → comments,
 *                                         POST /api/cases/:id/activities
 *   alert    alert_notes "comment"        GET/POST /api/siem/alerts/:id/notes
 *
 * — but the pages called it different things. The offense page had an "Add
 * Note" feed with every note in it twice (the note, and a "note added" row),
 * the case page had an "Add Comment" box under a timeline that mixed comments
 * into status changes, and the alert dialog listed its one comment under
 * "History", said "No notes yet." and offered no way to write one.
 *
 * This module turns each store into the same thread (oldest first, author and
 * time on every entry) for components/CommentThread.tsx, and gives each page
 * the history rows that are NOT comments, so nothing is shown twice and
 * nothing is dropped: every row lands in exactly one of the two.
 */

/** One entry of a Comments thread, whichever store it came from. */
export interface ThreadComment {
  id: string;
  author: string;
  createdAt: string;
  content: string;
  /** A heading the comment was written with — offense comments can carry one. */
  title?: string;
}

/** Names a user id through the page's directory; only ever called with an id. */
export type UserLabel = (uid: string) => string;

function when(s: string): number {
  const n = Date.parse(s);
  return Number.isFinite(n) ? n : 0;
}

/** Oldest first, the way a thread reads; equal instants keep a stable order. */
export function chronological<T extends { id: string; createdAt: string }>(rows: readonly T[]): T[] {
  return [...rows].sort((a, b) => when(a.createdAt) - when(b.createdAt) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}

// ─── Offense ──────────────────────────────────────────────────────────────────

/** A row of GET /api/offenses/:id/notes — an offense comment (stored in offense_notes). */
export interface OffenseCommentRow {
  id: string;
  content: string;
  title?: string | null;
  authorId?: string | null;
  authorName?: string | null;
  createdAt: string;
  noteType?: string | null;
  tags?: string[] | null;
}

/**
 * The title POST /notes gives a comment written without one (noteType
 * "general") — the composer's every entry, so it is not worth a heading.
 */
const UNTITLED_OFFENSE_COMMENT = "Analyst Note";

/**
 * The offense's comments. A row tagged "auto-generated" (the AI incident
 * narrative) is ExSIEM's: offense_notes.author_id is NOT NULL, so the engine
 * files it under the offense's creator or owner, who did not write it.
 */
export function offenseCommentThread(rows: readonly OffenseCommentRow[]): ThreadComment[] {
  return chronological(rows).map((n) => ({
    id: n.id,
    author: n.tags?.includes("auto-generated") ? "ExSIEM" : (n.authorName || n.authorId || "Unknown"),
    createdAt: n.createdAt,
    content: n.content,
    title: n.title && n.title !== UNTITLED_OFFENSE_COMMENT ? n.title : undefined,
  }));
}

/** A row of GET /api/offenses/:id/activities. */
export interface OffenseActivity {
  id: string;
  activityType: string;
  description: string;
  userId?: string | null;
  metadata?: Record<string, unknown> | null;
  createdAt: string;
}

export interface HistoryEntry {
  id: string;
  content: string;
  author: string;
  label: string;
  type: string;
  createdAt: string;
}

/**
 * What the history calls a row. `comment_added` is written only by automation
 * — the AI agent's action results and the cross-case correlation engine — so
 * it is not a comment and must not read like one next to the Comments thread.
 */
const OFFENSE_HISTORY_LABEL: Record<string, string> = { comment_added: "automation" };

/**
 * The offense's history, newest first: offense_activities without the
 * `note_added` rows — each is the shadow of a comment the thread already shows,
 * with its author and time ("Note added: Analyst Note"). A row with no user is
 * the system's.
 */
export function offenseHistory(activities: readonly OffenseActivity[], userLabel?: UserLabel): HistoryEntry[] {
  return activities
    .filter((a) => a.activityType !== "note_added")
    .map((a) => ({
      id: a.id,
      content: a.description,
      author: a.userId ? (userLabel ? userLabel(a.userId) : a.userId) : "ExSIEM",
      label: OFFENSE_HISTORY_LABEL[a.activityType] ?? a.activityType.replace(/_/g, " "),
      type: a.activityType,
      createdAt: a.createdAt,
    }))
    .sort((a, b) => when(b.createdAt) - when(a.createdAt));
}

// ─── Case ─────────────────────────────────────────────────────────────────────

/** A case_activities row as GET /api/cases/:id answers it (in `activities` and `comments`). */
export interface CaseActivityRow {
  id: string;
  activityType: string;
  content?: string | null;
  performedBy?: string | null;
  createdAt: string;
}

/** GET /api/cases/:id's `comments` — the server decides membership (server/caseRoutes.ts listCaseComments). */
export function caseCommentThread(rows: readonly CaseActivityRow[], userLabel: UserLabel): ThreadComment[] {
  return chronological(rows).map((a) => ({
    id: a.id,
    author: a.performedBy ? userLabel(a.performedBy) : "ExSIEM",
    createdAt: a.createdAt,
    content: a.content ?? "",
  }));
}

/** The timeline without the rows the thread shows, in the order it arrived (newest first). */
export function caseHistory<T extends { id: string }>(activities: readonly T[], comments: readonly { id: string }[]): T[] {
  const inThread = new Set(comments.map((c) => c.id));
  return activities.filter((a) => !inThread.has(a.id));
}

/**
 * What the timeline calls a row. The "note" rows left in the history are the
 * server's own lines — "Case created: …", "Evidence removed: …", ticket sync —
 * and a "note" beside a Comments thread reads as a second place to write.
 */
export function caseActivityLabel(type: string): string {
  return type === "note" ? "update" : type.replace(/_/g, " ");
}

// ─── Alert ────────────────────────────────────────────────────────────────────

/** A row of GET /api/siem/alerts/:id/notes — a comment, or a history row the alert's actions write. */
export interface AlertNoteRow {
  id: string;
  noteType: string;
  content: string;
  userId?: string | null;
  createdAt: string;
}

/** POST /api/siem/alerts/:id/notes writes noteType "comment"; acknowledge, escalate and resolve write the rest. */
export const isAlertComment = (n: { noteType: string }): boolean => n.noteType === "comment";

export function alertCommentThread(rows: readonly AlertNoteRow[], userLabel: UserLabel): ThreadComment[] {
  return chronological(rows.filter(isAlertComment)).map((n) => ({
    id: n.id,
    author: n.userId ? userLabel(n.userId) : "ExSIEM",
    createdAt: n.createdAt,
    content: n.content,
  }));
}

/** The alert's history: every row that is not a comment, in the order it arrived (newest first). */
export function alertHistory<T extends { noteType: string }>(rows: readonly T[]): T[] {
  return rows.filter((n) => !isAlertComment(n));
}

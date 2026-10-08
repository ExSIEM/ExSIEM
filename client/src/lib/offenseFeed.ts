/**
 * The offense page's activity feed: notes and server-written history as one list.
 *
 * GET /api/offenses/:id/activities has served offense_activities since the
 * schema was written, and the page never called it — the "Case Activity
 * Feed" was the notes list alone, so a status change, a severity change or a
 * reassignment left no trace where the offense is read. The server now
 * writes those rows (server/offenseActivityLog.ts) and the page shows them
 * interleaved with the notes, newest first.
 */

/** A note as GET /api/offenses/:id/notes returns it. */
export interface FeedNote {
  id: string;
  content: string;
  authorId?: string;
  authorName?: string;
  createdAt: string;
  noteType?: string;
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

export interface FeedEntry {
  id: string;
  kind: "note" | "activity";
  content: string;
  author?: string;
  type?: string;
  createdAt: string;
}

/** Notes and activities, interleaved newest first; an activity with no user is the system's. */
export function mergeOffenseFeed(
  notes: FeedNote[],
  activities: OffenseActivity[],
  userLabel?: (uid?: string | null) => string,
): FeedEntry[] {
  const entries: FeedEntry[] = [
    ...notes.map((n): FeedEntry => ({
      id: `note-${n.id}`, kind: "note", content: n.content,
      author: n.authorName || n.authorId, type: n.noteType, createdAt: n.createdAt,
    })),
    ...activities.map((a): FeedEntry => ({
      id: `activity-${a.id}`, kind: "activity", content: a.description,
      author: a.userId ? (userLabel ? userLabel(a.userId) : a.userId) : "ExSIEM",
      type: a.activityType, createdAt: a.createdAt,
    })),
  ];
  return entries.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
}

/**
 * Zero-loss cursor gate for cursor-paginated cloud sources
 * (used by server/cloudApiPoller.ts). Pure + dependency-free so it is unit-
 * testable without booting the server or a DB.
 *
 * A cloud poll fetches a page of events and gets a `newCursor` pointing past
 * them. If ANY event in the page was shed by ingest backpressure (a valid
 * security log that couldn't be enqueued right now), advancing to `newCursor`
 * would skip those events permanently. So: only advance when `dropped === 0`;
 * otherwise keep the current cursor and re-fetch the whole page next cycle.
 * Re-fetching re-delivers already-accepted events. NOTE: cloud events carry no
 * natural idempotency key — batchLogWriter stamps a fresh random UUID per enqueue
 * and the steady-state security_logs write uses the non-idempotent COPY path — so
 * a re-fetched event IS persisted as a duplicate row (at-least-once, NOT dedup).
 * This is a deliberate tradeoff: duplicate rows on a backpressure re-fetch are
 * always preferable to permanently losing a real security log.
 *
 * #StumpIndustriesLLC;)
 */
export function nextPollCursor(
  dropped: number,
  newCursor: string | null | undefined,
  currentCursor: string | null | undefined,
): string | null {
  if (dropped > 0) return currentCursor ?? null;
  return (newCursor ?? currentCursor) ?? null;
}

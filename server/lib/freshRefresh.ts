/**
 * A single-flight refresh that never answers a caller with a run that began
 * before the caller asked.
 *
 * The cached sets that are re-read from the database (custom parsers, export
 * drains) are refreshed in two ways: on a timer, and right after a write so the
 * change takes effect now rather than at the next tick. Both used the same
 * guard: "if a refresh is running, return it". That keeps the timer from
 * stacking queries on a slow pool, which is why it exists. But a write that
 * lands while a timer refresh is running gets that refresh back, and that
 * refresh read the table BEFORE the write. The route answers 200 and the old
 * set stays in force until the next tick: an edited parser keeps its old
 * definition, a deleted drain keeps receiving events. CI caught it on the
 * parser path (tenant-parser-propagation, 2026-11-08: "L's stream parses with
 * the new definition" — the route had awaited a refresh that started first).
 *
 * Here a caller that arrives while a run is in progress gets ONE follow-up run
 * that starts after it ends, shared by everyone who arrives meanwhile. At most
 * two runs exist at once (the running one and the queued follow-up), so the
 * pool protection is kept; and every caller's promise settles only after a run
 * that started after its call.
 */
export interface FreshRefresh<T> {
  /** Refresh, resolving after a run that started at or after this call. */
  refresh(): Promise<T>;
  /** Whether a run is executing now (for "do not start a background refresh" checks). */
  busy(): boolean;
}

export function freshSingleFlight<T>(run: () => Promise<T>): FreshRefresh<T> {
  let current: Promise<T> | null = null;
  let queued: Promise<T> | null = null;

  const start = (): Promise<T> => {
    const p: Promise<T> = run().finally(() => { if (current === p) current = null; });
    current = p;
    return p;
  };

  return {
    refresh(): Promise<T> {
      if (!current) return start();
      if (!queued) {
        const after = current;
        // Whatever the running one does — succeed or fail — the follow-up runs.
        queued = after.then(() => undefined, () => undefined).then(() => {
          queued = null;
          return start();
        });
      }
      return queued;
    },
    busy: () => current !== null,
  };
}

/**
 * Apply one request per selected row, and come back with the truth.
 *
 * WHAT THIS REPLACES. The case queue's bulk actions were
 *
 *     await Promise.all(selectedIds.map((id) => apiJson(`/api/cases/${id}`, "PATCH", updates)));
 *
 * inside a try/catch, which is wrong in three ways at once and was wrong in the
 * direction that misleads:
 *
 *   · `Promise.all` REJECTS ON THE FIRST FAILURE while every other request is
 *     still in flight. The catch reported "Bulk action failed" for a run that
 *     had already changed most of the selection — and invalidated nothing, so
 *     the queue kept rendering the pre-change state for rows that really had
 *     changed. They jumped on the next refresh with no explanation.
 *   · Nothing bounded how many were in the air. A page of selected rows meant
 *     that many simultaneous writes — each one, for a case, writing an activity
 *     row and rescoring — straight into the shared per-tenant rate limiter. A
 *     big selection generated its own 429s and then read them as failure.
 *   · On the happy path it announced the whole selection as applied without
 *     ever asking how many actually were.
 *
 * So: every id is attempted, at most `concurrency` at a time, nothing throws,
 * and the caller is told exactly which ids did not make it — which is also what
 * lets the UI leave those selected so a retry hits only the remainder.
 *
 * Deliberately NOT a queue abstraction. It is the smallest thing that answers
 * "what actually happened", and it is a plain function so a gate can run it
 * against a stub that fails on purpose.
 *
 * #StumpIndustriesLLC;)
 */

export interface BulkApplyResult {
  /** Ids whose request resolved. */
  applied: string[];
  /** Ids whose request rejected, in the order they were attempted. */
  failed: string[];
  /** The first rejection's message, for a toast that says something useful. */
  firstError: string;
  /** The largest number of requests that were ever in flight together. */
  peakInFlight: number;
}

export async function bulkApply(
  ids: string[],
  run: (id: string) => Promise<unknown>,
  options: { concurrency?: number } = {},
): Promise<BulkApplyResult> {
  // 4 is a working default, not a tuned one: enough that a page of rows is not
  // serial, few enough that it cannot be mistaken for a load test by the rate
  // limiter it is talking to.
  const concurrency = Math.max(1, options.concurrency ?? 4);
  const applied: string[] = [];
  const failed: string[] = [];
  let firstError = "";
  let inFlight = 0;
  let peakInFlight = 0;

  for (let i = 0; i < ids.length; i += concurrency) {
    const slice = ids.slice(i, i + concurrency);
    const settled = await Promise.allSettled(
      slice.map((id) => {
        inFlight++;
        if (inFlight > peakInFlight) peakInFlight = inFlight;
        return Promise.resolve(run(id)).finally(() => { inFlight--; });
      }),
    );
    settled.forEach((r, n) => {
      if (r.status === "fulfilled") { applied.push(slice[n]); return; }
      failed.push(slice[n]);
      if (!firstError) {
        const reason: any = r.reason;
        firstError = String(reason?.message ?? reason ?? "unknown error");
      }
    });
  }

  return { applied, failed, firstError, peakInFlight };
}

/**
 * An answer, or null once a screen has waited long enough.
 *
 * GET /api/security-brief gathers its numbers in milliseconds and then asked a
 * model to narrate them, inline, for as long as the model took — the provider's
 * own limit is 60 seconds a try. A dashboard card that has a deterministic
 * sentence ready should not make the page wait a minute for a slow or hung
 * endpoint to fail (2026-12-27). The card waits BRIEF_MODEL_WAIT_MS; after that
 * it shows the deterministic sentence, and the late answer is let go.
 *
 * A promise that rejects after the deadline is swallowed here on purpose — it
 * has no caller left, and an unhandled rejection would take the process's log.
 */
export const BRIEF_MODEL_WAIT_MS = 8_000;

export function answerWithin<T>(work: Promise<T>, ms: number): Promise<T | null> {
  return new Promise<T | null>((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => { if (!settled) { settled = true; resolve(null); } }, ms);
    timer.unref?.();
    work.then(
      (v) => { if (!settled) { settled = true; clearTimeout(timer); resolve(v); } },
      (e) => { if (!settled) { settled = true; clearTimeout(timer); reject(e); } /* late: dropped */ },
    );
  });
}

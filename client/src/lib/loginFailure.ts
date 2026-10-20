/**
 * The message a sign-in form shows for a failed request.
 *
 * The auth limiter (server/security.ts authLimiter: five attempts per fifteen
 * minutes, standard RateLimit-* headers) answers a sixth attempt with 429 and a
 * body of `{ error: "Too many authentication attempts, …" }`. The form read
 * `json.message` and showed "Login failed" — the one failure an analyst can do
 * nothing about by retyping, presented as the one they can. The 2.1388.0
 * assessment asked for the retry time to be shown rather than inferred.
 *
 * Pure, so tests/a-throttled-login-says-when-to-retry.test.ts can run it.
 */
export function loginFailureMessage(
  status: number,
  headers: { get(name: string): string | null },
  body: unknown,
  fallback = "Login failed",
): string {
  if (status === 429) {
    const seconds = retryAfterSeconds(headers);
    return `Too many sign-in attempts. Try again in ${seconds == null ? "about 15 minutes" : describeWait(seconds)}.`;
  }
  const b = body as { message?: unknown; error?: unknown } | null | undefined;
  if (b && typeof b.message === "string" && b.message) return b.message;
  if (b && typeof b.error === "string" && b.error) return b.error;
  return fallback;
}

/** Retry-After (seconds or an HTTP date), else RateLimit-Reset (seconds); null when neither is usable. */
export function retryAfterSeconds(headers: { get(name: string): string | null }, now: number = Date.now()): number | null {
  const ra = headers.get("Retry-After");
  if (ra != null && ra.trim() !== "") {
    if (/^\d+$/.test(ra.trim())) return Number(ra.trim());
    const at = Date.parse(ra);
    if (!Number.isNaN(at)) return Math.max(0, Math.round((at - now) / 1000));
  }
  const reset = headers.get("RateLimit-Reset");
  if (reset != null && /^\d+$/.test(reset.trim())) return Number(reset.trim());
  return null;
}

/** "45 seconds", "about 3 minutes", "about 1 minute". */
export function describeWait(seconds: number): string {
  const s = Math.max(1, Math.round(seconds));
  if (s < 90) return `${s} second${s === 1 ? "" : "s"}`;
  const m = Math.round(s / 60);
  return `about ${m} minute${m === 1 ? "" : "s"}`;
}

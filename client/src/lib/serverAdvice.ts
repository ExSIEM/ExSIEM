/**
 * A refused ExQL query's 400 carries `suggestion` ("Did you mean "table"?")
 * and `warnings` (the validator's per-leaf findings) beside `error`. Only the
 * error used to reach the toast (client/src/lib/queryClient.ts kept
 * message/error alone), so the analyst saw "Unknown ExQL command: tabel" and
 * not the fix the server had already named. Append what the message does not
 * already say — a few lines at most. Pure, so the gate can call it.
 */
export function withServerAdvice(message: string, body: unknown): string {
  const j = body as { suggestion?: unknown; warnings?: unknown } | null;
  const parts = [message];
  const has = (s: string) => parts.some((p) => p.includes(s));
  if (j && typeof j.suggestion === "string" && j.suggestion.trim() && !has(j.suggestion.trim())) parts.push(j.suggestion.trim());
  if (j && Array.isArray(j.warnings)) {
    for (const w of j.warnings.slice(0, 3)) {
      if (typeof w === "string" && w.trim() && !has(w.trim())) parts.push(w.trim());
    }
  }
  return parts.join(" ");
}

/**
 * An error the OPERATOR can act on, distinguishable without reading its prose.
 *
 * WHY THIS EXISTS. Ingest-admin routes decide between 400 (your input is wrong,
 * here is what to fix) and 500 (we broke, here is nothing) by regex-matching the
 * error's own message:
 *
 *   if (/valid|require|unsupported|unknown vendor/i.test(String(e?.message))) …
 *
 * So the status code depends on the WORDING. A refusal that reads "apiKey is the
 * redaction placeholder shown in API responses, not a credential — supply the
 * real value" contains none of those words, and the operator got
 * `500 {"error":"create firewall connector failed"}` — the actionable message
 * discarded by the very branch meant to deliver it. Every future validation
 * message has the same coin-flip, and the failure mode is silent: the check
 * works, the operator just cannot see why.
 *
 * Marking the intent on the error itself is the fix. The prose stays free to
 * change, and a message is never one adjective away from becoming a 500.
 */
export class ValidationError extends Error {
  /** Present so a cross-module/duck-typed check works even across bundles. */
  readonly operatorFacing = true;
  constructor(message: string) {
    super(message);
    this.name = "ValidationError";
  }
}

/** True for an error whose message is safe and useful to return to the caller. */
export function isValidationError(e: unknown): e is ValidationError {
  return Boolean(e) && typeof e === "object" && (e as any).operatorFacing === true;
}

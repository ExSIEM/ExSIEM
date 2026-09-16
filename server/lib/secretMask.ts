/**
 * ExSIEM — the one place that knows what a redaction placeholder looks like.
 *
 * WHY THIS EXISTS. Every credential-holding integration masks its secret on read
 * and then has to answer the same two questions on write:
 *
 *   UPDATE — the client posted the mask back. That means "I didn't touch this
 *            field", NOT "set the secret to ***".
 *   CREATE — the client posted the mask with no stored value behind it. There is
 *            nothing to keep, so the mask is not a credential and never will be.
 *
 * Eight modules answered the first question, each with its own spelling of the
 * placeholder written out as a literal at the comparison site:
 *
 *   "***"           azureEventHub, cloudTrailPoller, firewallConnectors,
 *                   ssoConfig, maxmindService, EDR collectors (in routes.ts)
 *   "***hidden***"  AI models (storage + routes), MISP configs, webhooks
 *   "••••••••"      SOAR connectors
 *
 * NONE of them answered the second. Measured against the real CloudTrail create
 * path, cloning a collector (GET shows "***", save as new, "***" is POSTed):
 *
 *   PROBE create with secretAccessKey='***' -> ACCEPTED
 *   PROBE stored (at rest)      = 8cda06edf535beba254cdfc2 [encrypted]
 *   PROBE decrypted credential  = "***"
 *
 * The collector then signs every AWS request with "***" while the API reports
 * `secretAccessKey: "***", hasSecretAccessKey: true` — byte-identical to a
 * correctly configured one. The operator has no way to tell them apart, which is
 * why this is refused at the door rather than left to fail at the next poll.
 *
 * That azureEventHub had the same defect on its UPDATE path, while six sibling
 * modules did not, is the argument for this module existing: a placeholder
 * spelled out by hand at nine call sites is a rule that only holds where someone
 * remembered it.
 */

/** Every placeholder spelling currently returned by an ExSIEM API. */
export const SECRET_MASKS = ["***", "***hidden***", "••••••••"] as const;

/** The placeholder new code should use. The others are kept for compatibility
 *  with clients (and stored rows) that already round-trip them. */
export const SECRET_MASK = "***";

/**
 * Is this value a redaction placeholder rather than a credential?
 *
 * Exact match only. A secret that merely *starts with* asterisks is a real
 * secret, and trimming or prefix-matching here would silently discard it.
 */
export function isSecretMask(value: unknown): boolean {
  return typeof value === "string" && (SECRET_MASKS as readonly string[]).includes(value);
}

/**
 * UPDATE semantics: drop every named field whose value is a placeholder, so it
 * reads as "not supplied" and the stored secret survives the write.
 *
 * Returns a copy — callers routinely hold on to the parsed request body.
 */
export function stripMaskedFields<T extends Record<string, any>>(patch: T, fields: readonly string[]): T {
  const out: Record<string, any> = { ...patch };
  for (const f of fields) {
    if (isSecretMask(out[f])) delete out[f];
  }
  return out as T;
}

/**
 * CREATE semantics: name the first field that is a placeholder, or null when the
 * input is clean. There is no stored value to fall back to on a create, so the
 * only honest outcomes are "refuse" or "store the mask as the credential".
 */
export function firstMaskedField(input: Record<string, any> | null | undefined, fields: readonly string[]): string | null {
  if (!input) return null;
  for (const f of fields) {
    if (isSecretMask(input[f])) return f;
  }
  return null;
}

/**
 * CREATE semantics, as an operator-actionable message. `null` when clean.
 *
 * The message says what to do, because the caller that hits this is usually a UI
 * or script that cloned an existing record and cannot tell a placeholder from a
 * credential by looking at it.
 */
export function maskedFieldError(
  input: Record<string, any> | null | undefined,
  fields: readonly string[],
): string | null {
  const f = firstMaskedField(input, fields);
  if (!f) return null;
  return `${f} is the redaction placeholder shown in API responses, not a credential — supply the real value (on an update, omit the field to keep the stored one)`;
}

/**
 * Nested form: the same CREATE check for a free-form bag such as `extraConfig`,
 * restricted to the keys that hold secrets.
 */
export function maskedConfigKey(
  config: Record<string, any> | null | undefined,
  isSecretKey: (key: string) => boolean,
): string | null {
  if (!config || typeof config !== "object") return null;
  for (const [k, v] of Object.entries(config)) {
    if (isSecretKey(k) && isSecretMask(v)) return k;
  }
  return null;
}

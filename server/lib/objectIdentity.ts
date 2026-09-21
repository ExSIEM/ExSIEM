/**
 * The identity of a stored object, kept distinct no matter how long its name is.
 *
 * WHAT WENT WRONG. Cloud-storage parsers carry the object name into a field
 * (`objectKey`, `blobName`, `objectName`) that the normalizer maps to
 * `file.path`, which is what `object_key` / `object_name` / `blob_name` resolve
 * through. Each of them clipped the name to 200 characters first — a sane row-
 * size and display bound, taken from the wrong end of the pipeline, because the
 * clipped text was then used as an IDENTITY.
 *
 * `Cloud Storage Mass File Download` counts DISTINCT objects. S3 keys are up to
 * 1024 bytes and routinely share a long prefix — `tenants/<uuid>/exports/
 * 2026/09/21/<uuid>/part-00000.parquet` is past 200 characters before the part
 * number. Every object under such a prefix clipped to the same 200 characters,
 * so a hundred distinct objects counted as ONE and the mass-download /
 * exfiltration rule never reached its threshold. An independent probe supplied
 * two 215-character keys differing only after character 200; both produced the
 * same group key (audit M-05).
 *
 * THE RULE. Text may be clipped. Identity may not. `canonicalObjectIdentity`
 * keeps both properties in one string: the first 200 characters, which is what
 * an analyst reads, and — only when something was clipped — a digest of the
 * WHOLE name appended, which is what makes two objects different. It is stable
 * (the same key always yields the same string, on every worker and every node,
 * with no shared state), bounded (226 characters at most), and collision-
 * resistant at 96 bits, so a grouped or distinct count over it is a count over
 * the real objects.
 *
 * Case: `resolveGroupKey` lowercases group keys, and the digest is lowercase
 * hex, so the suffix survives that fold intact. Two keys differing only in the
 * case of their first 200 characters still merge, exactly as before — that is
 * the deliberate, safe direction for a detector.
 */
import { createHash } from "node:crypto";

/** How much of the name is kept as readable text. */
export const OBJECT_IDENTITY_TEXT_MAX = 200;
/** Hex characters of SHA-256 appended when the name was clipped. 96 bits. */
export const OBJECT_IDENTITY_DIGEST_LEN = 24;
/** Marks the boundary: readable head, then the whole-name digest. */
export const OBJECT_IDENTITY_SEPARATOR = "…#";

/**
 * A bounded string that still identifies exactly one object.
 *
 * Short names — the overwhelming majority — are returned UNCHANGED, so nothing
 * that works today changes meaning, no digest is computed on the hot path, and
 * a rule or hunt written against a literal key still matches it.
 */
export function canonicalObjectIdentity(
  key: string,
  textMax: number = OBJECT_IDENTITY_TEXT_MAX,
): string {
  if (typeof key !== "string" || key.length <= textMax) return key;
  const digest = createHash("sha256").update(key, "utf8").digest("hex").slice(0, OBJECT_IDENTITY_DIGEST_LEN);
  return `${key.slice(0, textMax)}${OBJECT_IDENTITY_SEPARATOR}${digest}`;
}

/** True when this value carries a whole-name digest because it was clipped. */
export function isTruncatedObjectIdentity(value: string): boolean {
  return typeof value === "string"
    && new RegExp(`${OBJECT_IDENTITY_SEPARATOR}[0-9a-f]{${OBJECT_IDENTITY_DIGEST_LEN}}$`).test(value);
}

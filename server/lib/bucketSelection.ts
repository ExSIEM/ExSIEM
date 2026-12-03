/**
 * Which of a tenant's buckets serves a role — one rule for every reader.
 *
 * logStorageService.getBucketForTier honoured `isPrimary`; the tiering engine
 * (getColdBucket / getFrozenBucket) took `role = 'cold' LIMIT 1` with no
 * isPrimary filter and no ORDER BY, so with two cold buckets the warm→cold
 * export wrote into whichever row the heap returned first — not the one the
 * Storage Settings page marks Primary — and could change after a VACUUM.
 *
 * The rule: the primary bucket of the role; otherwise the first of the role in
 * the order given (callers pass newest first, as getLogStorageBuckets does).
 */
export interface RoleBucket { role?: string | null; isPrimary?: boolean | null }

export function pickBucketForRole<T extends RoleBucket>(buckets: readonly T[], role: string): T | null {
  return buckets.find((b) => b.role === role && b.isPrimary === true)
    ?? buckets.find((b) => b.role === role)
    ?? null;
}

/**
 * Deleting a storage bucket that archived objects still live in.
 *
 * `log_object_references.bucket_id` is `ON DELETE SET NULL`. Deleting a bucket
 * used to go straight through, so every cold/frozen object written into it
 * lost the only record of WHERE its bytes are (the directory, or the remote
 * endpoint and credentials). From then on:
 *
 *   - reads fell back to `COLD_EXPORT_DIR/<objectKey>`, found nothing, and the
 *     long-range search silently came back short;
 *   - the retention purge looked in that same fallback directory, got ENOENT,
 *     counted the object as erased, deleted its reference and reported it purged
 *     — while the real bytes stayed in the deleted bucket's directory or remote
 *     bucket, now referenced by nothing, so no later purge or erasure could
 *     ever reach them.
 *
 * So a bucket that any object reference still points at cannot be deleted. The
 * check and the delete run in one transaction holding the bucket row FOR
 * UPDATE: a tiering export inserting a reference to this bucket takes a KEY
 * SHARE lock on the same row (the foreign-key check), so it either committed
 * before we counted (and is counted) or waits for us and then fails its FK
 * check and rolls back with its source rows intact.
 */
import { eq, sql } from "drizzle-orm";
import { db } from "../db";
import { logObjectReferences, logStorageBuckets } from "@shared/schema";

export class BucketInUseError extends Error {
  readonly code = "EXSIEM_BUCKET_IN_USE";
  constructor(readonly bucketId: string, readonly objectCount: number, readonly byTier: Record<string, number>) {
    const tiers = Object.entries(byTier).map(([t, n]) => `${n} ${t}`).join(", ");
    super(
      `This bucket still holds ${objectCount} archived log object(s) (${tiers}). ` +
      `Deleting it would leave them with no recorded location — unreadable, and impossible for retention or erasure to delete. ` +
      `Keep the bucket until those objects have aged out (or have been purged), or move them first.`,
    );
  }
}

/** Delete the bucket row, or throw BucketInUseError when object references still point at it. */
export async function deleteBucketUnlessReferenced(id: string): Promise<void> {
  await db.transaction(async (tx: any) => {
    await tx.execute(sql`SELECT id FROM log_storage_buckets WHERE id = ${id} FOR UPDATE`);
    const rows = await tx
      .select({ tier: logObjectReferences.storageTier, n: sql<number>`count(*)::int` })
      .from(logObjectReferences)
      .where(eq(logObjectReferences.bucketId, id))
      .groupBy(logObjectReferences.storageTier);
    const byTier: Record<string, number> = {};
    let total = 0;
    for (const r of rows as Array<{ tier: string | null; n: number }>) {
      const n = Number(r.n) || 0;
      byTier[r.tier || "unknown"] = n;
      total += n;
    }
    if (total > 0) throw new BucketInUseError(id, total, byTier);
    await tx.delete(logStorageBuckets).where(eq(logStorageBuckets.id, id));
  });
}

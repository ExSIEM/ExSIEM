/**
 * The retained documents of ONE event, fetched when someone opens it.
 *
 * An archive search reads a narrow set of columns unless the query itself asks
 * for a document (parquetColdReader FAST_COLUMNS) — the payloads are the widest
 * columns in the file, and reading them for every scanned row is what made
 * historical search slow. So an ordinary archive result carries no payload, and
 * Log Search told the analyst "No raw payload retained" about events whose raw
 * line was sitting in the Parquet file (ExSIEM-ANALYST-004). Not fetched is not
 * the same as not retained.
 *
 * The answer here is one of four, and they are never merged:
 *
 *   retained      the documents, and the tier they came from
 *   not_retained  the event exists; nothing was kept for it
 *   not_found     no such event for this tenant (at this time, for an archive)
 *   unavailable   the archive could not be read completely — absence is unknown
 *
 * tests/an-archived-event-shows-its-evidence.test.ts
 */
import { sql } from "drizzle-orm";

export type EvidenceAnswer =
  | { state: "retained"; tier: string; rawPayload: unknown; normalizedPayload: unknown }
  | { state: "not_retained"; tier: string }
  | { state: "not_found" }
  | { state: "unavailable"; reason: string };

export interface EvidenceDeps {
  /** The row in the resident store, or null. */
  resident: (tenantId: string, id: string) => Promise<{ tier: string; raw: unknown; normalized: unknown } | null>;
  /** Archive rows in a time window, with both documents decoded. */
  archive: (tenantId: string, from: Date, to: Date) => Promise<{ rows: any[]; complete: boolean; reason?: string; tier?: string }>;
}

/** A stored document as a value: JSON text is parsed, empty is nothing. */
export function documentValue(v: unknown): unknown {
  if (v == null) return null;
  if (typeof v === "string") {
    const t = v.trim();
    if (!t) return null;
    if (t[0] === "{" || t[0] === "[") { try { return JSON.parse(t); } catch { return v; } }
    return v;
  }
  if (typeof v === "object" && !Array.isArray(v) && Object.keys(v as object).length === 0) return null;
  return v;
}

const answerFor = (tier: string, raw: unknown, normalized: unknown): EvidenceAnswer => {
  const rawPayload = documentValue(raw), normalizedPayload = documentValue(normalized);
  return rawPayload == null && normalizedPayload == null ? { state: "not_retained", tier } : { state: "retained", tier, rawPayload, normalizedPayload };
};

/** One second either side: archive timestamps are stored to the millisecond, a row's displayed time may be rounded. */
const ARCHIVE_SLACK_MS = 1_000;

export async function fetchLogEvidence(input: { tenantId: string; id: string; at?: Date | null }, deps: EvidenceDeps = liveDeps): Promise<EvidenceAnswer> {
  const hot = await deps.resident(input.tenantId, input.id);
  if (hot) return answerFor(hot.tier, hot.raw, hot.normalized);
  const at = input.at instanceof Date && Number.isFinite(input.at.getTime()) ? input.at : null;
  // Without the event's time there is no bounded place to look in the archive.
  if (!at) return { state: "not_found" };
  const read = await deps.archive(input.tenantId, new Date(at.getTime() - ARCHIVE_SLACK_MS), new Date(at.getTime() + ARCHIVE_SLACK_MS));
  const row = read.rows.find((r) => String(r?.id ?? "") === input.id);
  // The tier is the archive OBJECT's (cold or frozen), when every object covering
  // that instant agrees. The row's own `storage_tier` column is what the event
  // was when it was exported — "warm" — and is not where it is now.
  if (row) return answerFor(read.tier ?? "archive", row.raw_payload ?? row.rawPayload, row.normalized_payload ?? row.normalizedPayload);
  if (!read.complete) return { state: "unavailable", reason: read.reason ?? "the archive for that time could not be read completely" };
  return { state: "not_found" };
}

const ARCHIVE_ROW_LIMIT = 5_000;

export const liveDeps: EvidenceDeps = {
  async resident(tenantId, id) {
    const { db } = await import("../db");
    const res: any = await db.execute(sql`SELECT storage_tier, raw_payload, normalized_payload FROM security_logs WHERE tenant_id = ${tenantId} AND id = ${id} LIMIT 1`);
    const r = res?.rows?.[0] ?? res?.[0];
    return r ? { tier: String(r.storage_tier ?? "hot"), raw: r.raw_payload, normalized: r.normalized_payload } : null;
  },
  async archive(tenantId, from, to) {
    const { searchColdTier } = await import("../coldTierQuery");
    const r = await searchColdTier({ tenantId, startTime: from, endTime: to, limit: ARCHIVE_ROW_LIMIT, withNormalized: true, withRaw: true });
    const failed = (r.filesFailed ?? 0) + (r.remoteFilesFailed ?? 0);
    const complete = !r.truncated && !r.remoteTruncated && failed === 0;
    const reason = failed > 0 ? `${failed} archive object(s) for that time could not be read`
      : r.truncated || r.remoteTruncated ? `more than ${ARCHIVE_ROW_LIMIT.toLocaleString("en-US")} archived events share that second; this one was not among those read` : undefined;
    let tier: string | undefined;
    try {
      const { db } = await import("../db");
      const t: any = await db.execute(sql`SELECT DISTINCT storage_tier FROM log_object_references WHERE tenant_id = ${tenantId} AND min_timestamp <= ${to} AND max_timestamp >= ${from}`);
      const tiers = (t?.rows ?? t ?? []).map((x: any) => String(x.storage_tier));
      if (tiers.length === 1 && (tiers[0] === "cold" || tiers[0] === "frozen")) tier = tiers[0];
    } catch { /* the label is optional */ }
    return { rows: r.rows as any[], complete, reason, tier };
  },
};

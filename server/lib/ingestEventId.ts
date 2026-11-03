/**
 * A retried event keeps its id (audit 110 ING-18).
 *
 * Every refusal the ingest receivers give is batch-wide: HEC and OTLP have no
 * per-event accounting, the agent re-sends its whole spool segment, Fluent Bit
 * and Beats replay the whole request. So when ONE event of a batch is not
 * retained, the sender re-sends the events that were — and the shared pipeline
 * used to mint a fresh `randomUUID()` for each of them on every attempt. The
 * writer's `ON CONFLICT (id) DO NOTHING` (and the ack contract's own comment,
 * "re-sending the whole batch is safe — the write path is idempotent by event
 * id") then had nothing to collapse: a high-severity event, which the gate's
 * dedup deliberately never suppresses, was stored once per attempt.
 *
 * The id is therefore derived from the event itself, in a documented scope:
 *
 *   tenant · ingest surface · enrolled agent · source · event time (ms) ·
 *   message · the record as received (rawPayload) · its occurrence number
 *   among byte-identical records in the same request
 *
 * so the same bytes re-sent by the same sender land on the same row, while two
 * identical events inside one request stay two rows (the occurrence number
 * differs). What this does NOT make idempotent, stated rather than implied:
 *
 *   · a record that carries no time of its own — the receiver stamps it with
 *     the arrival time, which differs on the retry, so the retry is a new row;
 *   · two genuinely separate events identical in every one of the fields above
 *     (same sender time to the millisecond, same text, same record) arriving
 *     in DIFFERENT requests are treated as one event re-sent.
 *
 * A caller-assigned id (IngestableLog.id) always wins.
 *
 * Pure; no I/O.
 */
import { createHash } from "node:crypto";

export interface StableIdInput {
  timestamp: Date;
  source: string;
  message: string;
  rawPayload?: unknown;
  sourceAgentId?: string;
}

function recordText(v: unknown): string {
  if (v === undefined) return "";
  try { return JSON.stringify(v) ?? ""; } catch { return "[unserializable]"; }
}

/** A version-8 (RFC 9562 custom) UUID from the first 16 bytes of a digest. */
function uuidFromDigest(d: Buffer): string {
  const b = Buffer.from(d.subarray(0, 16));
  b[6] = (b[6] & 0x0f) | 0x80; // version 8
  b[8] = (b[8] & 0x3f) | 0x80; // RFC 4122 variant
  const h = b.toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

/**
 * A minter for one request: each call returns the next event's id, counting
 * byte-identical events so the n-th copy in the request gets its own id.
 * `scope` is the tenant, the ingest surface and the call-level agent id.
 */
export function stableIdMinter(
  scope: { tenantId: string; ingestSource: string; sourceAgentId?: string },
): (e: StableIdInput) => string {
  const seen = new Map<string, number>();
  return (e: StableIdInput): string => {
    const t = e.timestamp instanceof Date ? e.timestamp.getTime() : NaN;
    const content = createHash("sha256")
      .update(scope.tenantId).update("\0")
      .update(scope.ingestSource).update("\0")
      .update(e.sourceAgentId ?? scope.sourceAgentId ?? "").update("\0")
      .update(String(e.source ?? "")).update("\0")
      .update(Number.isFinite(t) ? String(t) : "no-time").update("\0")
      .update(String(e.message ?? "")).update("\0")
      .update(recordText(e.rawPayload))
      .digest();
    const key = content.toString("base64");
    const n = seen.get(key) ?? 0;
    seen.set(key, n + 1);
    return uuidFromDigest(createHash("sha256").update(content).update(`\0${n}`).digest());
  };
}

/** One stable id per event of a request, in order (stableIdMinter over the list). */
export function stableEventIds(
  events: readonly StableIdInput[],
  scope: { tenantId: string; ingestSource: string; sourceAgentId?: string },
): string[] {
  const mint = stableIdMinter(scope);
  return events.map(mint);
}

/**
 * The HTTP contract for a batch an ingest node forwarded (or tried to).
 *
 * A log shipper — Fluent Bit, Filebeat's http output, Vector, rsyslog omhttp —
 * treats any 2xx as an acknowledgement and advances past the batch. So the
 * status code IS the durability promise, and /api/logs/ingest was making it
 * wrong: in ingest-node mode without the PG queue it answered
 * `200 { accepted: result.forwarded }` whatever happened. Manager down, batch
 * parked in RAM: 200. Buffer full, spool off, oldest 10,000 events shed: 200.
 * `EXSIEM_MANAGER_URL` unset, nothing held anywhere: 200 with `accepted: 0`,
 * which no shipper reads as "resend". The shipper had no reason to retry, and
 * the loss was visible only on a metric the sender never sees.
 *
 * This maps what the forwarder actually did to what the sender must be told:
 *
 *   loss (dropped > 0), or nothing held at all   → 503 + Retry-After, retryable
 *   held only in this process's memory           → 202, durable:false
 *   held on the durable spool (or forwarded)     → 202 / 200, durable:true
 *
 * 202 rather than 200 for a held batch is deliberate: it is an ack (the node
 * has the events and will deliver them), but it is not the "stored" a 200 on
 * this route has always meant, and `durable` says which kind of held it is.
 *
 * Pure — no I/O, no clock — so the whole table is unit-testable and the route
 * is a three-line consumer of it.
 */

/** The subset of the forwarder's result the contract depends on. */
export interface ForwardOutcomeInput {
  forwarded: number;
  buffered: number;
  spooled: number;
  dropped: number;
  durable: boolean;
  error?: string;
  held?: boolean;
}

export interface IngestForwardBody {
  accepted: number;
  /** Aggregate kept for existing senders; equals `dropped` on the forward path. */
  rejected: number;
  buffered: number;
  spooled: number;
  dropped: number;
  durable: boolean;
  /** Re-send this batch. Same meaning as `retryAdvised` on the local path. */
  retryable: boolean;
  retryAdvised: boolean;
  forwarded: true;
  batchId: string;
  total: number;
  message?: string;
}

export interface IngestForwardOutcome {
  status: 200 | 202 | 503;
  /** Seconds, set only with a 503 — the forwarder's own retry cadence. */
  retryAfterSeconds?: number;
  body: IngestForwardBody;
}

/** How long a shipper should hold a refused batch: the forwarder retries its buffer every 30 s. */
export const FORWARD_RETRY_AFTER_SECONDS = 30;

export function ingestForwardOutcome(
  result: ForwardOutcomeInput,
  ctx: { batchId: string; total: number },
): IngestForwardOutcome {
  const base = {
    accepted: result.forwarded,
    buffered: result.buffered,
    spooled: result.spooled,
    dropped: result.dropped,
    durable: result.durable,
    forwarded: true as const,
    batchId: ctx.batchId,
    total: ctx.total,
  };

  // Loss, or a failure with nothing held on this node (unconfigured manager,
  // caller-holds contract): the only honest answer is "not accepted, try again".
  // A 503 is what every shipper already knows how to retry.
  const nothingHeld = !!result.error && result.held === false;
  if (result.dropped > 0 || nothingHeld) {
    return {
      status: 503,
      retryAfterSeconds: FORWARD_RETRY_AFTER_SECONDS,
      body: {
        ...base,
        rejected: result.dropped,
        retryable: true,
        retryAdvised: true,
        message: result.dropped > 0
          ? `Ingest node could not hold ${result.dropped} event(s) (manager unreachable, forward buffer full, durable spool ${result.spooled > 0 ? "full" : "off or unavailable"}); re-send this batch`
          : `Ingest node could not forward or hold this batch (${result.error}); re-send it`,
      },
    };
  }

  // Held for later delivery. Ack it (the node owns the events now) but say
  // which kind of held: on disk survives a crash, in memory does not.
  if (result.error) {
    return {
      status: 202,
      body: {
        ...base,
        rejected: 0,
        retryable: false,
        retryAdvised: false,
        message: result.durable
          ? "Manager unreachable; batch held on the durable forward spool and will be delivered"
          : "Manager unreachable; batch held in memory only (INGEST_SPOOL_ENABLED is off) — at risk if this node restarts before the manager returns",
      },
    };
  }

  return { status: 200, body: { ...base, rejected: 0, retryable: false, retryAdvised: false } };
}

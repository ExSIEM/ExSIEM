/**
 * What a HEC or OTLP sender is told about a batch ExSIEM did not durably hold.
 *
 * `/api/logs/ingest` learned this lesson already: the status code IS the
 * durability promise, because every shipper treats a 2xx as an acknowledgement
 * and advances past the batch. That route names its two rejection classes
 * separately (`policyDropped` vs `backpressureDropped`) and sets `retryAdvised`
 * on the second — and the ingest-node forward path maps the same distinction
 * through `ingestForwardResponse.ts`. The two BIGGEST third-party ingest
 * surfaces bypassed both (audit 2.1339.0 M-02, M-03):
 *
 *   · HEC awaited the pipeline and then always answered
 *     `200 {"text":"Success","code":0}` — Splunk's unambiguous "I have it" —
 *     even when every event had been shed by a saturated writer.
 *   · OTLP/HTTP derived `partialSuccess` from the AGGREGATE dropped count and
 *     labelled all of it "records dropped by ExSIEM noise filter", at HTTP 200.
 *     In OTLP, `partialSuccess.rejectedLogRecords` means "rejected on purpose
 *     and resending will not help" — the exporter records the loss and moves
 *     on. Applying it to a backpressure drop tells the exporter to throw away
 *     data ExSIEM asked it to resend, and blames a noise filter that never ran.
 *
 * Both protocols already have a retryable vocabulary, so use theirs:
 *
 *   Splunk HEC  · code 9 "server is busy" at HTTP 503. Splunk's own indexer
 *                 answers exactly this when its queues block, so every HEC
 *                 sender (the Splunk logging drivers, Fluentd/Fluent Bit
 *                 splunk_hec, Vector's splunk_hec_logs sink, the OTel Splunk
 *                 exporter) already retries it with backoff.
 *   OTLP/HTTP   · HTTP 503 with Retry-After. The spec's retryable answer is a
 *                 non-2xx status, NOT a 200 partialSuccess; exporters retry
 *                 503/429 and honour Retry-After.
 *
 * Policy drops keep their old shape on both: those events were evaluated and
 * judged, resending them resends noise, and the sender must NOT hold its cursor
 * over them.
 *
 * Pure — no I/O, no clock — so the whole table is unit-testable and each route
 * is a two-line consumer of it.
 *
 * #StumpIndustriesLLC;)
 */

/** The subset of a `processIngestedLogs` result this contract depends on. */
export interface IngestAckInput {
  accepted: number;
  /** Aggregate: policyDropped + backpressureDropped. */
  dropped: number;
  /** Evaluated and deliberately discarded (noise filter / suppression). Never re-send. */
  policyDropped: number;
  /** NOT held (writer lane saturated, durable spool off, forward buffer shed). Re-send. */
  backpressureDropped: number;
  total: number;
}

/** How long a sender should hold a refused batch before retrying. */
export const INGEST_BUSY_RETRY_AFTER_SECONDS = 5;

/** Splunk HEC response codes. 0 = Success, 9 = "Server is busy" (the retryable one). */
export const HEC_CODE_SUCCESS = 0;
export const HEC_CODE_SERVER_BUSY = 9;

export interface HecAckOutcome {
  status: 200 | 503;
  /** Seconds, set only with a 503. */
  retryAfterSeconds?: number;
  body: {
    text: string;
    code: number;
    accepted: number;
    /** Aggregate, kept for senders that already read it. */
    dropped: number;
    policyDropped: number;
    backpressureDropped: number;
    /** Re-send this batch. Same meaning as `retryAdvised` on /api/logs/ingest. */
    retryAdvised: boolean;
  };
}

/**
 * The Splunk-shaped answer for one HEC batch.
 *
 * A batch with ANY backpressure loss is refused whole: HEC's envelope has no
 * per-event accounting, so there is no way to tell a sender "keep events 1-40,
 * re-send 41-50". Re-sending the whole batch is safe within the scope
 * lib/ingestEventId.ts documents: each event's row id is derived from the
 * event (tenant, surface, source, the sender's time, message, record), so the
 * writer's ON CONFLICT (id) collapses a re-sent event onto the row its first
 * attempt stored. (Until audit 110 ING-18 this comment claimed it while the
 * pipeline minted a random UUID per attempt.) An event that carries no time of
 * its own is stamped on arrival, and its re-send is a new row.
 */
export function hecAckOutcome(result: IngestAckInput): HecAckOutcome {
  const base = {
    accepted: result.accepted,
    dropped: result.dropped,
    policyDropped: result.policyDropped,
    backpressureDropped: result.backpressureDropped,
  };
  if (result.backpressureDropped > 0) {
    return {
      status: 503,
      retryAfterSeconds: INGEST_BUSY_RETRY_AFTER_SECONDS,
      body: {
        text: `Server is busy: ${result.backpressureDropped} of ${result.total} event(s) were not retained (ingest writer saturated, durable spool off or full). Re-send this batch.`,
        code: HEC_CODE_SERVER_BUSY,
        ...base,
        retryAdvised: true,
      },
    };
  }
  return { status: 200, body: { text: "Success", code: HEC_CODE_SUCCESS, ...base, retryAdvised: false } };
}

/** Which OTLP signal is being answered — it names the count field in partialSuccess. */
export type OtlpSignal = "logs" | "metrics" | "traces";

const OTLP_REJECTED_FIELD: Record<OtlpSignal, string> = {
  logs: "rejectedLogRecords",
  metrics: "rejectedDataPoints",
  traces: "rejectedSpans",
};

const OTLP_UNIT: Record<OtlpSignal, string> = {
  logs: "log record",
  metrics: "data point",
  traces: "span",
};

export interface OtlpAckOutcome {
  status: 200 | 503;
  retryAfterSeconds?: number;
  /** The ExportXServiceResponse body (200), or the retryable refusal body (503). */
  body: any;
}

/**
 * The OTLP-shaped answer for one export.
 *
 *   backpressure loss → 503 + Retry-After. Retryable, per the spec; the body
 *                       carries the count and the real reason so an operator
 *                       reading the exporter's error log sees "not retained",
 *                       not "noise filter".
 *   policy loss only  → 200 with partialSuccess.rejected<X> — which is what
 *                       partialSuccess is FOR: records the receiver rejected
 *                       and will not accept on a retry.
 *   no loss           → 200 with an empty partialSuccess (full success).
 */
export function otlpAckOutcome(result: IngestAckInput, signal: OtlpSignal): OtlpAckOutcome {
  const unit = OTLP_UNIT[signal];
  if (result.backpressureDropped > 0) {
    return {
      status: 503,
      retryAfterSeconds: INGEST_BUSY_RETRY_AFTER_SECONDS,
      body: {
        code: 14, // gRPC UNAVAILABLE, the status OTLP maps a retryable refusal to
        message:
          `ExSIEM did not retain ${result.backpressureDropped} of ${result.total} ${unit}(s): the ingest writer is saturated ` +
          `and the durable spool is off or full. This is not a filtering decision — re-send this export.`,
        retryable: true,
        accepted: result.accepted,
        rejected: result.backpressureDropped,
        policyDropped: result.policyDropped,
        backpressureDropped: result.backpressureDropped,
      },
    };
  }
  if (result.policyDropped > 0) {
    return {
      status: 200,
      body: {
        partialSuccess: {
          [OTLP_REJECTED_FIELD[signal]]: String(result.policyDropped),
          errorMessage: `${result.policyDropped} ${unit}(s) dropped by the ExSIEM noise filter — deliberate, do not re-send`,
        },
      },
    };
  }
  return { status: 200, body: { partialSuccess: {} } };
}

/**
 * Write the OTLP answer for one export. Keeps the three route bodies in
 * server/routes.ts to a single line each, so the table above is the only place
 * the decision is made — and the only place to change it.
 */
export function sendOtlpAck(res: any, result: IngestAckInput, signal: OtlpSignal, warn?: (msg: string) => void): void {
  const outcome = otlpAckOutcome(result, signal);
  if (outcome.retryAfterSeconds) res.set("Retry-After", String(outcome.retryAfterSeconds));
  if (outcome.status !== 200) {
    warn?.(`[OTLP] ${signal} export refused: ${result.backpressureDropped} of ${result.total} record(s) not retained — answering 503`);
  }
  res.status(outcome.status).json(outcome.body);
}

/**
 * The shared ingest pipeline every receiver runs (Beats, HEC, OTLP, the agent,
 * Fluent Bit, the OCSF importer, cloud pollers, the file tailer):
 * ingest-node forward → gate → batch writer / durable queue → Kafka → AI classifier.
 *
 * Moved out of server/routes.ts whole into the routes/ split (2.1403.0): routes.ts is past the
 * module-size ratchet's baseline, and the Assessment 110 acknowledgement fixes
 * (ING-01 dedup release, ING-13 chunking, ING-18 stable ids, ING-19 time
 * validity) grew this function. routes.ts re-exports it, so every importer is
 * unchanged.
 */
import { createChildLogger } from "../logger";
import { gateLog, countsTowardDetection, recordScoreText, releaseDedupReservation, type DedupReservation } from "../logGate";
import { stableEventIds } from "../lib/ingestEventId";
import { receivedRowColumns } from "../lib/pushIngestRow";
import { shouldForwardLogs, forwardSpoolEnabled, forwardLogsToManager } from "../ingestForwarder";
import { enqueueToIngestQueue, ingestQueueEnabled } from "../ingestQueue";
import { batchLogWriter } from "../batchLogWriter";
import { kafka } from "../kafkaClient";
import { aiClassifier } from "../aiStreamClassifier";

const pipelineLog = createChildLogger("routes");

// Throttled reporter for the fire-and-forget Kafka raw-log publish (feeds the
// ClickHouse path). It used to be `.catch(() => {})` — a sustained broker outage
// silently diverged the Postgres and ClickHouse stores with zero visibility.
let _kafkaDropWarnAt = 0;
let _kafkaDropCount = 0;
export function reportKafkaPublishDrop(err: any, batchLen: number): void {
  _kafkaDropCount += batchLen;
  const now = Date.now();
  if (now - _kafkaDropWarnAt >= 30_000) {
    _kafkaDropWarnAt = now;
    pipelineLog.warn(`Kafka raw-log publish failing — ClickHouse path may be dropping events (~${_kafkaDropCount} since last notice): ${err?.message ?? String(err)}`);
    _kafkaDropCount = 0;
  }
}

/** Events per microtask burst in processIngestedLogs before a setImmediate yield (ING-13). */
const INGEST_PIPELINE_CHUNK = Math.max(1, parseInt(process.env.INGEST_PARSE_CHUNK ?? "50", 10) || 50);

export interface IngestableLog {
  timestamp: Date; source: string; level: "error" | "warn" | "info" | "debug";
  category: string; message: string; rawPayload: any;
  // The record's own typed fields, as the receiver read them from the sender's
  // structured record (an ECS source.ip in a Beats document, a HEC event field,
  // an OTLP attribute, CloudTrail's sourceIPAddress). They win their columns;
  // the gate's parse of the message fills what the record left empty, and the
  // two documents merge leaf by leaf (receivedRowColumns, Ingest D4 in
  // docs/EXNORM.md). Never the sender's own address: that is `posterIp`.
  sourceIp?: string; user?: string; destinationIp?: string;
  port?: number; protocol?: string; action?: string;
  iocs?: string[];
  normalizedPayload?: any;
  // The sender's own address (the shipper's TCP peer, the HTTP poster, the
  // OTLP exporter): a fallback behind the record's and the parser's source
  // address, never a structured source (D6) — a Beats shipper's address on
  // every event it forwards would label every SSH failure with the log host.
  posterIp?: string;
  // Optional caller-assigned UUID for the persisted security_logs row. When set,
  // processIngestedLogs uses it instead of minting one internally, so the caller
  // can pre-link the event elsewhere (e.g. an agent-detection alert's
  // source_log_ids / log_offense_mapping) to the exact stored row — otherwise the
  // promoted alert/offense has no pivot back to the triggering event (F-002).
  id?: string;
  // Enrolled agent UUID for agent-origin events. Carried through to the stored
  // security_logs row (source_agent_id) so analysts can pivot from an event to
  // the enrolled endpoint/health/owner and chain-of-custody is preserved. NULL
  // for non-agent surfaces (HTTP/OTLP/syslog).
  sourceAgentId?: string;
  // Canonical syslog parse for an AGENT-RELAYED syslog line (F-003). When set,
  // processIngestedLogs PREFERS these over the gate's re-derivation so a syslog
  // line is stored identically whether it arrived on the direct listener or via
  // the agent relay (category / parserUsed / protocol / facility / severity /
  // appName / hostname parity). Without this the gate re-parses the header-stripped
  // message and yields category=security/parser=raw instead of syslog/syslog3164.
  syslog?: {
    category: string; parserUsed: string; protocol: string;
    facility: number; severity: number; appName: string; hostname: string;
  };
}

/** Run normalized logs through the standard pipeline (ingest-node forward →
 *  gate → batch writer → Kafka → AI classifier). Shared so every ingestion
 *  surface behaves identically. */
export async function processIngestedLogs(
  logs: IngestableLog[], tenantId: string, batchId: string, ingestSource: string,
  sourceAgentId?: string,
): Promise<{
  accepted: number;
  dropped: number;
  /** Events the GATE deliberately discarded (noise filter / suppression). The
   *  event was evaluated and judged not worth storing — it is NOT lost work, and
   *  a poller must NOT hold its cursor over these or it re-reads the same window
   *  forever, duplicating everything it did accept. */
  policyDropped: number;
  /** Events the writer could NOT hold (lane saturated, durable spool off). These
   *  ARE lost unless re-read, so a poller MUST hold its cursor over them. */
  backpressureDropped: number;
  forwarded?: number;
  total: number;
}> {
  // INGEST_QUEUE_MODE=pg replaces the single-manager HTTP forward with a durable
  // Postgres queue drained by any node (sub-phase 2). When it's on, we still gate
  // locally (same rules, same UUID, same kafka/AI enrichment) but land the finished
  // rows in ingest_queue instead of the in-process batch writer — so the persist
  // step is durable + horizontally drainable and the ingestForwarder SPOF is retired.
  const useQueue = ingestQueueEnabled();
  if (shouldForwardLogs() && !useQueue) {
    // A failed forward is durable only with the spool on. Beats has an ACK
    // contract: acknowledging events that sit in this process's memory lets
    // Filebeat advance its registry past them, and a restart loses them. So for
    // Beats without a spool, do NOT buffer and report the batch as not held —
    // the receiver refuses the ACK and the shipper replays. Every other surface
    // has no replay, so the in-memory buffer stays their (best) copy.
    const bufferOnFailure = !(ingestSource === "beats" && !forwardSpoolEnabled());
    const result = await forwardLogsToManager(logs as any, tenantId, { bufferOnFailure });
    // Loss on this path is either everything not forwarded (nothing held: the
    // Beats no-spool contract, or no manager configured) or what the buffer
    // shed to make room (spool off or full) — the forwarder now reports the
    // latter per call, so syslog/HEC/OTLP/agent surfaces on an ingest node see
    // overflow loss in backpressureDropped too, not only the HTTP route (M-10).
    const notHeld = result.held === false ? logs.length - result.forwarded : (result.dropped ?? 0);
    return { accepted: result.forwarded, dropped: notHeld, policyDropped: 0, backpressureDropped: notHeld, forwarded: result.forwarded, total: logs.length };
  }
  let accepted = 0, dropped = 0, policyDropped = 0, backpressureDropped = 0;
  const kafkaBatch: import('../kafkaClient').RawLogMessage[] = [];
  const queueRows: any[] = [];
  // Dedup windows the gate opened for rows queued for the durable insert: if
  // that insert throws, nothing in this call was retained, so every one is
  // closed again before the error propagates (audit 110 ING-01).
  const queueReservations: DedupReservation[] = [];
  // Dedup windows of rows the gate has passed but the writer has not yet
  // accepted — closed if anything throws before it does.
  const inFlight = new Set<DedupReservation>();
  // A retried event keeps its id (audit 110 ING-18): derived from the event,
  // so a whole-batch re-send lands on the rows the first attempt stored and the
  // writer's ON CONFLICT (id) collapses it. lib/ingestEventId.ts states the scope.
  const stableIds = stableEventIds(logs, { tenantId, ingestSource, sourceAgentId });
  const processOne = async (log: IngestableLog, idx: number) => {
    // A file_watch line comes from a file the operator picked by hand; the gate's
    // security-score heuristic is for firehose sources deciding what to keep. See
    // GateOptions.curated — noise patterns, tenant rules, dedup and the hard EPS
    // block still apply; only the score-based drops are skipped.
    const gate = await gateLog(log.message, log.source, log.level, log.category, tenantId,
      { ...(ingestSource === "file_watch" ? { curated: true } : {}), identity: stableIds[idx],
        counted: countsTowardDetection(log.category, (log as any).action), scoreText: recordScoreText(log.rawPayload) });
    if (gate.action === 'drop') { dropped++; policyDropped++; return; }
    if (gate.dedupReservation) inFlight.add(gate.dedupReservation);
    accepted++;
    // F-003: for an agent-relayed syslog line, prefer the canonical syslog parse
    // (computed from the PRI-intact raw line, matching the direct listener) over
    // the gate's re-derivation from the header-stripped message.
    const sc = log.syslog;
    const rp = { ...(log.rawPayload as any), parserUsed: sc?.parserUsed ?? gate.parserUsed, gateReason: gate.reason,
      // Carry the parser's hostname/application into rawPayload (there is no
      // first-class column for either). The syslog path already stashes these; this
      // HTTP/OTLP/agent path dropped them, so the SAME log line yielded a row with
      // hostname/application over syslog but a row missing them via /api/agents/logs.
      hostname: sc?.hostname ?? gate.parsedFields.hostname ?? (log.rawPayload as any)?.hostname,
      application: sc?.appName ?? gate.parsedFields.application ?? (log.rawPayload as any)?.application,
      // Facility/severity/appName parity with the direct syslog path's rawPayload.
      ...(sc ? { facility: sc.facility, severity: sc.severity, appName: sc.appName } : {}),
      // The product the parser read this as (see sourceIdentities in the rule
      // engine): `source` on the row is who sent it, and a rule that names the
      // product has to be able to find it.
      ...(gate.parsedFields.source && gate.parsedFields.source !== log.source ? { parsedSource: gate.parsedFields.source } : {}),
      originalMessage: (gate.message && log.message && gate.message !== log.message) ? log.message : undefined };
    // One stable UUID per log, shared by the row we insert (PG + ClickHouse) AND
    // the AI classifier, so the classifier's ClickHouse enrichment update targets
    // this exact row. Honor a caller-assigned id (F-002): the agent-detection
    // path pre-mints the id so its promoted alert/offense can reference this
    // exact stored row. Otherwise the id is the event's own (ING-18, above).
    const logId = log.id ?? stableIds[idx];
    // A converter can hand over a finite-but-unrepresentable time (OTLP
    // timeUnixNano 1e100 → Invalid Date). The writer repairs ITS copy, but the
    // Kafka publish below read the original and threw RangeError after the row
    // was already enqueued — an error answered for a retained event (ING-19).
    const timestamp = log.timestamp instanceof Date && !Number.isNaN(log.timestamp.getTime()) ? log.timestamp : new Date();
    // Ingest D4 (docs/EXNORM.md): the record's own typed fields win their
    // columns, the parser fills what the record left empty, the two documents
    // merge leaf by leaf, the sender's address is a fallback, and an
    // agent-relayed syslog line keeps its canonical header parse (F-003) —
    // receivedRowColumns, on the merge the generic and batch routes share. The
    // gate's parse used to win here (`gate.parsedFields.x ?? log.x`), so a
    // conflicting address in a Beats, HEC, OTLP or agent record's text silently
    // replaced the address the record itself carried.
    const cols = receivedRowColumns(log, gate);
    const entry = {
      id: logId,
      tenantId, source: log.source, timestamp,
      ...cols,
      sourceAgentType: ingestSource,
      // Preserve the enrolled agent UUID end to end (per-log override wins, else
      // the call-level agent id) so agent-origin rows retain source_agent_id for
      // attribution/chain-of-custody instead of landing NULL.
      sourceAgentId: (log as any).sourceAgentId ?? sourceAgentId,
      ingestBatchId: batchId,
      rawPayload: rp,
    };
    if (useQueue) {
      queueRows.push(entry);
      if (gate.dedupReservation) { inFlight.delete(gate.dedupReservation); queueReservations.push(gate.dedupReservation); }
    } else if (!batchLogWriter.enqueue(entry as any)) {
      // Ingest lane saturated and the durable spool is off — the event was NOT
      // held. Count it as dropped (not accepted) so the caller (OTLP/HTTP) can
      // signal backpressure and the source retries instead of being told the
      // batch fully succeeded. The retry is idempotent by id (ING-18), and the
      // dedup window this event opened is closed, so the retry is not dropped
      // as a "duplicate" of an event that was never stored (ING-01).
      if (gate.dedupReservation) { inFlight.delete(gate.dedupReservation); releaseDedupReservation(gate.dedupReservation); }
      accepted--; dropped++; backpressureDropped++;
      return;
    } else if (gate.dedupReservation) {
      inFlight.delete(gate.dedupReservation);
    }
    // The writer may have clamped an implausible time on its copy; publish the
    // time that was actually stored.
    const storedAt = (entry as any).timestamp instanceof Date && !Number.isNaN((entry as any).timestamp.getTime()) ? (entry as any).timestamp : timestamp;
    // OPS-12: a line the Go lane PUNTED back here was published once already;
    // republishing it raw sent it straight back to Go (which punts unclaimed
    // lines again) — a feedback loop. And the id travels with the line, so the
    // Go writer stores this event under the id Node stored it under.
    if (ingestSource !== "kafka-punt") {
      kafkaBatch.push({ tenantId, line: gate.message, receivedAt: storedAt.toISOString(), ingestSource, id: logId });
    }
    aiClassifier.enqueueFireAndForget({
      id: logId, tenantId, message: gate.message, level: gate.level,
      source: log.source, category: cols.category, sourceIp: cols.sourceIp,
    });
  };
  try {
    // Bounded chunks with a macrotask yield between them (audit 110 ING-13).
    // One Promise.all over the whole batch ran every event's synchronous
    // parse + score back-to-back in the microtask queue: on the cached-rule,
    // known-parser hot path a 10 000-event OTLP/HEC/agent batch finished before
    // a single timer, socket accept or health probe was serviced. The generic
    // route already chunked; this is the pipeline every other receiver shares.
    for (let i = 0; i < logs.length; i += INGEST_PIPELINE_CHUNK) {
      const end = Math.min(logs.length, i + INGEST_PIPELINE_CHUNK);
      const chunk: Promise<void>[] = [];
      for (let j = i; j < end; j++) chunk.push(processOne(logs[j], j));
      await Promise.all(chunk);
      if (end < logs.length) await new Promise<void>((r) => setImmediate(r));
    }
    // Durable enqueue is awaited: if Postgres is down it THROWS, so the caller
    // backpressures its source (HTTP 503 / syslog pause) rather than dropping.
    if (useQueue && queueRows.length > 0) await enqueueToIngestQueue(queueRows);
  } catch (err) {
    // Nothing queued for the durable insert was retained, and no row still in
    // flight was accepted: close their dedup windows so the sender's retry is
    // stored rather than suppressed (ING-01). Rows the writer already accepted
    // keep theirs.
    for (const r of queueReservations) releaseDedupReservation(r);
    for (const r of inFlight) releaseDedupReservation(r);
    throw err;
  }
  if (kafkaBatch.length > 0) kafka.publishRawLogBatch(kafkaBatch).catch((e) => reportKafkaPublishDrop(e, kafkaBatch.length));
  return { accepted, dropped, policyDropped, backpressureDropped, total: logs.length };
}

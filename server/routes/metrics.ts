/**
 * Prometheus /metrics endpoint (Phase-0 sub-phase 3; also the Tier-4 metrics item).
 *
 * Exposes the zero-drop SLO and ingest-pipeline gauges in Prometheus text format.
 * The headline series is `exsiem_ingest_dropped_total` — its SLO target is 0:
 * valid security logs are never dropped for performance. Disk-full evictions (the
 * one sanctioned physical loss) are surfaced separately and loudly as
 * `exsiem_ingest_spool_evicted_total` so they can't hide.
 *
 * Flag: METRICS_ENABLED (default off ⇒ 404, endpoint absent). METRICS_TOKEN
 * adds a Bearer gate for scrapers on an untrusted network — enabling metrics
 * with no token is refused at boot (server/securityHardening.ts) unless
 * METRICS_ALLOW_UNAUTHENTICATED=true is set explicitly (2.1366.0 review, LOW).
 *
 * #StumpIndustriesLLC;)
 */

import { Request, Response } from "express";
import { timingSafeEqual } from "crypto";
import { getIngestMetrics, getCapacityState } from "../capacityMonitor";
import { batchLogWriter } from "../batchLogWriter";
import { clickhouse } from "../clickhouseClient";
import { getIngestQueueStats } from "../ingestQueue";
import { getCorrelationBackpressure, getCandidateCapSuppressions } from "../realtimePipeline";
import { getSweepCoverageGaps } from "../sweepCoverage";
import { getIngestQueueDrainStats } from "../ingestQueueDrain";
import { getThresholdCounterStats } from "../thresholdCounters";
import { isReplicaConfigured, isReplicaHealthy } from "../db";
import { getDurableAuditWriteFailures } from "../security";
import { getForwardBufferDropped } from "../ingestForwarder";
import { getWorkerRecycles, getFleetIngestTotals, getClusterStats } from "../cluster";
import { trippedBreakerCount } from "../lib/circuitBreaker";
import { getOtlpExportStats } from "../otlpExporter";
import { getNotificationsSuppressed } from "../realtimePipeline";
import { getOffenseStormStats, getAiInsightBroadcastsSuppressed } from "../offenseStormBreaker";
import { getBladeOffensesSuppressed } from "../uebaEngine";

export function metricsEnabled(): boolean {
  return process.env.METRICS_ENABLED === "true";
}

const STATES = ["healthy", "backing_up", "spilling", "critical"] as const;

function line(name: string, help: string, type: "counter" | "gauge", value: number, labels = ""): string {
  return `# HELP ${name} ${help}\n# TYPE ${name} ${type}\n${name}${labels} ${value}\n`;
}

export function renderPrometheus(): string {
  const m = getIngestMetrics();
  const bw = batchLogWriter.getStats();
  const q = getIngestQueueStats();
  const d = getIngestQueueDrainStats();

  // NODE-WIDE, not this-worker. `/metrics` is served by every worker and the
  // kernel load-balances the scrape across all of them (SO_REUSEPORT), so
  // publishing `batchLogWriter.getStats()` raw meant each scrape reported an
  // arbitrary worker's counters as if they were the node's. Two consequences,
  // both silent: the SLO series `exsiem_ingest_dropped_total` could report 0
  // while another worker was dropping events, and every counter jittered up and
  // down between scrapes — which Prometheus reads as a counter RESET, so
  // rate()/increase() on any of these produced nonsense.
  //
  // In single-process mode there is no IPC and no fleet, so `available` is false
  // and the local stats already are the whole node.
  const fleet = getFleetIngestTotals();

  // Ingest-node forward-buffer loss. An ingest node forwards to the manager and
  // never touches batchLogWriter, so the batch-writer counters do not observe it:
  // when the manager was unreachable its 50k in-memory buffer overflowed, valid
  // logs were shed, and `exsiem_ingest_dropped_total` — the series documented as
  // the zero-drop SLO — kept reporting 0. It is therefore part of the node's drop
  // total below (the two paths are mutually exclusive per deployment mode, so
  // there is no double count), which makes an existing zero-drop alert fire on an
  // ingest node too; it is also published on its own series so the cause is
  // identifiable rather than merely visible.
  // Fleet-summed like every other counter here, NOT this worker's local value:
  // /metrics is served by whichever worker the kernel picks, so a per-worker
  // number would jitter between scrapes and Prometheus would read the dips as
  // counter resets. Falls back to the local counter in single-process mode,
  // where the local value already IS the node.
  const fwdDropped = fleet.available ? fleet.forwardDropped : getForwardBufferDropped();

  // The node's total loss = batch-writer drops + ingest-node forward-buffer
  // overflow. One number, so a single zero-drop alert covers every node role.
  const batchDropped  = fleet.available ? fleet.totalDropped        : m.droppedTotal;
  const nodeDropped   = batchDropped + fwdDropped;
  const nodeEvicted   = fleet.available ? fleet.spoolDroppedDiskFull : m.spoolEvictedTotal;
  const nodeSpoolBytes= fleet.available ? fleet.spoolBytes          : m.spoolBytes;
  const nodeEps       = fleet.available ? fleet.eventsPerSecond     : m.eventsPerSecond;
  const nodeEnqueued  = fleet.available ? fleet.totalEnqueued       : bw.totalEnqueued;
  const nodeWritten   = fleet.available ? fleet.totalWritten        : bw.totalWritten;
  const nodeSpooled   = fleet.available ? fleet.totalSpooled        : bw.totalSpooled;
  let out = "";

  // ── The SLO ────────────────────────────────────────────────────────────────
  out += line("exsiem_ingest_dropped_total",
    "Valid security logs dropped for performance, node-wide across all workers (includes ingest-node forward-buffer overflow). SLO target: 0 (zero-drop).",
    "counter", nodeDropped);
  out += line("exsiem_forward_buffer_dropped_total",
    "Valid security logs dropped by an ingest node because its in-memory forward buffer to the manager overflowed (manager unreachable or node unenrolled).",
    "counter", fwdDropped);
  out += line("exsiem_ingest_spool_evicted_total",
    "Logs evicted by a physically-full disk spool — the only sanctioned loss.",
    "counter", nodeEvicted);

  // ── Backlog depth ────────────────────────────────────────────────────────
  // NOT summed across workers: ingest_queue is a single shared Postgres table,
  // so every worker reads the same depth. Summing it would multiply the backlog
  // by the worker count and fire capacity alerts that nothing is behind.
  out += line("exsiem_ingest_queue_depth",
    "Rows in the durable ingest_queue awaiting cross-node drain (shared table — not per-worker).",
    "gauge", m.queueDepth);
  out += line("exsiem_ingest_spool_bytes",
    "Bytes currently held in the durable on-disk ingest spool, summed over live workers.",
    "gauge", nodeSpoolBytes);
  // Correlation owed by drained rows (2.1313.0 audit, M-11). Shared tables,
  // like the queue depth: every worker reads the same numbers, so they are not
  // summed. Both stay 0 until the first sweep samples them (queue mode only).
  out += line("exsiem_correlation_outbox_pending",
    "Drained logs stored in security_logs whose correlation has not yet succeeded and will be retried (shared table — not per-worker).",
    "gauge", d.correlationOutbox?.pending ?? 0);
  out += line("exsiem_correlation_outbox_dead",
    "Drained logs whose correlation exhausted INGEST_CORRELATION_MAX_ATTEMPTS and was parked in correlation_outbox_dead — stored but never detected on (shared table).",
    "gauge", d.correlationOutbox?.dead ?? 0);

  // ── Rates ────────────────────────────────────────────────────────────────
  out += line("exsiem_ingest_events_per_second",
    "Events per second through the batch writer, node-wide (sliding 60s).", "gauge", nodeEps);
  out += line("exsiem_ingest_enqueue_rate",
    "Events per second entering the pipeline (last sample).", "gauge", m.enqueueRate);
  out += line("exsiem_ingest_drain_rate",
    "Rows per second the queue drain is moving (last sample).", "gauge", m.drainRate);
  out += line("exsiem_ingest_drain_lanes",
    "Active drain lanes (elastic: rises under backlog).", "gauge", m.drainLanes);

  // How many workers the totals above are assembled from. 0 = single-process
  // (the numbers are local and complete). A drop here explains a counter reset.
  out += line("exsiem_cluster_workers",
    "Workers currently reporting into the node-wide totals (0 = single-process).",
    "gauge", fleet.workers);

  // ── Lifetime counters ────────────────────────────────────────────────────
  out += line("exsiem_ingest_enqueued_total", "Total events enqueued, node-wide.", "counter", nodeEnqueued);
  out += line("exsiem_ingest_written_total", "Total events written to storage, node-wide.", "counter", nodeWritten);
  out += line("exsiem_ingest_spooled_total", "Total events durably spilled to disk (not dropped), node-wide.", "counter", nodeSpooled);
  out += line("exsiem_ingest_queue_enqueued_total", "Total rows enqueued to the durable queue.", "counter", q.enqueuedTotal);
  out += line("exsiem_ingest_queue_drained_total", "Total rows drained from the queue into storage.", "counter", d.drainedTotal);
  // Streaming threshold engine (server/thresholdCounters.ts). `lost_total` and
  // `fire_queue_dropped_total` are detection-completeness SLO counters: any
  // movement is a DETECTION LOST and the alert to page on.
  const th = getThresholdCounterStats();
  out += line("exsiem_threshold_hits_total", "Threshold-rule matches counted by the streaming engine.", "counter", th.hits);
  out += line("exsiem_threshold_flushes_total", "Counter flushes written to the database.", "counter", th.flushes);
  out += line("exsiem_threshold_flush_errors_total", "Counter flushes the database refused (the work is retried, not lost).", "counter", th.flushErrors);
  out += line("exsiem_threshold_fired_total", "Threshold crossings that fired an alert.", "counter", th.fired);
  out += line("exsiem_threshold_lost_total", "Threshold matches dropped because the pending set was full with the database unreachable (DETECTION LOST).", "counter", th.lostTotal);
  out += line("exsiem_threshold_fire_queue_dropped_total", "Threshold crossings dropped because the firing queue was full (DETECTION LOST).", "counter", th.fireQueueDropped);
  out += line("exsiem_threshold_pending_keys", "Distinct (rule, tenant, group) keys waiting for the next flush.", "gauge", th.pendingKeys);
  out += line("exsiem_threshold_fire_queue_depth", "Threshold crossings waiting to create their alert.", "gauge", th.fireQueueDepth);
  out += line("exsiem_threshold_flush_lag_ms_max", "Longest a counted match waited for its flush, since start.", "gauge", th.maxLagMs);
  // A ClickHouse dual-write failure is INVISIBLE without this. The fallback is
  // correct — rawPayload stays in Postgres, nothing is lost — so every write
  // still succeeds and there is no alert, no error rate and no symptom, while
  // the long-range fan-out quietly answers 90-day searches out of a 7-day
  // Postgres window. This worker's local count: unlike the ingest counters above
  // there is no fleet aggregation for it, so it is published under a
  // `scope="worker"` label rather than implying a node-wide total it isn't.
  out += line("exsiem_clickhouse_write_failures_total",
    "Batches whose ClickHouse insert failed and fell back to Postgres-primary (this worker).",
    "counter", bw.clickhouseWriteFailures ?? 0, '{scope="worker"}');
  // AI enrichment verdicts that were LOST -- abandoned after the retry budget, or
  // evicted by the queue cap. Distinct from a write failure: the row keeps
  // ai_category='' forever, so every threat summary under-reports from then on,
  // and nothing about the running system looks wrong.
  try {
    const chStats = (clickhouse as any)?.enrichmentStats;
    if (chStats) {
      out += line("exsiem_clickhouse_enrichment_lost_total",
        "AI enrichment verdicts lost (abandoned after retries, or evicted by the queue cap) on this worker.",
        "counter", Number(chStats.lost ?? 0), '{scope="worker"}');
      out += line("exsiem_clickhouse_enrichment_pending",
        "AI enrichment verdicts queued in memory awaiting a mutation on this worker.",
        "gauge", Number(chStats.pending ?? 0), '{scope="worker"}');
    }
  } catch { /* metrics must never throw */ }

  // Distinct series from the recoverable failure above: these events are gone
  // from the ClickHouse tier for good, so a long-range search will never find
  // them there. Postgres still has them within its warm window.
  // Correlation backpressure. A dropped check here is a SINGLE-EVENT rule that
  // will never fire — threshold-1 rules have no window recount to recover them —
  // so this is lost detection, not deferred work. It went entirely unmetered
  // while a comment claimed a batch path handled it.
  // Static import, not require(): this file is ESM, `require` is not defined, and
  // the try/catch below would have swallowed the ReferenceError — emitting NO
  // metrics while looking healthy. That is the same shape as the defect this
  // series keeps fixing, so it does not get to ship inside the fix for it.
  {
    const cb = getCorrelationBackpressure();
    if (cb) {
      out += line("exsiem_correlation_checks_dropped_total",
        "Single-event detection checks dropped under correlation backpressure — alerts that never fired (this worker).",
        "counter", Number(cb.dropped ?? 0), '{scope="worker"}');
      out += line("exsiem_correlation_checks_queued",
        "Detection checks waiting on a concurrency slot (this worker).",
        "gauge", Number(cb.queued ?? 0), '{scope="worker"}');
      out += line("exsiem_correlation_checks_pending",
        "Detection checks currently executing (this worker).",
        "gauge", Number(cb.pending ?? 0), '{scope="worker"}');
    }
  }

  // A rule whose candidate window exceeded THRESHOLD_CANDIDATE_CAP did not fire
  // and cannot while the window stays that busy. Distinct series from the
  // backpressure drop above: that one is concurrency (transient, fixed by
  // capacity), this one is a single rule too wide for its window (fixed by
  // narrowing the rule or raising the cap). Conflating them would send an
  // operator to the wrong remedy.
  {
    const cc = getCandidateCapSuppressions();
    out += line("exsiem_correlation_candidate_cap_suppressions_total",
      "Rule evaluations that failed closed because the candidate window exceeded the cap — detections that did not fire (this worker).",
      "counter", Number(cc.count ?? 0), '{scope="worker"}');
  }

  // A periodic sweep that hit its row cap did NOT process everything. Retention
  // never purged some tenant's data; the source-health monitor never noticed some
  // tenant's dark log source. The symptom of each is work that silently does not
  // happen, which is the one failure class no error rate can show. Two series:
  // `_total` so a gap that opened and closed is still on the record, and `_open`
  // so an alert can distinguish "happening right now" from "happened once".
  for (const g of getSweepCoverageGaps()) {
    const labels = `{sweep="${g.sweep.replace(/"/g, "")}",cap="${g.cap}"}`;
    out += line("exsiem_sweep_coverage_gap_total",
      "Times a periodic sweep hit its row cap and skipped work (this worker).",
      "counter", g.hits, labels);
    out += line("exsiem_sweep_coverage_gap_open",
      "1 if the sweep's most recent run was truncated, 0 if it last ran with full coverage.",
      "gauge", g.lastAt > 0 ? 1 : 0, labels);
  }

  out += line("exsiem_clickhouse_spool_replay_dropped_total",
    "Events permanently absent from ClickHouse after a failed spool-replay write (this worker).",
    "counter", bw.clickhouseSpoolReplayDropped ?? 0, '{scope="worker"}');
  out += line("exsiem_clickhouse_last_write_failure_timestamp_seconds",
    "Unix time of the most recent ClickHouse insert failure on this worker; 0 if never.",
    "gauge", Math.floor((bw.clickhouseLastFailureAt ?? 0) / 1000), '{scope="worker"}');

  // ── Self-healing harness: worker recycles by reason ──────────────────────
  // The cluster respawns crashed workers, recycles them before OOM, and SIGKILLs
  // any that wedge (event loop blocked). Each is counted so the harness is
  // observable — a rising hang/crash rate is a real bug to alert on; heap_recycle
  // is healthy background hygiene.
  const rc = getWorkerRecycles();
  const RECYCLE_HELP = "Worker recycles by reason (self-healing). crash=respawned after an abnormal exit; heap_recycle=planned pre-OOM restart; hang=SIGKILL'd for a wedged event loop.";
  out += `# HELP exsiem_worker_recycles_total ${RECYCLE_HELP}\n# TYPE exsiem_worker_recycles_total counter\n`;
  out += `exsiem_worker_recycles_total{reason="crash"} ${rc.crash}\n`;
  out += `exsiem_worker_recycles_total{reason="heap_recycle"} ${rc.heapRecycle}\n`;
  out += `exsiem_worker_recycles_total{reason="hang"} ${rc.hangKill}\n`;

  // A syslog listener that failed to bind is retried until it is open. While
  // this is above zero the node is up and not accepting syslog on that socket.
  out += `# HELP exsiem_syslog_listeners_down Syslog listeners (UDP, TCP) that are not open on this node and are being retried.\n# TYPE exsiem_syslog_listeners_down gauge\n`;
  const fleetStats = getClusterStats();
  out += `exsiem_syslog_listeners_down ${fleetStats.syslogListenersDown}\n`;
  // Every ingest listener, by name, and every watched background job that has
  // been found stuck. A series appears only while (or once) there is something to say.
  out += `# HELP exsiem_ingest_listener_down An ingest listener (syslog-udp, syslog-tcp, beats, netflow, ipfix) that should be open and is not.\n# TYPE exsiem_ingest_listener_down gauge\n`;
  for (const l of fleetStats.nodeHealth.listenersDown) out += `exsiem_ingest_listener_down{listener="${l}"} 1\n`;
  out += `# HELP exsiem_background_job_stalled A background job whose run did not finish within its limit and was restarted.\n# TYPE exsiem_background_job_stalled gauge\n`;
  for (const j of fleetStats.nodeHealth.backgroundJobs.stalled) out += `exsiem_background_job_stalled{job="${j}"} 1\n`;
  out += `# HELP exsiem_background_job_stalls_total Times any background job was found stuck since this node started.\n# TYPE exsiem_background_job_stalls_total counter\n`;
  out += `exsiem_background_job_stalls_total ${fleetStats.nodeHealth.backgroundJobs.stallsSinceStart}\n`;

  // ── Notification fan-out cap (opt-in, NOTIFICATION_RATE_LIMIT_PER_MIN) ──────
  // Suppressed notifications used to be visible ONLY as a log line emitted when
  // the next notification arrived in a later window — so a burst that stopped
  // was never reported at all. This counter is the durable record.
  out += line("exsiem_notifications_suppressed_total",
    "Non-critical notifications suppressed by the per-tenant fan-out cap, node-wide. Non-zero means pages/SMS were withheld.",
    "counter", fleet.available ? fleet.notifySuppressed : getNotificationsSuppressed());

  // ── Offense storm breaker (OFFENSE_RATE_MAX_PER_MIN, default 60/min/tenant) ──
  // Automated offense creations suppressed by the per-tenant cap. Non-zero means
  // a detection engine tried to open new incidents faster than any SOC can
  // triage — a storm was contained. Alerts/evidence still persist and stitch
  // onto existing offenses; only NEW offense rows (and their case/narrative/
  // broadcast fan-out) were withheld.
  out += line("exsiem_offenses_rate_limited_total",
    "Automated offense creations suppressed by the per-tenant offense storm breaker (this worker).",
    "counter", getOffenseStormStats().suppressedTotal);
  out += line("exsiem_ai_insight_broadcasts_suppressed_total",
    "ai_insight WebSocket pushes shed by the per-tenant broadcast throttle (this worker). Rows persist regardless; only the live push is shed.",
    "counter", getAiInsightBroadcastsSuppressed());
  out += line("exsiem_blade_offenses_suppressed_total",
    "BLADE offense creations suppressed by the noise valves (baseline warm-up / per-cycle cap). The anomalies' alerts persist regardless.",
    "counter", getBladeOffensesSuppressed());

  // ── Outbound circuit breakers (opt-in, OUTBOUND_BREAKER_ENABLED) ─────────────
  // How many per-destination breakers are actively short-circuiting a failing
  // third party. A non-zero open count means an integration endpoint is down and
  // its deliveries are being skipped — alert on it.
  const tb = trippedBreakerCount();
  out += "# HELP exsiem_outbound_breakers Outbound integration circuit breakers by state (count).\n";
  out += "# TYPE exsiem_outbound_breakers gauge\n";
  out += `exsiem_outbound_breakers{state="open"} ${tb.open}\n`;
  out += `exsiem_outbound_breakers{state="half_open"} ${tb.halfOpen}\n`;

  // ── Detection egress (env OTLP endpoint + tenant OTLP/webhook/Splunk-HEC drains) ─
  // Series names keep the historical exsiem_otlp_export_* prefix (renaming published
  // series breaks dashboards), but since 2.567.0 they cover ALL egress kinds.
  // The mirror of ingest: detections forwarded OUT to external systems. The
  // SLO series is `exsiem_otlp_export_dropped_total{reason="delivery"}` — detections
  // that could NOT be forwarded even after retries were exhausted (target: 0). A
  // rising `retrying` gauge with `spool_active=1` says a collector is down but the
  // batches are safely queued/durable; a rising delivery-drop says they're being lost.
  const ox = getOtlpExportStats();
  out += line("exsiem_otlp_export_active",
    "1 when the detection egress exporter has at least one destination (env OTLP endpoint, or an OTLP/webhook/HEC tenant drain).",
    "gauge", ox.active ? 1 : 0);
  out += line("exsiem_otlp_export_destinations",
    "Configured egress destinations — individual drains across all kinds (env endpoint + every OTLP/webhook/HEC drain).", "gauge", ox.destinations);
  out += line("exsiem_otlp_export_delivered_total",
    "Detections successfully forwarded to an egress destination (any kind).", "counter", ox.delivered);
  out += "# HELP exsiem_otlp_export_dropped_total Detections dropped from egress by reason. delivery=undeliverable after retries exhausted (SLO target 0); overflow=shed at the memory/queue bound.\n";
  out += "# TYPE exsiem_otlp_export_dropped_total counter\n";
  out += `exsiem_otlp_export_dropped_total{reason="delivery"} ${ox.droppedDelivery}\n`;
  out += `exsiem_otlp_export_dropped_total{reason="overflow"} ${ox.droppedOverflow}\n`;
  out += line("exsiem_otlp_export_failures_total",
    "Failed delivery attempts (each is retried with backoff before any drop).", "counter", ox.failures);
  out += line("exsiem_otlp_export_retry_scheduled_total",
    "Batches enqueued for a backoff retry after a failed send.", "counter", ox.retryScheduled);
  out += line("exsiem_otlp_export_queued",
    "Detections currently buffered for export (live buffers + pending retries).", "gauge", ox.queued);
  out += line("exsiem_otlp_export_retrying",
    "Detections currently awaiting a backoff retry (a non-zero value with a down collector is expected, not loss).",
    "gauge", ox.retrying);
  out += line("exsiem_otlp_export_spool_active",
    "1 when the restart-durable retry spool (OTLP_EXPORT_SPOOL_DIR) is enabled.", "gauge", ox.spoolActive ? 1 : 0);

  // ── Capacity state (one series per state, active = 1) ────────────────────
  const state = getCapacityState();
  out += "# HELP exsiem_ingest_capacity_state Ingest capacity state (1 = active).\n";
  out += "# TYPE exsiem_ingest_capacity_state gauge\n";
  for (const s of STATES) out += `exsiem_ingest_capacity_state{state="${s}"} ${state === s ? 1 : 0}\n`;

  out += line("exsiem_ingest_ready",
    "1 when the node should receive ingest traffic (0 only when critical).",
    "gauge", m.ready ? 1 : 0);
  out += line("exsiem_ingest_spool_enabled", "1 when the durable disk spool is enabled.", "gauge", m.spoolEnabled ? 1 : 0);
  out += line("exsiem_ingest_queue_enabled", "1 when the durable PG queue is enabled.", "gauge", m.queueEnabled ? 1 : 0);

  // ── DB read-replica routing (Tier 2 HA) ─────────────────────────────────────
  out += line("exsiem_db_replica_configured",
    "1 when a read replica (DATABASE_REPLICA_URL) is configured.",
    "gauge", isReplicaConfigured() ? 1 : 0);
  out += line("exsiem_db_replica_healthy",
    "1 when the read replica is healthy and receiving replica-safe reads (0 = reads on primary).",
    "gauge", isReplicaHealthy() ? 1 : 0);

  // ── Audit-trail integrity ───────────────────────────────────────────────────
  // Nonzero = a compliance-critical event's durable/queryable audit row failed to
  // write (winston still has the line). Alert on any increase — an action happened
  // whose queryable trail is missing.
  out += line("exsiem_audit_durable_write_failures_total",
    "Compliance-critical audit events whose durable DB write failed (queryable trail gap).",
    "counter", getDurableAuditWriteFailures());

  return out;
}

export function prometheusMetrics(req: Request, res: Response): void {
  if (!metricsEnabled()) { res.status(404).end(); return; }
  const token = process.env.METRICS_TOKEN;
  if (token) {
    // Constant-time compare: METRICS_TOKEN gates scrapers on an untrusted network, so a
    // plain `!==` (which short-circuits at the first differing byte, over the public
    // fixed "Bearer " prefix) leaks how many leading token bytes a guess matched — a
    // byte-by-byte token-recovery timing side-channel. Mirror every other secret compare
    // in the codebase (updateService/nodeRegistry/…): length-guard, then timingSafeEqual.
    const expected = Buffer.from(`Bearer ${token}`);
    const got = Buffer.from(String(req.headers.authorization ?? ""));
    if (got.length !== expected.length || !timingSafeEqual(got, expected)) { res.status(401).end(); return; }
  }
  res.setHeader("Content-Type", "text/plain; version=0.0.4; charset=utf-8");
  res.status(200).send(renderPrometheus());
}

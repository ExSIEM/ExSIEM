/**
 * Capacity Monitor (Phase-0 sub-phase 3 — capacity signal + scale-out).
 *
 * Turns the zero-drop machinery into an operable signal. It samples the ingest
 * pipeline every CAPACITY_SAMPLE_MS and drives a state machine:
 *
 *   healthy → backing_up → spilling → critical
 *
 *   - healthy    queue shallow, spool empty, drain keeping up.
 *   - backing_up queue depth rising / enqueue-rate > drain-rate, but still
 *                draining. Relief: elastically add drain lanes (in-node).
 *   - spilling   the batch writer is spilling valid logs to the durable disk
 *                spool. The node is WORKING, not failing — it stays HTTP 200 so
 *                the load balancer keeps sending it traffic to drain.
 *   - critical   the one sanctioned physical loss is happening (spool disk full →
 *                evictions) OR an unsanctioned drop was counted (SLO breach) OR a
 *                deep queue is growing with no drain progress. Readiness flips to
 *                503, an operator alert fires, and the scale-out webhook is poked.
 *
 * The SLO is `exsiem_ingest_dropped_total == 0`: valid security logs are never
 * dropped for performance. Malformed / low-score non-security lines are dropped
 * by the gate and are NOT counted here — only unsanctioned valid-log loss is.
 *
 * The core decision (decideCapacityState) is a PURE function of a sample, so it
 * is unit-tested without timers, DB, or network.
 *
 * #StumpIndustriesLLC;)
 */

import { createChildLogger } from "./logger";
import { batchLogWriter } from "./batchLogWriter";
import { getIngestQueueDepth, ingestQueueEnabled, getIngestQueueStats } from "./ingestQueue";
import { getIngestQueueDrainStats, setDrainLanes, getDrainLaneInfo } from "./ingestQueueDrain";

const clog = createChildLogger("capacity-monitor");

export type CapacityState = "healthy" | "backing_up" | "spilling" | "critical";

const SAMPLE_MS         = parseInt(process.env.CAPACITY_SAMPLE_MS ?? "5000", 10);
const BACKUP_QUEUE      = parseInt(process.env.CAPACITY_BACKUP_QUEUE_DEPTH   ?? "50000",  10);
const CRITICAL_QUEUE    = parseInt(process.env.CAPACITY_CRITICAL_QUEUE_DEPTH ?? "500000", 10);
const CRITICAL_SPOOL_MB = parseInt(process.env.CAPACITY_CRITICAL_SPOOL_MB    ?? "5120",   10); // 5 GB
const SCALEOUT_WEBHOOK  = process.env.INGEST_SCALEOUT_WEBHOOK ?? "";
// Don't hammer the orchestrator: at most one scale-out poke per cooldown window.
const WEBHOOK_COOLDOWN_MS = parseInt(process.env.INGEST_SCALEOUT_COOLDOWN_MS ?? "60000", 10);

export interface CapacitySample {
  queueDepth: number;        // rows in ingest_queue awaiting drain
  spoolBytes: number;        // bytes in the durable disk spool
  totalDropped: number;      // cumulative unsanctioned valid-log drops (SLO=0)
  spoolEvicted: number;      // cumulative disk-full evictions (sanctioned loss)
  enqueueRate: number;       // events/s entering the pipeline
  drainRate: number;         // rows/s the queue drain is moving
  prevDropped: number;       // totalDropped at the previous sample
  prevEvicted: number;       // spoolEvicted at the previous sample
}

/**
 * PURE state decision. Order matters: critical dominates, then spilling (a
 * working-but-stressed node that must stay in the LB), then backing_up, then
 * healthy. `newLoss` (a drop or disk eviction since the last sample) is the
 * strongest critical trigger — it means the zero-drop guarantee is actively
 * under threat right now.
 */
export function decideCapacityState(s: CapacitySample): CapacityState {
  const newDropped = s.totalDropped - s.prevDropped;
  const newEvicted = s.spoolEvicted - s.prevEvicted;
  const spoolMb = s.spoolBytes / (1024 * 1024);

  // critical — active loss, spool disk near cap, or a deep queue not draining.
  if (newDropped > 0) return "critical";                       // SLO breach: valid logs dropped
  if (newEvicted > 0) return "critical";                       // sanctioned physical loss firing
  if (spoolMb >= CRITICAL_SPOOL_MB) return "critical";         // spool disk about to fill
  if (s.queueDepth >= CRITICAL_QUEUE && s.enqueueRate > s.drainRate) return "critical";

  // spilling — valid logs are going to durable disk. Working, not failing.
  if (s.spoolBytes > 0) return "spilling";

  // backing_up — queue rising / producers outrunning the drain.
  if (s.queueDepth >= BACKUP_QUEUE) return "backing_up";
  if (s.queueDepth > 0 && s.enqueueRate > s.drainRate) return "backing_up";

  return "healthy";
}

/** Should the load balancer keep routing traffic to this node? Only `critical`
 *  pulls it out — a spilling/backing_up node is actively draining and must stay
 *  in rotation (evicting it would strand its backlog and shift load onto peers). */
export function isIngestReady(state: CapacityState): boolean {
  return state !== "critical";
}

// ── Live monitor ────────────────────────────────────────────────────────────

let _timer: NodeJS.Timeout | null = null;
let _replayInFlight = false;
let _state: CapacityState = "healthy";
let _lastSample: CapacitySample | null = null;
let _prevDropped = 0;
let _prevEvicted = 0;
let _prevDrained = 0;
let _prevEnqueued = 0;
let _lastSampleAt = 0;
let _lastWebhookAt = 0;
let _stateEnteredAt = 0;
let _stats = { transitions: 0, criticalCount: 0, webhookPokes: 0 };

async function sample(): Promise<void> {
  try {
    const bw = batchLogWriter.getStats();
    const queueDepth = ingestQueueEnabled() ? await getIngestQueueDepth() : 0;
    const drained = getIngestQueueDrainStats().drainedTotal;
    const now = Date.now();
    const dtSec = _lastSampleAt ? Math.max(0.001, (now - _lastSampleAt) / 1000) : SAMPLE_MS / 1000;

    const drainRate = Math.max(0, (drained - _prevDrained) / dtSec);
    // enqueueRate MUST measure the same population as queueDepth/drainRate. In
    // PG-queue mode the HTTP/OTLP/agent path routes to enqueueToIngestQueue (which
    // bumps the queue's own counter), NOT the batch writer — so sourcing this from
    // bw.totalEnqueued read ~0 while the queue filled, and the critical/backing_up
    // rate clauses (queueDepth >= X && enqueueRate > drainRate) never fired in the
    // exact mode built for horizontal scale-out. Use the queue counter in queue mode.
    const enqueuedTotal = ingestQueueEnabled() ? getIngestQueueStats().enqueuedTotal : bw.totalEnqueued;
    const enqueueRate = Math.max(0, (enqueuedTotal - _prevEnqueued) / dtSec);
    const totalDropped = bw.totalDropped;
    const spoolEvicted = bw.spoolDroppedDiskFull;

    const s: CapacitySample = {
      queueDepth: queueDepth < 0 ? 0 : queueDepth,
      spoolBytes: bw.spoolBytes,
      totalDropped,
      spoolEvicted,
      enqueueRate,
      drainRate,
      prevDropped: _prevDropped,
      prevEvicted: _prevEvicted,
    };

    const next = decideCapacityState(s);
    _lastSample = s;

    // Elastic in-node relief: scale drain lanes with pressure (orchestrator-free).
    if (ingestQueueEnabled()) {
      const info = getDrainLaneInfo();
      if (next === "critical" || next === "spilling" || next === "backing_up") {
        if (info.lanes < info.max) setDrainLanes(info.max);
      } else if (info.lanes !== info.base) {
        setDrainLanes(info.base);
      }
    }

    if (next !== _state) {
      _stats.transitions++;
      const from = _state;
      _state = next;
      _stateEnteredAt = now;
      if (next === "critical") {
        _stats.criticalCount++;
        clog.error(
          `[Capacity] INGEST CRITICAL — queueDepth=${s.queueDepth} spoolMB=${(s.spoolBytes / 1048576).toFixed(1)} ` +
          `dropped=${totalDropped} evicted=${spoolEvicted} enqueue=${enqueueRate.toFixed(0)}/s drain=${drainRate.toFixed(0)}/s ` +
          `— readiness DOWN, requesting scale-out`,
        );
        void pokeScaleOut(s);
      } else {
        clog.warn(`[Capacity] ingest state ${from} → ${next} (queueDepth=${s.queueDepth} spoolMB=${(s.spoolBytes / 1048576).toFixed(1)} enqueue=${enqueueRate.toFixed(0)}/s drain=${drainRate.toFixed(0)}/s)`);
      }
    } else if (next === "critical" && now - _lastWebhookAt >= WEBHOOK_COOLDOWN_MS) {
      // Sustained critical — keep asking for capacity until it clears.
      void pokeScaleOut(s);
    }

    // Runtime spool replay — the missing "capacity freed → replay" edge. The
    // durable spool was otherwise only drained once at boot, so logs spilled
    // during a transient burst/DB blip stayed invisible to search/detection/
    // correlation until the next restart, and spoolBytes>0 pinned the node in
    // "spilling" forever. When the spool has data and there's spare capacity
    // (not critical, queue shallow, no active loss this tick), replay a BOUNDED
    // slice back into storage. Guarded against overlap; replayFromSpool only
    // ack's a segment after a successful write, so a mid-replay DB failure loses
    // nothing (the segment is retried next tick). No-op when spooling is off.
    const newLoss = (totalDropped - _prevDropped) > 0 || (spoolEvicted - _prevEvicted) > 0;
    if (bw.spoolBytes > 0 && !_replayInFlight && next !== "critical" && !newLoss
        && s.queueDepth < BACKUP_QUEUE) {
      _replayInFlight = true;
      void (async () => {
        try {
          // Canonical DUAL-write replay. This path used to hand replayFromSpool a
          // Postgres-only writer — so events spilled during an ordinary
          // backpressure episode (the common case: no restart, boot replay never
          // runs) were acked out of the spool without ever reaching ClickHouse,
          // and once hot→warm nulled rawPayload the raw line existed nowhere.
          const { replayed } = await batchLogWriter.replayFromSpoolDualWrite({ maxBatches: 4 });
          if (replayed > 0) clog.info(`[Capacity] replayed ${replayed} spooled events back into storage`);
        } catch (err: any) {
          clog.warn(`[Capacity] spool replay failed (will retry next tick): ${err?.message ?? err}`);
        } finally {
          _replayInFlight = false;
        }
      })();
    }

    _prevDropped = totalDropped;
    _prevEvicted = spoolEvicted;
    _prevDrained = drained;
    _prevEnqueued = enqueuedTotal;
    _lastSampleAt = now;
  } catch (err: any) {
    clog.error(`[Capacity] sample error: ${err?.message ?? err}`);
  }
}

async function pokeScaleOut(s: CapacitySample): Promise<void> {
  if (!SCALEOUT_WEBHOOK) return;
  const now = Date.now();
  if (now - _lastWebhookAt < WEBHOOK_COOLDOWN_MS) return;
  _lastWebhookAt = now;
  _stats.webhookPokes++;
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10_000);
    const resp = await fetch(SCALEOUT_WEBHOOK, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        event: "ingest_scale_out_requested",
        reason: "capacity_critical",
        node: process.env.EXSIEM_NODE_NAME || undefined,
        queueDepth: s.queueDepth,
        spoolBytes: s.spoolBytes,
        droppedTotal: s.totalDropped,
        spoolEvictedTotal: s.spoolEvicted,
        enqueueRate: Math.round(s.enqueueRate),
        drainRate: Math.round(s.drainRate),
        at: new Date().toISOString(),
      }),
      signal: controller.signal,
    });
    clearTimeout(timeout);
    if (!resp.ok) clog.warn(`[Capacity] scale-out webhook returned HTTP ${resp.status}`);
    else clog.info(`[Capacity] scale-out webhook poked (queueDepth=${s.queueDepth})`);
  } catch (err: any) {
    clog.warn(`[Capacity] scale-out webhook failed: ${err?.message ?? err}`);
  }
}

export function startCapacityMonitor(): void {
  if (_timer) return;
  _stateEnteredAt = Date.now();
  _timer = setInterval(() => { void sample(); }, SAMPLE_MS);
  _timer.unref?.();
  clog.info(
    `[Capacity] monitor started — sample=${SAMPLE_MS}ms backupQueue=${BACKUP_QUEUE} ` +
    `criticalQueue=${CRITICAL_QUEUE} criticalSpoolMB=${CRITICAL_SPOOL_MB} ` +
    `scaleOut=${SCALEOUT_WEBHOOK ? "webhook" : "off"}`,
  );
}

export function stopCapacityMonitor(): void {
  if (_timer) { clearInterval(_timer); _timer = null; }
}

export function getCapacityState(): CapacityState { return _state; }

/** Structured ingest snapshot for /api/health and /metrics. */
export function getIngestMetrics(): {
  state: CapacityState;
  ready: boolean;
  queueDepth: number;
  spoolBytes: number;
  droppedTotal: number;
  spoolEvictedTotal: number;
  enqueueRate: number;
  drainRate: number;
  eventsPerSecond: number;
  drainLanes: number;
  spoolEnabled: boolean;
  queueEnabled: boolean;
  stateAgeMs: number;
} {
  const bw = batchLogWriter.getStats();
  const s = _lastSample;
  const lane = getDrainLaneInfo();
  return {
    state: _state,
    ready: isIngestReady(_state),
    queueDepth: s?.queueDepth ?? 0,
    spoolBytes: bw.spoolBytes,
    droppedTotal: bw.totalDropped,
    spoolEvictedTotal: bw.spoolDroppedDiskFull,
    enqueueRate: Math.round(s?.enqueueRate ?? 0),
    drainRate: Math.round(s?.drainRate ?? 0),
    eventsPerSecond: bw.eventsPerSecond,
    drainLanes: lane.lanes,
    spoolEnabled: bw.spoolEnabled,
    queueEnabled: ingestQueueEnabled(),
    stateAgeMs: _stateEnteredAt ? Date.now() - _stateEnteredAt : 0,
  };
}

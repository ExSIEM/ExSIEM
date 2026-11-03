/**
 * Punt-lane consumer — the Node half of the firehose fidelity contract.
 *
 * At PB scale the Go processor (go-processor/) parses the structural formats
 * at firehose rates and PUNTS every line its parsers can't claim
 * (ParserUsed=="raw") to a Kafka topic instead of freezing it as raw. This
 * consumer picks those lines up and runs them through the FULL Node chain —
 * 3,856 vendor parsers, per-tenant custom parsers, universal ECS
 * normalization, and AI parser promotion — via the same processIngestedLogs
 * path every other ingest surface uses (gate rules, UUIDs, dual-write,
 * detection feed all identical).
 *
 * Opt-in: PUNT_CONSUMER=on (plus KAFKA_BROKERS). Topic: KAFKA_PUNT_TOPIC
 * (default "exsiem.punt-logs" — must match the Go side's PUNT_TOPIC).
 *
 * #StumpIndustriesLLC;)
 */
import { randomUUID } from "node:crypto";
import { kafka, type RawLogMessage } from "./kafkaClient";
import { createChildLogger } from "./logger";

const log = createChildLogger("punt-consumer");

const PUNT_ON = /^(1|on|true)$/i.test(process.env.PUNT_CONSUMER ?? "");
const PUNT_TOPIC = process.env.KAFKA_PUNT_TOPIC ?? "exsiem.punt-logs";
const PUNT_GROUP = process.env.KAFKA_PUNT_GROUP ?? "exsiem-punt-consumer";

export const puntStats = { consumed: 0, accepted: 0, dropped: 0, errors: 0 };

type IngestFn = (
  logs: Array<{ id?: string; message: string; source: string; level: "error" | "warn" | "info" | "debug"; category: string; timestamp?: Date; rawPayload?: unknown }>,
  tenantId: string, batchId: string, ingestSource: string,
) => Promise<{ accepted: number; dropped: number }>;

/**
 * Starts consuming when enabled. The ingest function is injected by the caller
 * (routes.ts owns processIngestedLogs) to avoid a routes→consumer→routes cycle.
 */
let _puntStarted = false;

/**
 * The punted line's receive time, or now. processIngestedLogs calls
 * `timestamp.toISOString()` on every row, so a missing or unparseable
 * receivedAt used to throw inside its Promise.all and fail the whole chunk.
 */
function receivedAt(v: unknown): Date {
  const d = typeof v === "string" || typeof v === "number" ? new Date(v) : new Date();
  return Number.isNaN(d.getTime()) ? new Date() : d;
}

export async function startPuntConsumer(ingest: IngestFn): Promise<void> {
  if (!PUNT_ON) return;
  if (!kafka.isEnabled) {
    log.warn("PUNT_CONSUMER=on but KAFKA_BROKERS is not configured — punt consumer not started");
    return;
  }
  // Double-start guard: a second call would subscribe a SECOND consumer to the
  // punt topic and every punted line would be ingested twice. Set the flag
  // before the await so concurrent starts can't both pass.
  if (_puntStarted) return;
  _puntStarted = true;
  await kafka.subscribeAndConsume(PUNT_GROUP, PUNT_TOPIC, async (value: RawLogMessage) => {
    puntStats.consumed++;
    try {
      const tenantId = typeof value?.tenantId === "string" ? value.tenantId : "";
      const line = typeof value?.line === "string" ? value.line : "";
      if (!tenantId || !line) { puntStats.dropped++; return true; } // malformed: not retryable
      const r = await ingest(
        [{
          // The id the event already has on the other lanes (OPS-12): the
          // re-ingested row collapses onto it instead of becoming a second event.
          ...(typeof value?.id === "string" && value.id ? { id: value.id } : {}),
          message: line,
          source: value.ingestSource || "go-punt",
          level: "info",       // gateLog re-derives from the real parse
          category: "general",
          timestamp: receivedAt(value.receivedAt),
          rawPayload: { puntedFrom: "go-processor" },
        }],
        tenantId, randomUUID(), "kafka-punt",
      );
      puntStats.accepted += r.accepted;
      puntStats.dropped += r.dropped;
      // A row the writer refused under backpressure is NOT processed: leave
      // the offset unresolved so Kafka redelivers it.
      return r.accepted > 0 || r.dropped === 0;
    } catch (err: any) {
      puntStats.errors++;
      log.error(`punt ingest failed: ${err?.message ?? String(err)}`);
      return false;
    }
  });
  log.info(`Punt consumer started (topic=${PUNT_TOPIC} group=${PUNT_GROUP}) — Go-lane raw lines get full-fidelity parsing here`);
}

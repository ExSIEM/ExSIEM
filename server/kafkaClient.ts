/**
 * ExSIEM Kafka/Redpanda Client
 *
 * Wraps kafkajs with ExSIEM-specific topic conventions and error handling.
 *
 * Topics:
 *   exsiem.raw-logs        — raw log lines from all ingest sources (produced by Node.js)
 *   exsiem.parsed-logs     — parsed + field-extracted logs (produced by Go workers)
 *   exsiem.detections      — threat detections / correlation hits (produced by Go workers)
 *   exsiem.ai-results      — AI enrichment results (produced by AI classifier)
 *   exsiem.alerts          — final alerts for WebSocket push (consumed by Node.js)
 *
 * Disabled gracefully when KAFKA_BROKERS is not set (falls back to direct PostgreSQL path).
 *
 * #StumpIndustriesLLC;)
 */

import { Kafka, type Producer, type Consumer, type Admin, Partitioners, logLevel } from "kafkajs";
import { createChildLogger } from "./logger";

const kLog = createChildLogger("kafka");

// ── Topic Names ───────────────────────────────────────────────────────────────

export const TOPICS = {
  RAW_LOGS:       "exsiem.raw-logs",
  PARSED_LOGS:    "exsiem.parsed-logs",
  DETECTIONS:     "exsiem.detections",
  AI_RESULTS:     "exsiem.ai-results",
  ALERTS:         "exsiem.alerts",
  // Control plane: the FULL active custom-parser set, published by the Node
  // engine on refresh so the Go processor can execute tenant custom parsers in
  // its lane. Single partition + log compaction: consumers read partition 0
  // from the earliest offset and the latest full-set message is the state.
  CUSTOM_PARSERS: "exsiem.custom-parsers",
} as const;

// ── Message Schemas ───────────────────────────────────────────────────────────

export interface RawLogMessage {
  tenantId: string;
  line: string;
  receivedAt: string;       // ISO timestamp
  ingestSource: string;     // "syslog_udp" | "syslog_tcp" | "http" | "file" | "agent"
  priority?: "critical" | "high" | "medium" | "low";
}

export interface ParsedLogMessage {
  tenantId: string;
  id: string;
  timestamp: string;
  source: string;
  level: string;
  category: string;
  message: string;
  sourceIp?: string;
  destIp?: string;
  port?: number;
  protocol?: string;
  action?: string;
  user?: string;
  hostname?: string;
  application?: string;
  rawLine: string;
  parserUsed: string;
}

export interface DetectionMessage {
  tenantId: string;
  ruleId: string;
  ruleName: string;
  severity: "critical" | "high" | "medium" | "low";
  mitreTag: string;
  description: string;
  involvedLogs: string[];   // log IDs
  sourceIps: string[];
  triggeredAt: string;
}

export interface AIResultMessage {
  logId: string;
  tenantId: string;
  threatScore: number;
  category: string;
  mitreTechnique: string;
  confidence: number;
  recommendedAction: string;
  /** False when the circuit was open, the tenant was over budget or the group failed and the heuristics scored it. */
  aiUsed?: boolean;
}

// ── Client ────────────────────────────────────────────────────────────────────

class KafkaService {
  private kafka: Kafka | null = null;
  private producer: Producer | null = null;
  private consumers: Map<string, Consumer> = new Map();
  private admin: Admin | null = null;
  private enabled = false;

  constructor() {
    const brokers = process.env.KAFKA_BROKERS;
    if (!brokers) {
      kLog.info("KAFKA_BROKERS not set — Kafka/Redpanda disabled, using synchronous path");
      return;
    }
    // Optional transport security. The RAW_LOGS record carries its tenantId as
    // the message key/value, so anyone who can produce to the broker could inject
    // cross-tenant records once a consumer trusts that field — the broker must not
    // be an unauthenticated plaintext endpoint outside a trusted network. Enable
    // TLS (KAFKA_SSL=true) and SASL (KAFKA_SASL_USERNAME/PASSWORD, mechanism via
    // KAFKA_SASL_MECHANISM, default scram-sha-256) when the broker is reachable
    // off-box. Left off, the client stays plaintext for local/dev brokers.
    const useSsl = process.env.KAFKA_SSL === "true";
    const saslUser = process.env.KAFKA_SASL_USERNAME;
    const saslPass = process.env.KAFKA_SASL_PASSWORD;
    const sasl = saslUser && saslPass
      ? { mechanism: (process.env.KAFKA_SASL_MECHANISM || "scram-sha-256") as any, username: saslUser, password: saslPass }
      : undefined;
    this.kafka = new Kafka({
      clientId: "exsiem-api",
      brokers: brokers.split(",").map(b => b.trim()),
      logLevel: logLevel.WARN,
      retry: { initialRetryTime: 100, retries: 8 },
      ...(useSsl ? { ssl: true } : {}),
      ...(sasl ? { sasl } : {}),
    });
    this.enabled = true;
    kLog.info("Kafka client initialized", { brokers, ssl: useSsl, sasl: !!sasl });
  }

  get isEnabled(): boolean { return this.enabled; }

  async connect(): Promise<void> {
    if (!this.kafka) return;
    this.producer = this.kafka.producer({
      createPartitioner: Partitioners.DefaultPartitioner,
      idempotent: true,
      transactionTimeout: 30_000,
      retry: { initialRetryTime: 100, retries: 5 },
    });
    await this.producer.connect();
    this.admin = this.kafka.admin();
    await this.admin.connect();
    await this.ensureTopics();
    kLog.info("Kafka producer connected");
  }

  private async ensureTopics(): Promise<void> {
    if (!this.admin) return;
    const existing = new Set(await this.admin.listTopics());
    const toCreate = Object.values(TOPICS)
      .filter(t => !existing.has(t))
      .map(topic => ({
        topic,
        // RAW_LOGS: wide for ingest parallelism. CUSTOM_PARSERS: exactly ONE
        // partition — consumers read partition 0 from the earliest offset and
        // must see every full-set publication in order.
        numPartitions: topic === TOPICS.RAW_LOGS ? 16 : topic === TOPICS.CUSTOM_PARSERS ? 1 : 4,
        replicationFactor: 1,
        configEntries: topic === TOPICS.CUSTOM_PARSERS
          ? [
              // Compacted control topic: the latest full-set message IS the
              // state, so a consumer starting from the earliest offset reaches
              // current state without replaying history.
              { name: "cleanup.policy", value: "compact" },
              { name: "compression.type", value: "lz4" },
              { name: "min.insync.replicas", value: "1" },
            ]
          : [
              { name: "retention.ms", value: "86400000" },         // 24 h
              { name: "compression.type", value: "lz4" },
              { name: "min.insync.replicas", value: "1" },
            ],
      }));
    if (toCreate.length > 0) {
      await this.admin.createTopics({ topics: toCreate });
      kLog.info("Created Kafka topics", { topics: toCreate.map(t => t.topic) });
    }
  }

  async publishRawLog(msg: RawLogMessage): Promise<void> {
    if (!this.producer) return;
    await this.producer.send({
      topic: TOPICS.RAW_LOGS,
      messages: [{
        key: msg.tenantId,               // partition by tenant for ordered processing
        value: JSON.stringify(msg),
        timestamp: Date.now().toString(),
      }],
    });
  }

  async publishRawLogBatch(msgs: RawLogMessage[]): Promise<void> {
    if (!this.producer || !msgs.length) return;
    await this.producer.send({
      topic: TOPICS.RAW_LOGS,
      messages: msgs.map(msg => ({
        key: msg.tenantId,
        value: JSON.stringify(msg),
        timestamp: Date.now().toString(),
      })),
    });
  }

  async publishAIResult(result: AIResultMessage): Promise<void> {
    if (!this.producer) return;
    await this.producer.send({
      topic: TOPICS.AI_RESULTS,
      messages: [{ key: result.tenantId, value: JSON.stringify(result) }],
    });
  }

  // Publish the FULL active custom-parser set for the Go processor lane. One
  // message, constant key (the topic is compacted, so the newest message per
  // key is retained — a constant key makes "latest publication" the state).
  async publishCustomParsers(payload: unknown): Promise<void> {
    if (!this.producer) return;
    await this.producer.send({
      topic: TOPICS.CUSTOM_PARSERS,
      messages: [{ key: "custom-parsers", value: JSON.stringify(payload) }],
    });
  }

  createConsumer(groupId: string): Consumer | null {
    if (!this.kafka) return null;
    const consumer = this.kafka.consumer({
      groupId,
      sessionTimeout: 30_000,
      heartbeatInterval: 3_000,
      maxBytesPerPartition: 10_485_760,   // 10 MB
      retry: { initialRetryTime: 100, retries: 8 },
    });
    this.consumers.set(groupId, consumer);
    return consumer;
  }

  /**
   * At-least-once: the handler returns `true` when the message was durably
   * accepted; only then is its offset resolved. eachMessage with autoCommit
   * committed the offset whether the write succeeded or the writer refused
   * the row under backpressure, so a punted line was simply lost (at-most-once
   * — the opposite of the Azure consumer). A refused/throwing message pauses
   * the partition briefly and is redelivered.
   */
  async subscribeAndConsume(
    groupId: string,
    topic: string,
    handler: (value: any, key: string) => Promise<boolean | void>,
  ): Promise<void> {
    const consumer = this.createConsumer(groupId);
    if (!consumer) return;
    await consumer.connect();
    await consumer.subscribe({ topic, fromBeginning: false });
    await consumer.run({
      partitionsConsumedConcurrently: 4,
      eachBatchAutoResolve: false,
      eachBatch: async ({ batch, resolveOffset, heartbeat, pause, isRunning, isStale }) => {
        for (const message of batch.messages) {
          if (!isRunning() || isStale()) break;
          let accepted = false;
          try {
            const value = JSON.parse(message.value?.toString() || "{}");
            const key   = message.key?.toString() || "";
            accepted = (await handler(value, key)) !== false;
          } catch (err: any) {
            // A message that cannot even be parsed is poison: resolve it, or the
            // partition would replay it forever.
            if (err instanceof SyntaxError) { accepted = true; }
            else kLog.error(`Consumer handler error on topic ${topic}: ${err instanceof Error ? err.message : String(err)}`, { stack: err instanceof Error ? err.stack : undefined });
          }
          if (!accepted) {
            const resume = pause();
            setTimeout(resume, 2000).unref?.();
            return; // unresolved → redelivered after the pause
          }
          resolveOffset(message.offset);
          await heartbeat();
        }
      },
    });
    kLog.info("Kafka consumer started", { groupId, topic });
  }

  async disconnect(): Promise<void> {
    if (this.producer) await this.producer.disconnect();
    for (const [, consumer] of this.consumers) await consumer.disconnect();
    if (this.admin) await this.admin.disconnect();
    kLog.info("Kafka client disconnected");
  }

  async ping(): Promise<boolean> {
    if (!this.admin) return false;
    try {
      await this.admin.listTopics();
      return true;
    } catch {
      return false;
    }
  }
}

export const kafka = new KafkaService();

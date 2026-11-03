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
  /**
   * The event's id as Node stored it (OPS-12). The Go processor writes its
   * ClickHouse row under this id instead of minting a fresh UUID, and carries
   * it through a punt, so one event is one id on every lane.
   */
  id?: string;
}

/**
 * Replication for the topics this server creates (OPS-19). They were created
 * with replicationFactor 1 and min.insync.replicas 1, so one broker loss lost
 * acknowledged messages however many brokers the cluster had.
 * KAFKA_REPLICATION_FACTOR (default: min(3, brokers in the cluster)) and
 * KAFKA_MIN_INSYNC_REPLICAS (default: RF − 1, at least 1). A requested RF
 * larger than the cluster is refused (topic creation would fail anyway) and
 * reported; an existing topic below the target is reported, not altered.
 */
export function kafkaReplicationTargets(brokerCount: number, env: NodeJS.ProcessEnv = process.env): {
  replicationFactor: number; minInsyncReplicas: number; problems: string[];
} {
  const problems: string[] = [];
  const brokers = Math.max(1, Math.floor(brokerCount) || 1);
  const parse = (v: string | undefined) => { const n = Number(v); return Number.isInteger(n) && n >= 1 ? n : null; };
  let rf = parse(env.KAFKA_REPLICATION_FACTOR) ?? Math.min(3, brokers);
  if (rf > brokers) {
    problems.push(`KAFKA_REPLICATION_FACTOR=${rf} exceeds the ${brokers} broker(s) in the cluster — using ${brokers}`);
    rf = brokers;
  }
  let minIsr = parse(env.KAFKA_MIN_INSYNC_REPLICAS) ?? Math.max(1, rf - 1);
  if (minIsr > rf) {
    problems.push(`KAFKA_MIN_INSYNC_REPLICAS=${minIsr} exceeds the replication factor ${rf} — using ${rf}`);
    minIsr = rf;
  }
  if (rf === 1) problems.push("topics have replication factor 1: losing that broker loses acknowledged messages (single-broker cluster or KAFKA_REPLICATION_FACTOR=1)");
  return { replicationFactor: rf, minInsyncReplicas: minIsr, problems };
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
    let brokerCount = 1;
    try { brokerCount = (await this.admin.describeCluster()).brokers.length || 1; }
    catch (err: any) { kLog.warn(`could not describe the Kafka cluster (${err?.message ?? String(err)}) — assuming 1 broker for topic replication`); }
    const repl = kafkaReplicationTargets(brokerCount);
    for (const p of repl.problems) kLog.warn(`Kafka replication: ${p}`);
    const existing = new Set(await this.admin.listTopics());
    const toCreate = Object.values(TOPICS)
      .filter(t => !existing.has(t))
      .map(topic => ({
        topic,
        // RAW_LOGS: wide for ingest parallelism. CUSTOM_PARSERS: exactly ONE
        // partition — consumers read partition 0 from the earliest offset and
        // must see every full-set publication in order.
        numPartitions: topic === TOPICS.RAW_LOGS ? 16 : topic === TOPICS.CUSTOM_PARSERS ? 1 : 4,
        replicationFactor: repl.replicationFactor,
        configEntries: topic === TOPICS.CUSTOM_PARSERS
          ? [
              // Compacted control topic: the latest full-set message IS the
              // state, so a consumer starting from the earliest offset reaches
              // current state without replaying history.
              { name: "cleanup.policy", value: "compact" },
              { name: "compression.type", value: "lz4" },
              { name: "min.insync.replicas", value: String(repl.minInsyncReplicas) },
            ]
          : [
              { name: "retention.ms", value: "86400000" },         // 24 h
              { name: "compression.type", value: "lz4" },
              { name: "min.insync.replicas", value: String(repl.minInsyncReplicas) },
            ],
      }));
    if (toCreate.length > 0) {
      await this.admin.createTopics({ topics: toCreate });
      kLog.info("Created Kafka topics", { topics: toCreate.map(t => t.topic), replicationFactor: repl.replicationFactor, minInsyncReplicas: repl.minInsyncReplicas });
    }
    // Existing topics are not altered (a partition reassignment is an operator
    // decision), but one below the target is said out loud, with the explicit
    // operator path that raises it (tools/kafka-raise-replication.ts, OPS-19).
    const already = Object.values(TOPICS).filter((t) => existing.has(t));
    if (already.length > 0) {
      try {
        const meta = await this.admin.fetchTopicMetadata({ topics: already });
        for (const t of meta.topics) {
          const rf = Math.min(...t.partitions.map((p: any) => (p.replicas ?? []).length || 1));
          if (rf < repl.replicationFactor) {
            kLog.warn(`Kafka topic ${t.name} has replication factor ${rf}, below the target ${repl.replicationFactor} — it does not survive a broker loss until its partitions are reassigned; plan that with \`npx tsx tools/kafka-raise-replication.ts\` and start it with --apply (never automatic)`);
          }
        }
      } catch (err: any) {
        kLog.warn(`could not read existing topic replication (${err?.message ?? String(err)})`);
      }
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

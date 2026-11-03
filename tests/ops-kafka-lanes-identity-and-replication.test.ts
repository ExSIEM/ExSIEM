/** ExSIEM — release regression test. */
/**
 * OPS-12 / OPS-19 — the Kafka lanes keep one identity per event, never loop,
 * and do not create single-copy topics on a multi-broker cluster.
 *
 * OPS-12: a line the Go processor punted back to Node was re-ingested with
 *   ingestSource "kafka-punt" and then PUBLISHED RAW again, so Go saw it again
 *   (and punts unclaimed lines again) — a feedback loop. Node and Go minted
 *   independent ids for the same event, so the two ClickHouse writers could
 *   store it twice. The raw message now carries Node's id; Go writes its row
 *   under it and a punt carries it back.
 * OPS-19: topics were auto-created with replication factor 1 and
 *   min.insync.replicas 1, and the Go producer used leader-only acks.
 *
 * Not exercised against a live broker (none here); the Go file could not be
 * compiled in this sandbox (module downloads are blocked) — its contract is
 * asserted at source and gofmt-checked.
 *
 * Run: npx tsx tests/ops-kafka-lanes-identity-and-replication.test.ts
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { loadModule } from "./_ops-vm-load";

process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };
const read = (p: string) => readFileSync(join(process.cwd(), p), "utf8");

console.log("\n── OPS-12: a punted line is re-ingested under its own id and not republished ──");
{
  let handler: any = null;
  const punt = loadModule("server/puntConsumer.ts", {
    "./kafkaClient": { kafka: { isEnabled: true, subscribeAndConsume: async (_g: string, _t: string, h: any) => { handler = h; } } },
  }, "", { NODE_ENV: "test", PUNT_CONSUMER: "on" });
  const calls: any[] = [];
  await punt.startPuntConsumer(async (logs: any[], tenantId: string, _b: string, src: string) => { calls.push({ logs, tenantId, src }); return { accepted: 1, dropped: 0 }; });
  await handler({ tenantId: "t1", line: "odd vendor line", receivedAt: "2026-01-01T00:00:00Z", ingestSource: "http-ingest", id: "0190a3c2-7e1f-8abc-9def-0123456789ab" });
  ok(calls[0]?.logs?.[0]?.id === "0190a3c2-7e1f-8abc-9def-0123456789ab", `the re-ingested row keeps the event's id (got ${calls[0]?.logs?.[0]?.id})`);
  ok(calls[0]?.src === "kafka-punt", "…and is ingested as kafka-punt");

  const routes = read("server/routes.ts");
  // processIngestedLogs moved whole to server/routes/ingestPipeline.ts (2.1403.0 module-size ratchet).
  const pipeline = read("server/routes/ingestPipeline.ts");
  const body = pipeline.slice(pipeline.indexOf("export async function processIngestedLogs"));
  ok(/if \(ingestSource !== "kafka-punt"\) \{\s*kafkaBatch\.push\(\{[^}]*id: logId \}\);/.test(body),
    "processIngestedLogs never republishes a punt-origin line, and publishes the rest with their id");
  ok(/ingestSource: "http-ingest",\s*id:\s*logId/.test(routes), "the generic ingest route publishes the id too");
  ok(/id\?: string;/.test(read("server/kafkaClient.ts")), "RawLogMessage carries the id");

  const go = read("go-processor/main.go");
  ok(/ID string `json:"id,omitempty"`/.test(go), "Go RawLogMessage reads the id (and a punt marshals it back)");
  ok(/id := rowIDFor\(raw\)/.test(go) && /uuid\.Parse\(raw\.ID\)/.test(go), "Go writes the ClickHouse row under the producer's id when it is a UUID");
}

console.log("\n── OPS-19: replication and acknowledgements ──");
{
  const kc = await import("../server/kafkaClient");
  const t3 = kc.kafkaReplicationTargets(3, {});
  ok(t3.replicationFactor === 3 && t3.minInsyncReplicas === 2 && t3.problems.length === 0, `3 brokers → RF 3, min ISR 2 (got ${t3.replicationFactor}/${t3.minInsyncReplicas})`);
  const t1 = kc.kafkaReplicationTargets(1, {});
  ok(t1.replicationFactor === 1 && t1.problems.some((p) => /replication factor 1/.test(p)), "1 broker → RF 1, and that is reported, not hidden");
  const over = kc.kafkaReplicationTargets(2, { KAFKA_REPLICATION_FACTOR: "5", KAFKA_MIN_INSYNC_REPLICAS: "4" } as any);
  ok(over.replicationFactor === 2 && over.minInsyncReplicas === 2 && over.problems.length >= 2, "an RF above the cluster or a min ISR above RF is clamped and reported");
  const src = read("server/kafkaClient.ts");
  ok(!/replicationFactor: 1,/.test(src) && /replicationFactor: repl\.replicationFactor/.test(src), "topic creation uses the computed RF");
  ok(/fetchTopicMetadata/.test(src), "existing topics below the target are reported");
  const go = read("go-processor/main.go");
  ok(/RequiredAcks:\s+requiredAcksFromEnv\(\)/.test(go) && /default:\s*return kafka\.RequireAll/.test(go), "the Go producer waits for all in-sync replicas by default");
}

console.log(`\nOPS kafka lanes: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);

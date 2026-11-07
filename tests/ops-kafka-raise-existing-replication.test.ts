/** ExSIEM — release regression test. */
/**
 * OPS-19 (round 2) — existing Kafka topics below the replication target were
 * only reported at startup; there was no path to raise them. This gate drives
 * the explicit operator path (server/lib/kafkaReplicationRaise.ts, run by
 * tools/kafka-raise-replication.ts) against a mocked admin client and pins:
 *   - a dry run reads only — no alter* call reaches the cluster;
 *   - --apply reassigns each under-replicated partition keeping every current
 *     replica (leader first) and spreading the new ones across brokers;
 *   - min.insync.replicas is NOT raised while a topic still has fewer replicas
 *     (that would refuse every acks=all write), and IS raised on a re-run once
 *     the copy has finished — carrying the topic's other overrides forward,
 *     because AlterConfigs replaces the whole topic config;
 *   - an in-progress reassignment, an oversized target, or a foreign topic
 *     refuses the whole run with nothing written;
 *   - an existing higher min.insync.replicas is never lowered;
 *   - nothing in server/ invokes the raise automatically.
 *
 * Run: npx tsx tests/ops-kafka-raise-existing-replication.test.ts
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { raiseKafkaReplication, planReplicationRaise, type ReplicationAdmin } from "../server/lib/kafkaReplicationRaise";
import { TOPICS } from "../server/kafkaClient";

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };

type Part = { partitionId: number; leader: number; replicas: number[]; isr: number[] };
interface MockState {
  brokers: number[];
  topics: Record<string, Part[]>;
  configs: Record<string, Array<{ configName: string; configValue: string | null; isDefault: boolean; configSource: number; isSensitive: boolean; readOnly: boolean }>>;
  ongoing: Array<{ topic: string; partitions: Array<{ partitionIndex: number }> }>;
}
function mockAdmin(s: MockState) {
  const writes: Array<{ call: string; arg: any }> = [];
  const admin: ReplicationAdmin = {
    async describeCluster() { return { brokers: s.brokers.map((nodeId) => ({ nodeId })) }; },
    async listTopics() { return Object.keys(s.topics); },
    async fetchTopicMetadata({ topics }) { return { topics: topics.map((name) => ({ name, partitions: s.topics[name] })) }; },
    async listPartitionReassignments() { return { topics: s.ongoing }; },
    async describeConfigs({ resources }) {
      return { resources: resources.map((r) => ({ resourceName: r.name, errorCode: 0, errorMessage: null, configEntries: s.configs[r.name] ?? [] })) };
    },
    async alterPartitionReassignments(arg) { writes.push({ call: "alterPartitionReassignments", arg }); },
    async alterConfigs(arg) { writes.push({ call: "alterConfigs", arg }); },
  };
  return { admin, writes };
}
const topicCfg = (extra: Array<[string, string]> = [], minIsr: string | null = "1") => [
  ...(minIsr !== null ? [{ configName: "min.insync.replicas", configValue: minIsr, isDefault: false, configSource: 1, isSensitive: false, readOnly: false }] : []),
  ...extra.map(([k, v]) => ({ configName: k, configValue: v, isDefault: false, configSource: 1, isSensitive: false, readOnly: false })),
  // A broker default: must NOT be pinned onto the topic by the rewrite.
  { configName: "segment.bytes", configValue: "1073741824", isDefault: true, configSource: 5, isSensitive: false, readOnly: false },
];
const rf1 = (n: number, leaders: number[]): Part[] =>
  Array.from({ length: n }, (_, i) => ({ partitionId: i, leader: leaders[i % leaders.length], replicas: [leaders[i % leaders.length]], isr: [leaders[i % leaders.length]] }));

const ENV = {} as NodeJS.ProcessEnv;   // defaults: RF min(3, brokers), min ISR RF-1

function baseState(): MockState {
  return {
    brokers: [1, 2, 3],
    topics: {
      [TOPICS.RAW_LOGS]: rf1(6, [1, 2, 3]),
      [TOPICS.CUSTOM_PARSERS]: rf1(1, [2]),
    },
    configs: {
      [TOPICS.RAW_LOGS]: topicCfg([["retention.ms", "86400000"], ["compression.type", "lz4"]]),
      [TOPICS.CUSTOM_PARSERS]: topicCfg([["cleanup.policy", "compact"], ["compression.type", "lz4"]]),
    },
    ongoing: [],
  };
}

console.log("\n── dry run reads only ──");
{
  const s = baseState();
  const { admin, writes } = mockAdmin(s);
  const r = await raiseKafkaReplication(admin, { env: ENV });
  ok(writes.length === 0 && r.applied === false, `no alter* call without --apply (got ${writes.map((w) => w.call).join(",") || "none"})`);
  const raw = r.plan.topics.find((t) => t.topic === TOPICS.RAW_LOGS)!;
  ok(r.plan.replicationFactor === 3 && raw.reassign.length === 6, `plans all 6 raw-logs partitions to RF 3 (got rf=${r.plan.replicationFactor}, ${raw.reassign.length})`);
}

console.log("\n── --apply: reassign, keep every replica, leader first, spread ──");
let afterApply: MockState;
{
  const s = baseState();
  const { admin, writes } = mockAdmin(s);
  const r = await raiseKafkaReplication(admin, { apply: true, env: ENV });
  const re = writes.find((w) => w.call === "alterPartitionReassignments");
  ok(!!re, "alterPartitionReassignments was called");
  const all = (re?.arg.topics ?? []).flatMap((t: any) => t.partitionAssignment.map((p: any) => ({ topic: t.topic, ...p })));
  const original = (topic: string, p: number) => s.topics[topic].find((x) => x.partitionId === p)!;
  ok(all.length === 7 && all.every((a: any) => a.replicas.length === 3 && new Set(a.replicas).size === 3),
    `every under-replicated partition gets 3 distinct replicas (got ${JSON.stringify(all.map((a: any) => a.replicas))})`);
  ok(all.every((a: any) => a.replicas[0] === original(a.topic, a.partition).leader && original(a.topic, a.partition).replicas.every((x) => a.replicas.includes(x))),
    "each keeps its current replicas with the current leader first");
  const load = new Map<number, number>();
  for (const a of all) for (const b of a.replicas) load.set(b, (load.get(b) ?? 0) + 1);
  const counts = [...load.values()];
  ok(Math.max(...counts) - Math.min(...counts) <= 1, `replicas spread across brokers (load ${JSON.stringify(Object.fromEntries(load))})`);
  ok(!writes.some((w) => w.call === "alterConfigs"),
    "min.insync.replicas is not raised while the topics still have 1 replica (acks=all writes would be refused)");
  ok(r.plan.topics.every((t) => t.minIsr.action === "after-reassignment"), "…and the plan says it happens on a re-run after the copy");
  // The cluster after the reassignment completes.
  afterApply = baseState();
  for (const a of all) {
    const p = afterApply.topics[a.topic].find((x) => x.partitionId === a.partition)!;
    p.replicas = a.replicas; p.isr = a.replicas;
  }
}

console.log("\n── re-run after the copy: raise min ISR, keep the other overrides ──");
{
  const { admin, writes } = mockAdmin(afterApply!);
  const r = await raiseKafkaReplication(admin, { apply: true, env: ENV });
  ok(!writes.some((w) => w.call === "alterPartitionReassignments"), "nothing left to reassign");
  const ac = writes.find((w) => w.call === "alterConfigs");
  const res = (name: string) => (ac?.arg.resources ?? []).find((x: any) => x.name === name);
  const entries = (name: string) => Object.fromEntries((res(name)?.configEntries ?? []).map((e: any) => [e.name, e.value]));
  ok(entries(TOPICS.RAW_LOGS)["min.insync.replicas"] === "2" && entries(TOPICS.CUSTOM_PARSERS)["min.insync.replicas"] === "2",
    `min.insync.replicas raised to 2 on both topics (got ${JSON.stringify(ac?.arg.resources)})`);
  ok(entries(TOPICS.CUSTOM_PARSERS)["cleanup.policy"] === "compact" && entries(TOPICS.CUSTOM_PARSERS)["compression.type"] === "lz4",
    "custom-parsers keeps cleanup.policy=compact and compression (AlterConfigs replaces the whole set)");
  ok(entries(TOPICS.RAW_LOGS)["retention.ms"] === "86400000", "raw-logs keeps its retention.ms override");
  ok(!("segment.bytes" in entries(TOPICS.RAW_LOGS)), "a broker default is not pinned onto the topic");
  ok(r.minIsrRaised.length === 2 && r.applied, "result reports both raised");
}

console.log("\n── refusals write nothing ──");
{
  const s = baseState();
  s.ongoing = [{ topic: TOPICS.RAW_LOGS, partitions: [{ partitionIndex: 0 }] }];
  const { admin, writes } = mockAdmin(s);
  const r = await raiseKafkaReplication(admin, { apply: true, env: ENV });
  ok(writes.length === 0 && r.plan.refusals.some((x) => /already in progress/.test(x)), "a reassignment already running refuses the run");
}
{
  const s = baseState();
  const { admin, writes } = mockAdmin(s);
  const r = await raiseKafkaReplication(admin, { apply: true, env: { KAFKA_REPLICATION_FACTOR: "5" } as any });
  ok(writes.length === 0 && r.plan.refusals.some((x) => /larger than the 3 broker/.test(x)), "RF 5 on 3 brokers is refused, not clamped");
}
{
  const s = baseState();
  const { admin, writes } = mockAdmin(s);
  const r = await raiseKafkaReplication(admin, { apply: true, env: ENV, topics: ["__consumer_offsets"] });
  ok(writes.length === 0 && r.plan.refusals.some((x) => /not an ExSIEM topic/.test(x)), "a topic the server does not own is refused");
}

console.log("\n── never lowered, never re-touched ──");
{
  const s = baseState();
  s.topics[TOPICS.RAW_LOGS] = s.topics[TOPICS.RAW_LOGS].map((p) => ({ ...p, replicas: [p.leader, ...[1, 2, 3].filter((b) => b !== p.leader)] }));
  s.configs[TOPICS.RAW_LOGS] = topicCfg([["retention.ms", "86400000"]], "3");
  const { admin, writes } = mockAdmin(s);
  const r = await raiseKafkaReplication(admin, { apply: true, env: ENV, topics: [TOPICS.RAW_LOGS] });
  ok(r.plan.topics[0].reassign.length === 0 && r.plan.topics[0].minIsr.action === "keep" && writes.length === 0,
    "a topic already at RF 3 with min ISR 3 is left exactly as it is");
  const p = planReplicationRaise([1, 2, 3, 4], [{ name: "t", partitions: [{ partitionId: 0, leader: 4, replicas: [2, 4] }] }], { replicationFactor: 3, minInsyncReplicas: 2 });
  ok(JSON.stringify(p.topics[0].reassign[0]?.to.slice(0, 2)) === "[4,2]" && p.topics[0].reassign[0].to.length === 3,
    `RF2 → RF3 keeps [leader 4, 2] and adds one (got ${JSON.stringify(p.topics[0].reassign[0]?.to)})`);
}

console.log("\n── opt-in only ──");
{
  const walk = (d: string): string[] => readdirSync(d).flatMap((f) => { const p = join(d, f); return statSync(p).isDirectory() ? walk(p) : p.endsWith(".ts") ? [p] : []; });
  const callers = walk(join(process.cwd(), "server")).filter((f) => !f.endsWith("kafkaReplicationRaise.ts") && /kafkaReplicationRaise/.test(readFileSync(f, "utf8")));
  ok(callers.length === 0, `no server module imports the raise (got ${callers.join(", ") || "none"}) — only tools/kafka-raise-replication.ts runs it`);
  const tool = readFileSync(join(process.cwd(), "tools", "kafka-raise-replication.ts"), "utf8");
  ok(/apply\s*=\s*args\.includes\("--apply"\)/.test(tool) && /raiseKafkaReplication\([^)]*\{\s*apply,/.test(tool), "the tool applies only with --apply");
  const client = readFileSync(join(process.cwd(), "server", "kafkaClient.ts"), "utf8");
  ok(/tools\/kafka-raise-replication\.ts/.test(client), "the startup warning names the tool");
}

console.log(`\nOPS-19 raise existing Kafka replication: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);

/**
 * Raise the replication of EXISTING ExSIEM Kafka topics (OPS-19).
 *
 * The server creates its topics at `min(3, brokers)` replicas with
 * `min.insync.replicas` one less (kafkaClient.ts, `kafkaReplicationTargets`),
 * but a topic that already existed — created by an earlier release at
 * replication factor 1 — is only REPORTED at startup. Changing it is a
 * partition reassignment: it copies every partition's data to new brokers,
 * costs network and disk for as long as that takes, and is an operator
 * decision. So it is never automatic. This module is the explicit path:
 * `tools/kafka-raise-replication.ts` plans by default and changes nothing
 * until it is run with `--apply`.
 *
 * What it does, in order, against the admin client it is given:
 *   1. describeCluster / fetchTopicMetadata — the brokers and each partition's
 *      current replica list.
 *   2. listPartitionReassignments — refuses to add a reassignment on top of one
 *      already running for these topics.
 *   3. Plans: a partition below the target keeps EVERY current replica, leader
 *      first, and gains the least-loaded brokers it is not already on. Nothing
 *      is ever removed and a partition at or above the target is not touched,
 *      so the plan can only raise durability. A target larger than the cluster
 *      is refused, not clamped — the operator asked for something the cluster
 *      cannot hold.
 *   4. alterPartitionReassignments (Kafka's AlterPartitionReassignments API)
 *      for the planned partitions.
 *   5. `min.insync.replicas` is raised only on a topic whose partitions ALL
 *      already carry the target replica count. Raising it while a topic is
 *      still at fewer replicas would make every acks=all write to it fail
 *      (NOT_ENOUGH_REPLICAS) until the copy finished — so such a topic is
 *      reported as "re-run after the reassignment completes", and a re-run is
 *      how that step happens. Never lowered.
 *
 * AlterConfigs is NOT incremental (kafkajs has no IncrementalAlterConfigs): it
 * replaces the topic's whole dynamic configuration with the entries given, so
 * sending min.insync.replicas alone would silently drop retention.ms,
 * compression.type and — on exsiem.custom-parsers — cleanup.policy=compact.
 * The change therefore carries every topic-level override read back from
 * describeConfigs, with only min.insync.replicas changed, and a topic with a
 * sensitive override (whose value the broker will not return) is refused
 * rather than rewritten without it.
 *
 * CreatePartitions changes a topic's partition COUNT, not its replication, and
 * is not used here.
 */
import { TOPICS, kafkaReplicationTargets } from "../kafkaClient";

/** The admin calls this module makes — a kafkajs `Admin` satisfies it. */
export interface ReplicationAdmin {
  describeCluster(): Promise<{ brokers: Array<{ nodeId: number }> }>;
  fetchTopicMetadata(o: { topics: string[] }): Promise<{ topics: Array<{ name: string; partitions: Array<{ partitionId: number; leader: number; replicas: number[]; isr?: number[] }> }> }>;
  listTopics(): Promise<string[]>;
  listPartitionReassignments(o: { topics?: Array<{ topic: string; partitions: number[] }>; timeout?: number }): Promise<{ topics: Array<{ topic: string; partitions: Array<{ partitionIndex: number }> }> }>;
  alterPartitionReassignments(o: { topics: Array<{ topic: string; partitionAssignment: Array<{ partition: number; replicas: number[] }> }>; timeout?: number }): Promise<void>;
  describeConfigs(o: { resources: Array<{ type: number; name: string }>; includeSynonyms: boolean }): Promise<{ resources: Array<{ resourceName: string; errorCode: number; errorMessage?: string | null; configEntries: Array<{ configName: string; configValue: string | null; isDefault: boolean; configSource: number; isSensitive: boolean; readOnly: boolean }> }> }>;
  alterConfigs(o: { validateOnly: boolean; resources: Array<{ type: number; name: string; configEntries: Array<{ name: string; value: string }> }> }): Promise<unknown>;
}

/** kafkajs ConfigResourceTypes.TOPIC / ConfigSource.TOPIC_CONFIG — literal so this module does not need the runtime enum. */
const RESOURCE_TOPIC = 2;
const SOURCE_TOPIC_CONFIG = 1;

export interface PartitionPlan { partition: number; from: number[]; to: number[] }
export interface TopicPlan {
  topic: string;
  /** Lowest replica count across the topic's partitions now. */
  currentReplicationFactor: number;
  reassign: PartitionPlan[];
  /** What happens to min.insync.replicas on this run. */
  minIsr: { current: number | null; target: number; action: "raise" | "keep" | "after-reassignment" | "refused"; reason?: string };
}
export interface ReplicationRaisePlan {
  brokers: number[];
  replicationFactor: number;
  minInsyncReplicas: number;
  topics: TopicPlan[];
  /** Anything that stops --apply. Empty means the plan is safe to apply. */
  refusals: string[];
  /** Topics asked for that do not exist (nothing to raise). */
  missing: string[];
}

/**
 * Pure planner. `load` counts replicas per broker across the topics being
 * planned (including what this plan adds), so new replicas spread instead of
 * all landing on the lowest node id.
 */
export function planReplicationRaise(
  brokers: number[],
  topics: Array<{ name: string; partitions: Array<{ partitionId: number; leader: number; replicas: number[] }> }>,
  target: { replicationFactor: number; minInsyncReplicas: number },
): { topics: Array<{ topic: string; currentReplicationFactor: number; reassign: PartitionPlan[] }>; refusals: string[] } {
  const refusals: string[] = [];
  const nodes = [...new Set(brokers)].sort((a, b) => a - b);
  if (target.replicationFactor > nodes.length) {
    refusals.push(`replication factor ${target.replicationFactor} is larger than the ${nodes.length} broker(s) in the cluster — nothing can be placed`);
  }
  const load = new Map<number, number>(nodes.map((n) => [n, 0]));
  for (const t of topics) for (const p of t.partitions) for (const r of p.replicas) load.set(r, (load.get(r) ?? 0) + 1);

  const out: Array<{ topic: string; currentReplicationFactor: number; reassign: PartitionPlan[] }> = [];
  for (const t of [...topics].sort((a, b) => a.name.localeCompare(b.name))) {
    const parts = [...t.partitions].sort((a, b) => a.partitionId - b.partitionId);
    const currentRf = parts.length ? Math.min(...parts.map((p) => p.replicas.length)) : 0;
    const reassign: PartitionPlan[] = [];
    if (refusals.length === 0) {
      for (const p of parts) {
        if (p.replicas.length >= target.replicationFactor) continue;
        // Leader first, then the rest in their current order: the preferred
        // leader does not move, and nothing already holding data is dropped.
        const kept = [p.leader, ...p.replicas.filter((r) => r !== p.leader)].filter((r) => p.replicas.includes(r));
        const to = [...kept];
        while (to.length < target.replicationFactor) {
          const candidate = nodes
            .filter((n) => !to.includes(n))
            .sort((a, b) => (load.get(a)! - load.get(b)!) || (a - b))[0];
          if (candidate === undefined) break;
          to.push(candidate);
          load.set(candidate, load.get(candidate)! + 1);
        }
        reassign.push({ partition: p.partitionId, from: [...p.replicas], to });
      }
    }
    out.push({ topic: t.name, currentReplicationFactor: currentRf, reassign });
  }
  return { topics: out, refusals };
}

const EXSIEM_TOPICS: readonly string[] = Object.values(TOPICS);

/** Read the cluster and build the plan. Changes nothing. */
export async function buildReplicationRaisePlan(
  admin: ReplicationAdmin,
  opts: { topics?: string[]; env?: NodeJS.ProcessEnv } = {},
): Promise<ReplicationRaisePlan> {
  const env = opts.env ?? process.env;
  const requested = opts.topics && opts.topics.length ? opts.topics : [...EXSIEM_TOPICS];
  const refusals: string[] = [];
  const foreign = requested.filter((t) => !EXSIEM_TOPICS.includes(t));
  if (foreign.length) refusals.push(`not an ExSIEM topic: ${foreign.join(", ")} — this tool only changes the topics the server owns (${EXSIEM_TOPICS.join(", ")})`);

  const cluster = await admin.describeCluster();
  const brokers = cluster.brokers.map((b) => b.nodeId);
  // The same target the server creates new topics with — one setting, one meaning.
  const targets = kafkaReplicationTargets(brokers.length, env);
  // kafkaReplicationTargets clamps an oversized request to the cluster; an
  // explicit request this tool cannot honour is refused instead.
  const asked = Number(env.KAFKA_REPLICATION_FACTOR);
  const replicationFactor = Number.isInteger(asked) && asked >= 1 ? asked : targets.replicationFactor;
  const askedIsr = Number(env.KAFKA_MIN_INSYNC_REPLICAS);
  let minInsyncReplicas = Number.isInteger(askedIsr) && askedIsr >= 1 ? askedIsr : Math.max(1, replicationFactor - 1);
  if (minInsyncReplicas > replicationFactor) {
    refusals.push(`KAFKA_MIN_INSYNC_REPLICAS=${minInsyncReplicas} exceeds the replication factor ${replicationFactor}`);
    minInsyncReplicas = replicationFactor;
  }

  const existing = new Set(await admin.listTopics());
  const wanted = requested.filter((t) => EXSIEM_TOPICS.includes(t));
  const present = wanted.filter((t) => existing.has(t));
  const missing = wanted.filter((t) => !existing.has(t));
  const meta = present.length ? (await admin.fetchTopicMetadata({ topics: present })).topics : [];
  const planned = planReplicationRaise(brokers, meta, { replicationFactor, minInsyncReplicas });
  refusals.push(...planned.refusals);

  // A reassignment already running for one of these topics: adding another on
  // top would replace its target mid-copy. Refuse; the operator re-runs later.
  if (present.length) {
    const ongoing = await admin.listPartitionReassignments({});
    for (const t of ongoing.topics ?? []) {
      if (present.includes(t.topic) && (t.partitions ?? []).length > 0) {
        refusals.push(`a partition reassignment is already in progress for ${t.topic} (partitions ${t.partitions.map((p) => p.partitionIndex).join(",")}) — re-run when it has completed`);
      }
    }
  }

  // Current min.insync.replicas and the topic-level overrides an AlterConfigs
  // must carry forward (see the header: AlterConfigs replaces, it does not merge).
  const configs = present.length
    ? await admin.describeConfigs({ resources: present.map((name) => ({ type: RESOURCE_TOPIC, name })), includeSynonyms: false })
    : { resources: [] };
  const byTopic = new Map(configs.resources.map((r) => [r.resourceName, r]));

  const topics: TopicPlan[] = planned.topics.map((t) => {
    const res = byTopic.get(t.topic);
    const isrEntry = res?.configEntries.find((e) => e.configName === "min.insync.replicas");
    const current = isrEntry?.configValue != null ? Number(isrEntry.configValue) : null;
    const minIsr: TopicPlan["minIsr"] = { current, target: minInsyncReplicas, action: "keep" };
    if (!res || res.errorCode) {
      minIsr.action = "refused";
      minIsr.reason = `could not read the topic's configuration${res?.errorMessage ? ` (${res.errorMessage})` : ""}`;
    } else if (current !== null && current >= minInsyncReplicas) {
      minIsr.action = "keep";
    } else if (t.reassign.length > 0 || t.currentReplicationFactor < replicationFactor) {
      minIsr.action = "after-reassignment";
      minIsr.reason = `the topic has ${t.currentReplicationFactor} replica(s) now; raising min.insync.replicas before the copy finishes would refuse every acks=all write — re-run this tool when the reassignment has completed`;
    } else if (res.configEntries.some((e) => e.configSource === SOURCE_TOPIC_CONFIG && e.isSensitive)) {
      minIsr.action = "refused";
      minIsr.reason = "the topic has a sensitive configuration override whose value the broker does not return; AlterConfigs would drop it — set min.insync.replicas with kafka-configs --alter --add-config instead";
    } else {
      minIsr.action = "raise";
    }
    return { ...t, minIsr };
  });

  return { brokers, replicationFactor, minInsyncReplicas, topics, refusals, missing };
}

export interface ReplicationRaiseResult {
  plan: ReplicationRaisePlan;
  applied: boolean;
  reassigned: Array<{ topic: string; partitions: number[] }>;
  minIsrRaised: string[];
}

/**
 * Plan, and with `apply: true` carry the plan out. Without `apply` this is a
 * dry run: the admin client sees reads only. A plan with refusals is never
 * applied, in whole or in part.
 */
export async function raiseKafkaReplication(
  admin: ReplicationAdmin,
  opts: { apply?: boolean; topics?: string[]; env?: NodeJS.ProcessEnv } = {},
): Promise<ReplicationRaiseResult> {
  const plan = await buildReplicationRaisePlan(admin, opts);
  const result: ReplicationRaiseResult = { plan, applied: false, reassigned: [], minIsrRaised: [] };
  if (!opts.apply || plan.refusals.length > 0) return result;

  const reassign = plan.topics.filter((t) => t.reassign.length > 0);
  if (reassign.length) {
    await admin.alterPartitionReassignments({
      topics: reassign.map((t) => ({
        topic: t.topic,
        partitionAssignment: t.reassign.map((p) => ({ partition: p.partition, replicas: p.to })),
      })),
    });
    result.reassigned = reassign.map((t) => ({ topic: t.topic, partitions: t.reassign.map((p) => p.partition) }));
  }

  const raise = plan.topics.filter((t) => t.minIsr.action === "raise");
  if (raise.length) {
    const configs = await admin.describeConfigs({ resources: raise.map((t) => ({ type: RESOURCE_TOPIC, name: t.topic })), includeSynonyms: false });
    const resources = raise.map((t) => {
      const res = configs.resources.find((r) => r.resourceName === t.topic);
      const overrides = (res?.configEntries ?? [])
        .filter((e) => e.configSource === SOURCE_TOPIC_CONFIG && !e.readOnly && e.configName !== "min.insync.replicas" && e.configValue != null)
        .map((e) => ({ name: e.configName, value: String(e.configValue) }));
      return { type: RESOURCE_TOPIC, name: t.topic, configEntries: [...overrides, { name: "min.insync.replicas", value: String(plan.minInsyncReplicas) }] };
    });
    await admin.alterConfigs({ validateOnly: false, resources });
    result.minIsrRaised = raise.map((t) => t.topic);
  }
  result.applied = true;
  return result;
}

/** Human-readable plan/result, one line per decision. */
export function formatReplicationRaise(r: ReplicationRaiseResult, apply: boolean): string[] {
  const { plan } = r;
  const lines: string[] = [];
  lines.push(`brokers: ${plan.brokers.join(", ") || "(none)"} — target replication factor ${plan.replicationFactor}, min.insync.replicas ${plan.minInsyncReplicas}`);
  for (const m of plan.missing) lines.push(`${m}: does not exist (the server creates it at the target when it starts)`);
  for (const t of plan.topics) {
    if (t.reassign.length === 0) lines.push(`${t.topic}: replication factor ${t.currentReplicationFactor} — no reassignment needed`);
    for (const p of t.reassign) lines.push(`${t.topic}[${p.partition}]: replicas ${p.from.join(",")} → ${p.to.join(",")}`);
    const i = t.minIsr;
    if (i.action === "raise") lines.push(`${t.topic}: min.insync.replicas ${i.current ?? "(broker default)"} → ${i.target}`);
    else if (i.action === "keep") lines.push(`${t.topic}: min.insync.replicas ${i.current} kept (not lowered)`);
    else lines.push(`${t.topic}: min.insync.replicas not changed on this run — ${i.reason}`);
  }
  for (const x of plan.refusals) lines.push(`REFUSED: ${x}`);
  if (plan.refusals.length) lines.push("Nothing was changed.");
  else if (!apply) lines.push("Dry run — nothing was changed. Re-run with --apply to start the reassignment.");
  else lines.push(`Applied: ${r.reassigned.length} topic(s) reassigning, min.insync.replicas raised on ${r.minIsrRaised.length}. Progress: kafka-reassign-partitions --list, or re-run this tool (it refuses while a reassignment is running).`);
  return lines;
}

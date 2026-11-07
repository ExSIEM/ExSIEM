/**
 * Raise the replication of the ExSIEM Kafka topics that already exist (OPS-19).
 *
 *   npx tsx tools/kafka-raise-replication.ts            # plan only, changes nothing
 *   npx tsx tools/kafka-raise-replication.ts --apply    # start the reassignment
 *   npx tsx tools/kafka-raise-replication.ts --topics exsiem.raw-logs,exsiem.detections
 *
 * Reads the same environment as the server: KAFKA_BROKERS, KAFKA_SSL,
 * KAFKA_SASL_USERNAME / KAFKA_SASL_PASSWORD / KAFKA_SASL_MECHANISM, and the
 * target from KAFKA_REPLICATION_FACTOR / KAFKA_MIN_INSYNC_REPLICAS (default
 * min(3, brokers) and one less). Run it from the install directory so the
 * server's .env is loaded: `set -a; . ./.env; set +a` first.
 *
 * Nothing here runs automatically, and without --apply the admin client is
 * only read. See server/lib/kafkaReplicationRaise.ts for what --apply does and
 * why min.insync.replicas waits for a second run.
 */
import { Kafka, logLevel } from "kafkajs";
import { raiseKafkaReplication, formatReplicationRaise, type ReplicationAdmin } from "../server/lib/kafkaReplicationRaise";

async function main(): Promise<number> {
  const args = process.argv.slice(2);
  if (args.includes("--help") || args.includes("-h")) {
    console.log("usage: npx tsx tools/kafka-raise-replication.ts [--apply] [--topics a,b]");
    return 0;
  }
  const apply = args.includes("--apply");
  const ti = args.indexOf("--topics");
  const topics = ti >= 0 && args[ti + 1] ? args[ti + 1].split(",").map((s) => s.trim()).filter(Boolean) : undefined;
  const brokers = process.env.KAFKA_BROKERS;
  if (!brokers) {
    console.error("KAFKA_BROKERS is not set — there is no Kafka cluster configured for this server.");
    return 2;
  }
  const saslUser = process.env.KAFKA_SASL_USERNAME;
  const saslPass = process.env.KAFKA_SASL_PASSWORD;
  const kafka = new Kafka({
    clientId: "exsiem-replication-tool",
    brokers: brokers.split(",").map((b) => b.trim()).filter(Boolean),
    logLevel: logLevel.WARN,
    ...(process.env.KAFKA_SSL === "true" ? { ssl: true } : {}),
    ...(saslUser && saslPass
      ? { sasl: { mechanism: (process.env.KAFKA_SASL_MECHANISM || "scram-sha-256") as any, username: saslUser, password: saslPass } }
      : {}),
  });
  const admin = kafka.admin();
  await admin.connect();
  try {
    const result = await raiseKafkaReplication(admin as unknown as ReplicationAdmin, { apply, topics });
    for (const line of formatReplicationRaise(result, apply)) console.log(line);
    return result.plan.refusals.length ? 1 : 0;
  } finally {
    await admin.disconnect();
  }
}

main().then((code) => process.exit(code), (err) => {
  console.error(`kafka-raise-replication failed: ${err?.message ?? String(err)}`);
  process.exit(1);
});

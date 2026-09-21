/**
 * Child harness for tests/cluster-coldstart-shutdown-race.test.ts.
 *
 * It runs the REAL server/cluster.ts primary (startCluster) with a worker body
 * that deliberately never opens a listener, so the cold-start stagger — "fork
 * slot 1 alone, hold slots 2..N until it is listening" — is still holding when
 * the test sends SIGTERM to this primary. That is the exact window M-09 lives
 * in.
 *
 * Markers on stdout, one per line, are the test's only contract with this file:
 *   PRIMARY <pid>          the cluster primary is up
 *   WORKER-ONLINE <pid>    a worker process reached 'online' on the primary
 *   WORKER-BODY <pid>      a worker process actually started its server body
 */
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
process.env.FIELD_ENCRYPTION_KEY ||= "0".repeat(64);
process.env.SESSION_SECRET ||= "test-session-secret-at-least-32-chars-long";
process.env.EXSIEM_OFFLINE ||= "true";
process.env.NODE_ENV ||= "production";
process.env.CLUSTER_WORKERS ||= "2";

import cluster from "node:cluster";
import net from "node:net";
import { startCluster } from "../../server/cluster.ts";

startCluster(async () => {
  // A worker: alive, and — unless HARNESS_LISTEN says otherwise — NEVER
  // listening, so the primary's cold-start stagger keeps holding slots 2..N.
  // Exit promptly on SIGTERM the way the real worker's graceful shutdown does,
  // so the primary sees a clean drain.
  process.on("SIGTERM", () => process.exit(0));
  process.on("SIGINT", () => process.exit(0));
  if (process.env.HARNESS_LISTEN === "1") {
    await new Promise<void>((resolve) => {
      const s = net.createServer();
      s.on("error", () => resolve());
      s.listen(0, "127.0.0.1", () => resolve());
    });
  }
  process.stdout.write(`WORKER-BODY ${process.pid}\n`);
  await new Promise<void>(() => { /* never resolves — this worker just lives */ });
});

if (cluster.isPrimary) {
  cluster.on("online", (w) => process.stdout.write(`WORKER-ONLINE ${w.process.pid}\n`));
  process.stdout.write(`PRIMARY ${process.pid}\n`);
}

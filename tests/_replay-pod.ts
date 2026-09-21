/**
 * One simulated pod, for tests/helm-replay-topology.test.ts.
 *
 * Boots the REAL server/authReplayGuard.ts in its own process with the
 * environment a Helm pod would actually receive, points it at an unreachable
 * replay store, and prints the verdict for one artifact as JSON on stdout:
 *
 *   { pod, accepted, topology, verified }
 *
 * A separate process per pod is the point: the fallback is a per-process Map,
 * so the defect (each pod accepting the same one-time artifact once) can only
 * be reproduced — or proved absent — across real process boundaries. Pinning a
 * topology inside one process would share that Map and prove nothing.
 *
 * Not a *.test.ts file on purpose: the aggregate runner discovers those by that
 * suffix, and this is a fixture the gate spawns — the `_` prefix matches the
 * other test helpers (_free-port.ts, _route-source.ts).
 */
process.env.DATABASE_URL ||= "postgresql://pod:pod@127.0.0.1:1/replay_pod_unreachable";
process.env.SESSION_SECRET ||= "f3a9c1e7b2d4068a5c7e9f1b3d5a7c9e1f3b5d7a9c1e3f5b7d9a1c3e5f7b9d1a";
process.env.EXSIEM_OFFLINE = "true";
process.env.LOG_LEVEL ||= "silent";

const pod = process.env.POD_NAME ?? "pod";
const key = process.env.ARTIFACT_KEY ?? "totp:shared-artifact:123456";

const { claimOnce, currentReplayGuardTopology, isVerifiedSingleWorker } = await import("../server/authReplayGuard");

const topology = currentReplayGuardTopology();
const verified = isVerifiedSingleWorker(topology);
const accepted = await claimOnce(key, 60_000);

process.stdout.write(`\n__POD_RESULT__${JSON.stringify({ pod, accepted, topology, verified })}\n`);
process.exit(0);

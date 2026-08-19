// Worker roles — keeping the firehose off the workers that answer the API.
//
// WHY THIS EXISTS
// Every worker used to bind the syslog listener via SO_REUSEPORT and serve the
// API. Measured on a 4-vCPU node holding 583k events, ingesting 2,000 EPS: one
// worker sat pegged at 100% CPU (load generator 5%, Postgres 5%) and API
// requests routed to THAT worker took seconds — p50 5.5 s, one request 72 s —
// while the identical query took 3 ms straight from Postgres and requests
// landing on the other worker returned in ~20 ms. Latency was bimodal purely by
// which worker the kernel picked.
//
// Correlation is CPU-bound and single-threaded per worker, so cooperative
// yielding alone cannot make a saturated worker prompt. Roles separate the two
// jobs. The rules that matter are invariants, not performance:
//
//   · at least one worker must always answer the API — a misconfiguration must
//     never dedicate the whole fleet to ingest and take the product offline
//   · at least one worker must always take ingest, or events stop arriving
//   · the leader slot (1) owns every leader-gated singleton, so it must stay on
//     the API side and never be handed the firehose
//   · single-process installs must behave exactly as before
//
// Run:  npx tsx tests/worker-roles.test.ts
//
//Stump Industries, LLC
import { resolveWorkerRole, resolveIngestWorkerCount } from "../server/cluster";

let passed = 0;
const failures: string[] = [];
function check(name: string, cond: boolean, detail?: string) {
  if (cond) { passed++; return; }
  failures.push(`${name}${detail ? ` — ${detail}` : ""}`);
}

const rolesFor = (workerCount: number, configured?: number) =>
  Array.from({ length: workerCount }, (_, i) => resolveWorkerRole(i + 1, workerCount, configured));

// ── 1. Single process is unchanged ───────────────────────────────────────────
{
  check("1a one worker does both jobs", resolveWorkerRole(1, 1) === "combined");
  check("1b the primary/single-process slot 0 does both", resolveWorkerRole(0, 4) === "combined");
  check("1c zero ingest workers for a single-worker cluster", resolveIngestWorkerCount(1) === 0);
}

// ── 2. Both jobs always have a worker ────────────────────────────────────────
{
  for (const n of [2, 3, 4, 6, 8, 16]) {
    const roles = rolesFor(n);
    const api = roles.filter((r) => r === "api").length;
    const ingest = roles.filter((r) => r === "ingest").length;
    check(`2a ${n} workers: the API keeps at least one`, api >= 1, roles.join(","));
    check(`2b ${n} workers: ingest gets at least one`, ingest >= 1, roles.join(","));
    check(`2c ${n} workers: every worker has exactly one job`, api + ingest === n, roles.join(","));
    check(`2d ${n} workers: the leader slot stays on the API`, roles[0] === "api", roles.join(","));
  }
}

// ── 3. The split is the documented one ───────────────────────────────────────
{
  check("3a 2 workers → 1 api + 1 ingest", rolesFor(2).join(",") === "api,ingest");
  check("3b 4 workers → 2 api + 2 ingest", rolesFor(4).join(",") === "api,api,ingest,ingest");
  check("3c 8 workers → 4 api + 4 ingest", rolesFor(8).filter((r) => r === "ingest").length === 4);
  check("3d ingest takes the HIGH slots", rolesFor(4).slice(2).every((r) => r === "ingest"));
}

// ── 4. Operator overrides, including hostile ones ────────────────────────────
{
  check("4a INGEST_WORKERS=0 restores the old shared behaviour",
    rolesFor(4, 0).every((r) => r === "combined"));
  check("4b INGEST_WORKERS=1 dedicates exactly one",
    rolesFor(4, 1).filter((r) => r === "ingest").length === 1);
  check("4c INGEST_WORKERS=3 of 4 is honoured",
    rolesFor(4, 3).filter((r) => r === "ingest").length === 3);

  // The dangerous input: asking for every worker to ingest would leave the
  // product with no API at all. It must be clamped, not obeyed.
  check("4d INGEST_WORKERS=4 of 4 is clamped so the API survives",
    rolesFor(4, 4).filter((r) => r === "api").length >= 1, rolesFor(4, 4).join(","));
  check("4e INGEST_WORKERS=99 of 4 is clamped too",
    rolesFor(4, 99).filter((r) => r === "api").length >= 1, rolesFor(4, 99).join(","));
  check("4f a negative override cannot create negative ingest workers",
    resolveIngestWorkerCount(4, -5) === 0);
  check("4g a fractional override is floored, not NaN",
    resolveIngestWorkerCount(4, 1.9) === 1);
  check("4h an unparsable override falls back to the default split",
    resolveIngestWorkerCount(4, Number.NaN) === resolveIngestWorkerCount(4));
}

console.log(`\n${"─".repeat(60)}`);
if (failures.length === 0) {
  console.log(`✓ worker roles: ${passed} assertions passed`);
  process.exit(0);
} else {
  console.log(`✗ worker roles: ${failures.length} failed, ${passed} passed\n`);
  for (const f of failures) console.log(`  ✗ ${f}`);
  process.exit(1);
}

// One-command database-backed verification: the gates that need a real
// PostgreSQL but NOT a running server — they boot whatever they need themselves.
//
// This is the third family, alongside the two that already exist:
//   npm test / test:gate / test:all  — pieces in isolation, no DB, no server
//   npm run verify:live              — the value paths against a server YOU started
//   npm run verify:db                — this: correctness that only a real database
//                                      and real processes can demonstrate
//
// Runs (each is self-cleaning, and each SKIPS cleanly with no database):
//   1. audit-tamper-evidence    — rewriting/deleting/back-dating a sealed audit
//                                 event is detected, and recomputing the chain
//                                 root does not help without the signing key
//   2. audit-seal-live-wiring   — the sealer singleton really runs and the admin
//                                 verify/seal routes really work in a booted
//                                 server (source shape is not behaviour)
//   2b. audit-seal-late-arrival — NOW() is transaction-START time, so a
//                                 transaction that outlives the seal writes a row
//                                 INSIDE an already-sealed range; that is
//                                 bookkeeping, not tampering — and a back-dated
//                                 write is still caught
//   3. ingest-node-live-acceptance — a real MULTI-worker ingest node (scaled to
//                                 the host) enrolls once, survives kill -9, and
//                                 keeps forwarding
//
// Why these are not in verify:live — that suite preflights /api/health and drives
// a server the operator already started. These boot their own (a manager AND a
// multi-worker ingest node, in one case), so requiring an external server would be
// wrong, and running them against a production one would be worse: two of them
// write to the audit trail and the third enrolls a cluster node.
//
// Prereqs: DATABASE_URL pointing at a DISPOSABLE database. The audit gates
//          truncate security_audit_events — sealing covers the whole table, so
//          they cannot filter to their own rows.
// Usage:   npm run verify:db   (or: node tools/verify-db-gates.mjs)
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..");

const STEPS = [
  ["audit trail tamper-evidence",        "audit-tamper-evidence.test.ts"],
  ["audit sealer live wiring",           "audit-seal-live-wiring.test.ts"],
  ["audit seal late arrival",            "audit-seal-late-arrival.test.ts"],
  ["ingest node acceptance (multi-worker)", "ingest-node-live-acceptance.test.ts"],
  ["secure backup restore round-trip",   "secure-backup-restore-roundtrip.test.ts"],
];

function run(script) {
  return new Promise((resolve) => {
    // Same .env handling as verify-live.mjs: neither npm nor node loads it, and
    // every gate here needs DATABASE_URL. Without it they would all SKIP and the
    // run would report a cheerful green having verified nothing.
    const child = spawn(
      process.execPath,
      ["--env-file-if-exists=.env", "--import", "tsx", join(ROOT, "tests", script)],
      { cwd: ROOT, stdio: ["ignore", "inherit", "inherit"], env: process.env },
    );
    child.on("close", (code) => resolve(code === 0));
    child.on("error", () => resolve(false));
  });
}

// Fail fast and clearly when there is no database, rather than letting three
// children each print their own skip and exiting 0 — which would look like a
// pass. A gate suite that verified nothing must not be mistaken for a green one.
if (!process.env.DATABASE_URL) {
  console.error("✗ DATABASE_URL is not set. These gates need a real (disposable) PostgreSQL.");
  console.error("  e.g. DATABASE_URL=postgresql://exsiem:exsiem@127.0.0.1:5432/exsiem npm run verify:db");
  process.exit(2);
}
try {
  const pg = (await import("pg")).default;
  const c = new pg.Client({ connectionString: process.env.DATABASE_URL });
  await c.connect();
  await c.end();
} catch (e) {
  console.error(`✗ Cannot reach DATABASE_URL (${e?.message ?? e}). Start PostgreSQL and apply the schema first:`);
  console.error("    npm run db:push");
  process.exit(2);
}

const results = [];
for (const [label, script] of STEPS) {
  console.log(`\n───────────────────────────────────────────────\n▶ ${label}  (tests/${script})\n───────────────────────────────────────────────`);
  results.push([label, await run(script)]);
}

console.log("\n═══════════════════════════════════════════════");
console.log("  Database-backed verification summary");
console.log("═══════════════════════════════════════════════");
for (const [label, passed] of results) console.log(`  ${passed ? "✅" : "❌"} ${label}`);
const allGreen = results.every(([, p]) => p);
console.log(allGreen ? "\n✅ All database-backed gates passed." : "\n❌ Some database-backed gates failed (see output above).");
process.exit(allGreen ? 0 : 1);

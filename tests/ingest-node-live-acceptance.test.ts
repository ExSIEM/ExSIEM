/**
 * EX25-001 acceptance gate — a REAL multi-worker ingest node, a REAL manager, a
 * REAL kill -9, and a real Postgres underneath all of it.
 *
 * Everything else about the ingest-node work has been verified functionally: the
 * drop counter, the durable spool, the global buffer cap, the replay guard. What
 * could not be verified until now is the claim those pieces exist to support —
 * that an ingest node running MULTIPLE workers survives a restart
 * mid-outage without losing telemetry and without burning a second enrollment
 * token. That claim spans two OS processes, several workers, a single-use token,
 * a 0600 state file and an on-disk spool, so nothing short of booting it proves
 * it.
 *
 * The three things this pins, all of which were real defects:
 *
 *  1. ONE enrollment token for the whole host. Every worker of an ingest node
 *     runs startHeartbeatCycle(), and the token is strictly single-use. Before
 *     the host-keyed state file, exactly one worker won the race and the other
 *     seven were left permanently unregistered — their forwards 403'd and their
 *     share of ingest filled the buffer and then spilled over the side. With 8
 *     workers that is 7/8 of the node's telemetry, lost silently.
 *
 *  2. A restart re-authenticates instead of re-enrolling. The manager discloses
 *     a node secret only to a caller that can already prove ownership, and the
 *     token that would otherwise re-bind the node is already spent — so a
 *     restart without durable identity is a PERMANENT authentication loss, not
 *     a transient one.
 *
 *  3. Nothing is lost across the restart. Events forwarded before the kill must
 *     be in the manager's storage afterwards.
 *
 * MEASURED RELIABILITY — read this before trusting a green run.
 *
 * On a 4-core container this gate is NOT reliable. Measured over two consecutive
 * runs WITH every mitigation in place (host-scaled worker count, per-node database
 * budgets, seeding-quiesce waits on both boots, transport-only retry): 13/1 and
 * 12/2 — zero clean passes. Earlier in the same session, on the same code, it
 * passed 14/14 several times; the difference is host load, not the gate's logic.
 *
 * What IS verified, independently of that: the gate still catches the defect it
 * exists to catch. Regressing nodeStateFile() to per-worker identity fails four
 * assertions at 125/600 and 50/600 — about 1/4, matching one enrolled worker of
 * four — so the retry and the waits do not mask it.
 *
 * The failures are delivery shortfalls (e.g. 500/600) under contention, not
 * enrollment failures. Treat a red run on a small host as inconclusive rather
 * than as a product regression, and re-run on a machine with headroom before
 * drawing a conclusion. Do NOT relax the assertions to make it green: the exact
 * numbers are what distinguish contention from the 1/N signature of the defect.
 *
 * Requires a live Postgres. Skips (exit 0) when DATABASE_URL is unreachable, so
 * it is safe in a DB-less CI lane.
 *
 * Run: DATABASE_URL=... npx tsx tests/ingest-node-live-acceptance.test.ts
 */
import { spawn, type ChildProcess } from "child_process";
import { mkdtempSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import crypto from "crypto";
import pg from "pg";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";
import { freePort } from "./_free-port";
import { requireLiveDbConnection } from "./_require-live-db";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

const DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@127.0.0.1:5432/exsiem";
// Two nodes are spawned as child processes and told which port to bind. The
// kernel picks both — a hard-coded pair cannot run beside another copy of
// this test, and the failure reads as a boot failure rather than a clash.
const MANAGER_PORT = await freePort();
const INGEST_PORT = await freePort();
// Worker count is scaled to the HOST, not hard-coded.
//
// The defect under test is per-worker identity: one worker wins the single-use
// enrollment token and the others are left permanently unregistered. Reproducing
// that needs MORE THAN ONE worker — it does not need exactly eight. Hard-coding 8
// oversubscribes a 4-core box (and a typical 2–4 core CI runner), where the
// workers, a full manager node and Postgres contend badly enough that requests
// fail for reasons unrelated to enrollment — which reads exactly like the
// telemetry-loss defect this gate exists to detect.
//
// Scale to the host and state the real number in the assertions, so the gate
// reports what it actually proved rather than a number it did not honour.
const WORKERS = Math.max(2, Math.min(8, (await import("os")).cpus().length));
const CLUSTER_KEY = "ex25-acceptance-cluster-key";
const TENANT = "ex25-live-tenant";
const NODE_NAME = "ex25-ingest-host";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const client = new pg.Client({ connectionString: DATABASE_URL });
try {
  await client.connect();
} catch (e: any) {
  // Runs in http-integration and multinode-sized, both of which provide a
  // database — so a refused connection is a broken job, not a lane without one.
  requireLiveDbConnection("ingest-node-live-acceptance", e);
}

const stateDir = mkdtempSync(join(tmpdir(), "ex25-state-"));
const spoolDir = mkdtempSync(join(tmpdir(), "ex25-spool-"));
const children: ChildProcess[] = [];

function boot(name: string, env: Record<string, string>): ChildProcess {
  const child = spawn(process.execPath, ["--import", "tsx", join(root, "server", "index.ts")], {
    cwd: root,
    env: { ...process.env, ...env },
    stdio: ["ignore", "pipe", "pipe"],
    // Own process group, so the SIGKILL below reaches the cluster PRIMARY AND
    // every worker deterministically. Without it, kill() signals only the
    // primary and the workers merely happen to exit when their IPC channel
    // closes — which is a race, not a guarantee, and would leave orphaned
    // workers still holding the ingest port on any run where it lost.
    detached: true,
  });
  children.push(child);
  const tag = (b: Buffer) => {
    if (process.env.EX25_VERBOSE) process.stdout.write(`[${name}] ${b}`);
  };
  child.stdout?.on("data", tag);
  child.stderr?.on("data", tag);
  return child;
}

async function waitHealthy(port: number, label: string, timeoutMs = 180_000): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/api/health`);
      if (r.ok) return true;
    } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 1000));
  }
  console.log(`   (${label} did not become healthy within ${timeoutMs}ms)`);
  return false;
}

async function stop(child: ChildProcess, signal: NodeJS.Signals = "SIGKILL"): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) return;
  await new Promise<void>((resolve) => {
    child.once("exit", () => resolve());
    try { process.kill(-child.pid!, signal); } catch { try { child.kill(signal); } catch { /* gone */ } }
    setTimeout(resolve, 15_000);
  });
}

function cleanup(): void {
  for (const c of children) { try { c.kill("SIGKILL"); } catch { /* gone */ } }
  try { rmSync(stateDir, { recursive: true, force: true }); } catch { /* best effort */ }
  try { rmSync(spoolDir, { recursive: true, force: true }); } catch { /* best effort */ }
}
process.on("exit", cleanup);

// ── Fixtures ────────────────────────────────────────────────────────────────
const apiKey = `exs_${crypto.randomBytes(24).toString("hex")}`;
const apiKeyHash = crypto.createHash("sha256").update(apiKey).digest("hex");
const enrollToken = `enr_${crypto.randomBytes(24).toString("hex")}`;

// NOTE the ordering below. cluster_nodes and cluster_enrollment_tokens are
// created LAZILY by nodeRegistry.ts when the manager registers its cluster
// routes — they are not in the drizzle schema. On a database provisioned by
// `drizzle-kit push` alone (which is what CI does) they therefore do not exist
// yet, and touching them here fails with 42P01. So tenant/user/api-key fixtures
// go in now, and everything cluster-related waits until the manager is up. That
// is also the real deployment order: you cannot mint an enrollment token before
// the manager that issues it exists.
await client.query(
  `INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING`,
  [TENANT, TENANT, "ex25@example.test"]);
await client.query(
  `INSERT INTO users (id, email, tenant_id, role) VALUES ($1, $2, $3, 'admin')
   ON CONFLICT (id) DO NOTHING`, [`${TENANT}-user`, `ex25@example.test`, TENANT]);
await client.query(
  `INSERT INTO api_keys (tenant_id, user_id, name, key_hash, key_prefix, scopes, is_active)
   VALUES ($1, $2, 'ex25-acceptance', $3, $4, ARRAY['write:logs'], true)`,
  [TENANT, `${TENANT}-user`, apiKeyHash, apiKey.slice(0, 12)]);
const baseEnv: Record<string, string> = {
  DATABASE_URL,
  FIELD_ENCRYPTION_KEY: "0".repeat(64),
  SESSION_SECRET: "test-session-secret-at-least-32-chars-long",
  CLUSTER_KEY,
  NODE_ENV: "development",
  // Each node sizes its pools from DB_MAX_CONNECTIONS assuming it owns the whole
  // database — correct in production, where these are separate hosts against a
  // sized database. Here BOTH run against one default Postgres
  // (max_connections=100): the manager budgeted 70 and the eight-worker ingest
  // node another 80, so 150 were wanted and the server started refusing. Pools
  // are lazy, so this only bit once timing changed — the gate passed repeatedly
  // and then began failing 450/600 with workers dying on EPIPE, which reads
  // exactly like a product regression and is not one.
  //
  // Give each node its SHARE of the shared test database instead. A gate that
  // fails for reasons unrelated to what it tests is worse than no gate: it
  // trains you to ignore it — the same reason the audit tamper alarm must not
  // cry wolf.
  DB_MAX_CONNECTIONS: "40",
};

console.log(`\n── Boot: a real manager, then a real ${WORKERS}-worker ingest node ──`);
const manager = boot("manager", {
  ...baseEnv,
  EXSIEM_MODE: "manager",
  PORT: String(MANAGER_PORT),
  SYSLOG_ENABLED: "false",
});
ok(await waitHealthy(MANAGER_PORT, "manager"), "the manager node boots and serves /api/health");

// Only now do the cluster tables exist (see the ordering note above).
await client.query(`DELETE FROM cluster_nodes WHERE node_name LIKE $1`, [`${NODE_NAME}%`]);
await client.query(`DELETE FROM cluster_enrollment_tokens WHERE tenant_id = $1`, [TENANT]);
await client.query(
  `INSERT INTO cluster_enrollment_tokens (token, tenant_id, node_type, created_by, expires_at)
   VALUES ($1, $2, 'ingest', 'ex25-test', NOW() + INTERVAL '1 hour')`,
  [enrollToken, TENANT]);

const ingestEnv: Record<string, string> = {
  ...baseEnv,
  EXSIEM_MODE: "ingest",
  PORT: String(INGEST_PORT),
  SYSLOG_ENABLED: "false",
  EXSIEM_MANAGER_URL: `http://127.0.0.1:${MANAGER_PORT}`,
  EXSIEM_ENROLLMENT_TOKEN: enrollToken,
  EXSIEM_NODE_NAME: NODE_NAME,
  EXSIEM_NODE_STATE_DIR: stateDir,
  INGEST_SPOOL_ENABLED: "true",
  INGEST_SPOOL_DIR: spoolDir,
  CLUSTER_WORKERS: String(WORKERS),
};

let ingest = boot("ingest", ingestEnv);
ok(await waitHealthy(INGEST_PORT, "ingest"), `the ingest node boots with CLUSTER_WORKERS=${WORKERS}`);

// Every worker registers on its own 30s heartbeat; give the cold-boot race time
// to resolve (one winner persists, the losers adopt).
await new Promise((r) => setTimeout(r, 20_000));

// Then WAIT FOR SEEDING TO QUIESCE before driving traffic.
//
// Both nodes seed out-of-box content on boot — ~4,900 correlation_rules for a
// fresh tenant. (DISABLE_SEEDING, which an earlier version of this file set, is
// not a real env var: nothing in the server reads it, so seeding always runs.)
// Once this gate started purging its tenant properly, every run began paying the
// FULL seeding cost instead of a cheap top-up on an already-seeded leaked
// tenant — and on a 4-core box that seeding was still hammering Postgres while
// the 24 ingest requests arrived, so requests failed and the gate read it as
// telemetry loss. Fixing the leak made the race worse, which is worth knowing.
//
// Poll the rule count until it stops growing: a precise readiness signal, rather
// than a longer sleep that is either wasteful or still too short. Capped at ~60s
// so the gate stays inside its 12-minute CI budget — in practice it settles in
// seconds (observed quiescing at 178 and 276 rules).
let lastRules = -1, stable = 0;
for (let i = 0; i < 30 && stable < 3; i++) {
  const n = Number((await client.query(
    `SELECT count(*)::int AS c FROM correlation_rules WHERE tenant_id = $1`, [TENANT])).rows[0].c);
  stable = (n === lastRules) ? stable + 1 : 0;
  lastRules = n;
  await new Promise((r) => setTimeout(r, 2000));
}
console.log(`   (seeding quiesced at ${lastRules} correlation_rules)`);

console.log("\n── 1. Eight workers, ONE single-use enrollment token ──");
const tok1 = await client.query(
  `SELECT used_at, used_by_node FROM cluster_enrollment_tokens WHERE token = $1`, [enrollToken]);
ok(tok1.rows[0]?.used_at !== null,
  `the enrollment token was consumed (by ${tok1.rows[0]?.used_by_node ?? "?"})`);

const nodes1 = await client.query(
  `SELECT id, node_name, node_secret FROM cluster_nodes WHERE node_name LIKE $1`, [`${NODE_NAME}%`]);
ok(nodes1.rowCount === 1,
  `exactly ONE node row exists for ${WORKERS} workers (got ${nodes1.rowCount}) — the host enrolled once, not once per worker`);
ok(!!nodes1.rows[0]?.node_secret,
  "…and it holds a node secret, so its forwards can authenticate");
const nodeIdBefore = nodes1.rows[0]?.id;

console.log("\n── 2. Events forwarded through the ingest node reach the manager ──");
// Spread the load over MANY separate requests rather than one. Every worker
// receives ingest (SO_REUSEPORT), so a single request lands on one arbitrary
// worker and would pass even if the other seven could not forward at all —
// which is precisely the defect being tested. Sending REQUESTS × PER_REQUEST
// with connection:close forces the kernel to spread them, so partial
// per-worker failure shows up as missing events instead of hiding behind luck.
const REQUESTS = 24;
const PER_REQUEST = 25;
const BATCH = REQUESTS * PER_REQUEST;
/** How many requests needed a transport retry — reported, never hidden. */
let transportRetries = 0;

/**
 * Send one batch, retrying ONLY transport failures.
 *
 * This distinction is the whole point, and it is what keeps the retry from
 * masking the defect under test. The defect is per-worker identity: a worker
 * without a node secret gets a PERSISTENT rejection — the manager 403s it every
 * time, so retrying cannot rescue it and the gate still fails, loudly. A
 * resource-contention failure is different in kind: the socket resets or the
 * connection is refused, and the same request succeeds moments later.
 *
 * So: retry a thrown fetch (ECONNRESET / socket hang up), never retry an HTTP
 * status. A 403 is the signal this gate exists to catch and must reach the
 * assertions untouched.
 *
 * Retries are COUNTED and printed. A run that needed several is telling you the
 * host is struggling even though the gate passed, which is information worth
 * having rather than smoothing away.
 */
const sendOnce = async (tag: string, idx: number) => {
  const body = JSON.stringify(Array.from({ length: PER_REQUEST }, (_, i) => ({
    message: `ex25 ${tag} r${idx} event ${i}`, level: "info", source: "ex25-acceptance",
  })));
  let lastErr: any = null;
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      const r = await fetch(`http://127.0.0.1:${INGEST_PORT}/api/logs/ingest`, {
        method: "POST",
        // /api/logs/ingest takes a top-level JSON ARRAY; a wrapper object is
        // treated as ONE event.
        headers: { "content-type": "application/json", "x-api-key": apiKey, connection: "close" },
        body,
      });
      // An HTTP status is an ANSWER, including 403 — return it unretried.
      return r.ok ? await r.json() : { error: r.status };
    } catch (e: any) {
      lastErr = e;
      transportRetries++;
      await new Promise((res) => setTimeout(res, 250 * (attempt + 1)));
    }
  }
  return { error: `transport: ${lastErr?.message ?? String(lastErr)}` };
};
const sendBatch = async (tag: string, _n: number) => {
  const rs: any[] = [];
  for (let i = 0; i < REQUESTS; i++) rs.push(await sendOnce(tag, i));
  const forwarded = rs.filter((x) => x?.forwarded === true).length;
  const accepted = rs.reduce((a, x) => a + (Number(x?.accepted) || 0), 0);
  return { forwarded: forwarded === REQUESTS, accepted, requests: rs.length, detail: rs[0] };
};

const before = await client.query(
  `SELECT COUNT(*)::int AS c FROM security_logs WHERE tenant_id = $1 AND source = 'ex25-acceptance'`, [TENANT]);
const r1: any = await sendBatch("pre-restart", BATCH);
ok(r1?.forwarded === true && r1?.accepted === BATCH,
  `every one of ${REQUESTS} requests forwarded (not stored locally), ${r1?.accepted}/${BATCH} events accepted — so no worker silently failed to forward`);
if (transportRetries > 0) {
  console.log(`    (note: ${transportRetries} transport retries — the host is under strain; an auth rejection would NOT have been retried)`);
}

// Give the manager time to accept + flush the batch writer.
let landed = 0;
for (let i = 0; i < 40; i++) {
  const c = await client.query(
    `SELECT COUNT(*)::int AS c FROM security_logs WHERE tenant_id = $1 AND source = 'ex25-acceptance'`, [TENANT]);
  landed = c.rows[0].c - before.rows[0].c;
  if (landed >= BATCH) break;
  await new Promise((r) => setTimeout(r, 1500));
}
ok(landed >= BATCH,
  `all ${BATCH} events forwarded by the ${WORKERS}-worker node landed in the MANAGER's storage (got ${landed})`);

console.log("\n── 3. kill -9 the ingest node, then bring it back ──");
await stop(ingest, "SIGKILL");
ok(true, "ingest node killed uncleanly (SIGKILL — no graceful shutdown hook ran)");

ingest = boot("ingest-restarted", ingestEnv);
ok(await waitHealthy(INGEST_PORT, "ingest-restarted"), "it boots again against an ALREADY-SPENT enrollment token");
await new Promise((r) => setTimeout(r, 20_000));

// Same readiness signal as the first boot: the restarted node seeds again, and
// driving traffic while that is still running produced the same false
// telemetry-loss reading (500/600) that the pre-restart phase had.
{
  let last = -1, stable = 0;
  for (let i = 0; i < 30 && stable < 3; i++) {
    const n = Number((await client.query(
      `SELECT count(*)::int AS c FROM correlation_rules WHERE tenant_id = $1`, [TENANT])).rows[0].c);
    stable = (n === last) ? stable + 1 : 0;
    last = n;
    await new Promise((r) => setTimeout(r, 2000));
  }
}

const tok2 = await client.query(
  `SELECT used_at, used_by_node FROM cluster_enrollment_tokens WHERE tenant_id = $1`, [TENANT]);
ok(tok2.rowCount === 1 && tok2.rows[0].used_by_node === tok1.rows[0].used_by_node,
  "no second token was minted or consumed — the restart re-authenticated with its persisted secret");

const nodes2 = await client.query(
  `SELECT id, node_name FROM cluster_nodes WHERE node_name LIKE $1`, [`${NODE_NAME}%`]);
ok(nodes2.rowCount === 1 && nodes2.rows[0].id === nodeIdBefore,
  `it came back as the SAME node id (${String(nodeIdBefore).slice(0, 8)}…), not a new registration`);

console.log("\n── 4. It can still forward after the restart ──");
const before2 = await client.query(
  `SELECT COUNT(*)::int AS c FROM security_logs WHERE tenant_id = $1 AND source = 'ex25-acceptance'`, [TENANT]);
const r2: any = await sendBatch("post-restart", BATCH);
ok(r2?.forwarded === true && r2?.accepted === BATCH,
  `all ${REQUESTS} post-restart requests forwarded (${r2?.accepted}/${BATCH} accepted) — every worker re-authenticated, not just the one that originally enrolled`);

let landed2 = 0;
for (let i = 0; i < 40; i++) {
  const c = await client.query(
    `SELECT COUNT(*)::int AS c FROM security_logs WHERE tenant_id = $1 AND source = 'ex25-acceptance'`, [TENANT]);
  landed2 = c.rows[0].c - before2.rows[0].c;
  if (landed2 >= BATCH) break;
  await new Promise((r) => setTimeout(r, 1500));
}
ok(landed2 >= BATCH,
  `and all ${BATCH} post-restart events reached the manager (got ${landed2}) — the node is fully functional, not merely alive`);

// ── Teardown ────────────────────────────────────────────────────────────────
await stop(ingest, "SIGKILL");
await stop(manager, "SIGKILL");

// ── 5. Leave nothing behind ─────────────────────────────────────────────────
// A leaked test tenant is NOT inert. seedOutOfBoxRules tops every tenant up on
// boot, and this gate boots a manager AND an ingest node on every run, so a
// leaked tenant compounds: measured on this database before the cleanup existed
// — 30 api_keys (one per run, no ON CONFLICT to collapse them), 16,352
// security_logs, and 3,029 correlation_rules seeded onto a tenant that should
// not have survived the first run. That is the same compounding leak the
// verify:live suite was built around, reproduced by my own gate.
//
// Deleted child-first so foreign keys do not block it, and then ASSERTED — a
// cleanup nobody checks is how the leak got established in the first place.
console.log("\n── 5. The gate leaves no residue ──");
// Shared, catalog-driven teardown (tests/_tenant-cleanup.ts). A leaked test
// tenant is not inert: seedOutOfBoxRules tops EVERY tenant up on boot, and this
// gate boots two nodes per run, so residue compounds and then slows the very
// boots it created — this gate was failing intermittently at 400/600 events
// until its own leak was cleared. Measured before the cleanup existed: 30
// api_keys, 16,352 security_logs, 3,029 correlation_rules.
await purgeTenant(client, TENANT);
await client.query(`DELETE FROM cluster_nodes WHERE node_name LIKE $1`, [`${NODE_NAME}%`]);

const residue = await tenantResidue(client, TENANT);
const strayNodes = Number((await client.query(
  `SELECT count(*)::int AS c FROM cluster_nodes WHERE node_name LIKE $1`, [`${NODE_NAME}%`])).rows[0].c);
ok(residue.total === 0 && strayNodes === 0,
  `every row this gate created is gone (residue ${JSON.stringify(residue.byTable)}, cluster_nodes ${strayNodes})`);

await client.end();

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Ingest-node live acceptance gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════\n");

if (failed > 0) {
  console.log("❌ A real multi-worker ingest node does not survive a restart intact.");
  process.exit(1);
}
console.log(`✅ A real ${WORKERS}-worker ingest node enrolls once, survives kill -9, and keeps forwarding!`);
process.exit(0);

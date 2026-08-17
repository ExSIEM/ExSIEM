/**
 * Gate 4 — sustained ingest soak with FULL event accounting.
 *
 * The gate is "no UNEXPLAINED event loss during at least a 72-hour
 * ingest/agent soak". The load part of that is easy; the accounting is the
 * hard part, and it is the only part that makes the result mean anything.
 *
 * A throughput benchmark that reports "we wrote 10M events" cannot tell you
 * whether 10M or 12M were offered. A soak that ends with `persisted == accepted`
 * cannot tell you whether one event was lost and another written twice. So this
 * harness never asks "did the number look right"; it closes a balance sheet, and
 * fails on any residual it cannot name:
 *
 *     generated = accepted + refused                       (offer side)
 *     accepted  = persisted + inFlight + writerDropped + UNEXPLAINED
 *
 * UNEXPLAINED is the gate. Every other term is a category the platform can
 * account for and defend: `refused` is backpressure the caller was told about,
 * `writerDropped` is the sanctioned loss the writer counted itself (spool
 * disabled or disk physically full), `inFlight` is settled before each reading.
 * Anything left over is loss the platform did not know it had — which is exactly
 * what the gate forbids, and exactly what a count-only benchmark hides.
 *
 * WHAT ELSE IT CATCHES, because event loss is not the only integrity failure:
 *
 *  - DUPLICATES. `count(*)` vs `count(DISTINCT id)`. A run that loses one event
 *    and duplicates another balances perfectly on counts alone. The retry paths
 *    in batchLogWriter (the _pgOnly re-queue in particular) are precisely where
 *    a double-write would come from, so this is not a hypothetical.
 *  - PG/ClickHouse DIVERGENCE. Both stores are counted independently. Events
 *    that reach Postgres but not ClickHouse were a real defect in this codebase
 *    (spool replay used to be PG-only, so every event in flight during a crash
 *    was permanently absent from the raw store of record). A soak that only
 *    counts Postgres would have called that run clean.
 *  - TWO INDEPENDENT ACCOUNTS DISAGREEING. The harness counts what it offered;
 *    the writer counts what it took. They are compared every checkpoint. If they
 *    disagree, one of them is wrong and that is a finding in itself — reported
 *    rather than silently reconciled toward whichever looks better.
 *  - DATABASE OUTAGES. Not fatal, and not swept under the rug: a bounced or
 *    killed Postgres is counted, reported, and the balance must still close
 *    afterwards. Surviving an outage with the books balanced is far stronger
 *    evidence than a clean run on an undisturbed box.
 *
 * USAGE
 *   npx tsx tools/soak-ingest-accounting.ts
 *
 *   SOAK_SECONDS=259200   # 72h for the real gate run; default 120 (smoke)
 *   SOAK_EPS=2000         # target offered events/sec
 *   SOAK_CHECKPOINT_SECONDS=30
 *   SOAK_TENANT=...       # default: a fresh per-run tenant, so count(*) is exact
 *   SOAK_KEEP=1           # keep the run's rows for inspection (default: clean up)
 *   INGEST_SPOOL_ENABLED=true   # exercise the durable spool (recommended)
 *
 * Exits non-zero on any unexplained residual, any duplicate, or an account
 * mismatch. Prints one JSON line per checkpoint (prefix CHECKPOINT:) and a final
 * verdict (prefix SOAK_RESULT:) so a long run can be monitored or post-processed
 * without keeping a terminal attached.
 */

if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-session-secret-at-least-16-chars-long";
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { db } from "../server/db";
import { batchLogWriter, toClickHouseRow } from "../server/batchLogWriter";
import { clickhouse } from "../server/clickhouseClient";
import { storage } from "../server/storage";
import { sql } from "drizzle-orm";

const SOAK_SECONDS      = parseInt(process.env.SOAK_SECONDS ?? "120", 10);
const TARGET_EPS        = parseInt(process.env.SOAK_EPS ?? "2000", 10);
const CHECKPOINT_SECS   = parseInt(process.env.SOAK_CHECKPOINT_SECONDS ?? "30", 10);
const KEEP              = process.env.SOAK_KEEP === "1";
// A per-run tenant makes `count(*) WHERE tenant_id = ...` an exact, index-backed
// measure of what THIS run persisted, with no cross-run contamination and no
// need to commandeer a production column to carry a sequence number.
const TENANT            = process.env.SOAK_TENANT ?? `soak-${Date.now()}-${process.pid}`;

const BATCH = 500;                       // events offered per enqueueMany call
const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms));

// ── Offer-side counters (the harness's own account) ─────────────────────────
let generated = 0;
let accepted = 0;
let refused = 0;

// ── Environment events that must be reported, never hidden ──────────────────
let dbOutages = 0;
let lastOutageAt = "";

const USERS = ["root", "admin", "svc-backup", "jsmith", "deploy", "oracle", "postgres", "guest"];
const ACTIONS = ["deny", "allow", "drop", "accept"];
const CATS = ["security", "network", "web", "dns", "auth"];

/** A mixed corpus so parse cost, cardinality and compressibility are realistic. */
function mkEntry(i: number): any {
  const ip = `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`;
  const dst = `172.16.${(i >> 8) & 255}.${(i * 7) & 255}`;
  const kind = i % 5;
  const msg =
    kind === 0 ? `sshd[${1000 + (i % 5000)}]: Failed password for invalid user ${USERS[i % USERS.length]} from ${ip} port ${2000 + (i % 40000)} ssh2` :
    kind === 1 ? `%ASA-4-106023: Deny tcp src outside:${ip}/443 dst inside:${dst}/${1024 + (i % 30000)} by access-group "outside_in"` :
    kind === 2 ? `${ip} - - [x] "GET /api/v1/items?id=${i % 9999} HTTP/1.1" ${i % 11 === 0 ? 500 : 200} ${300 + (i % 4000)}` :
    kind === 3 ? `named[772]: client @0x7f ${ip}#53: query: cdn-${i % 300}.example.com IN A + (172.16.0.1)` :
    `kernel: [UFW ${ACTIONS[i % 4].toUpperCase()}] IN=eth0 SRC=${ip} DST=${dst} PROTO=TCP SPT=${i % 65535} DPT=${i % 1024}`;
  return {
    tenantId: TENANT,
    source: `host-${i % 64}`,
    level: (i % 19 === 0) ? "error" : (i % 5 === 0) ? "warn" : "info",
    category: CATS[i % CATS.length],
    message: msg,
    sourceIp: ip,
    destinationIp: dst,
    action: ACTIONS[i % 4],
    protocol: i % 3 === 0 ? "tcp" : "udp",
    port: 1024 + (i % 30000),
    user: USERS[i % USERS.length],
    timestamp: new Date(),
    rawPayload: {},
  };
}

/**
 * Run a query, tolerating a database that goes away mid-soak.
 *
 * A soak is exactly where a restart, failover or OOM kill happens, and a harness
 * that dies with it measures nothing. Outages are counted and reported instead —
 * the balance still has to close afterwards, which is the stronger claim.
 */
async function resilient<T>(fn: () => Promise<T>, what: string): Promise<T | null> {
  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      return await fn();
    } catch (e: any) {
      const msg = String(e?.message ?? e);
      if (attempt === 0) {
        dbOutages++;
        lastOutageAt = new Date().toISOString();
        console.error(`  ⚠️  database unavailable during ${what} (outage #${dbOutages}): ${msg}`);
      }
      if (attempt === 4) {
        console.error(`  ⚠️  giving up on ${what} for this checkpoint — will retry at the next one`);
        return null;
      }
      await sleep(2000 * (attempt + 1));
    }
  }
  return null;
}

async function pgCount(): Promise<number | null> {
  const r = await resilient(
    () => db.execute(sql`SELECT count(*) n FROM security_logs WHERE tenant_id = ${TENANT}`),
    "persisted count",
  );
  if (r === null) return null;
  return Number(((r as any).rows ?? r)[0]?.n ?? 0);
}

/**
 * Distinct-id count in Postgres.
 *
 * Be precise about what this can and cannot catch: `id` is the PRIMARY KEY of
 * security_logs, so `count(*)` and `count(DISTINCT id)` are equal by
 * construction and this can never fire on a live schema. It is kept as a guard
 * on that constraint — if the PK is ever dropped, row duplication becomes
 * possible and this is what notices — and NOT presented as the run's duplicate
 * detector, because a check that cannot fail is not evidence of anything.
 *
 * The reachable duplicate risk is in ClickHouse (see chDuplicates), whose
 * MergeTree engine enforces no uniqueness at all: the spool-replay path and the
 * normal flush path can both present the same event, and nothing in the engine
 * would object.
 */
async function pgDistinctCount(): Promise<number | null> {
  const r = await resilient(
    () => db.execute(sql`SELECT count(DISTINCT id) n FROM security_logs WHERE tenant_id = ${TENANT}`),
    "distinct-id count",
  );
  if (r === null) return null;
  return Number(((r as any).rows ?? r)[0]?.n ?? 0);
}

/**
 * Row count AND distinct-id count in ClickHouse.
 *
 * Unlike Postgres, this pair CAN differ. MergeTree enforces no uniqueness, so a
 * duplicate insert simply lands. Both replay paths — the normal flush and the
 * spool drain — write the same rows to ClickHouse, and only the Postgres leg of
 * the replay carries `ON CONFLICT (id) DO NOTHING`; ClickHouse has no such
 * protection. So an event presented twice (a flush that succeeded in ClickHouse
 * but failed in Postgres and was re-queued, a replay overlapping a live flush)
 * shows up here as a duplicate and nowhere else.
 */
async function chCounts(): Promise<{ rows: number; distinct: number } | null> {
  if (!clickhouse.isEnabled) return null;
  try {
    // Through the service's own guarded reads — the previous version called a
    // `clickhouse.query()` method that does not exist, against a `logs` table
    // that does not exist either, so the PG/CH divergence check this harness
    // advertises had NEVER produced a number: it caught the throw and reported
    // null, which the balance sheet printed as "clickhouse: n/a". A divergence
    // gate that cannot fire is worse than none — the same lesson as the
    // rule-verification gate that silently skipped in CI.
    const rows = await clickhouse.countTotal({ tenantId: TENANT });
    const distinct = await clickhouse.countDistinctIds({ tenantId: TENANT });
    return { rows, distinct };
  } catch (e: any) {
    console.error(`  ⚠️  ClickHouse count failed: ${e?.message ?? String(e)}`);
    return null;
  }
}

/**
 * Bring every in-flight event to rest so a reading is meaningful.
 *
 * Without this, `persisted` is simply "whatever happened to have landed", and a
 * shortfall is indistinguishable from loss. Flush the lanes, then drain the
 * durable spool through the SAME idempotent dual-write the server uses at boot —
 * replaying only into Postgres is what previously left spooled events
 * permanently absent from ClickHouse.
 */
async function settle(rounds = 12): Promise<void> {
  // flushAll() alone does NOT reach quiescence. Each lane's flush() carries a
  // `flushing` guard and returns immediately when a flush for that lane is
  // already running, so flushAll() resolves while batches are still in the air —
  // and those events are in neither the lane depth (flush zeroes it when it
  // swaps the buffer out) nor the persisted count. Reading in that window
  // reports them as lost. Measured: a soak that hard-killed PostgreSQL mid-run
  // reported 379 "unexplained" events that were simply mid-flush, and every one
  // of them landed moments later.
  //
  // So settle by CONVERGENCE, not by a single call: flush, drain the spool, and
  // repeat until the writer is holding nothing and the spool is empty.
  for (let i = 0; i < rounds; i++) {
    await batchLogWriter.flushAll().catch(() => { /* retried next round */ });
    if (batchLogWriter.hasSpooledData()) {
      await batchLogWriter.replayFromSpool(async (logs) => {
        await storage.createSecurityLogBatch(logs as any, { idempotent: true });
        if (clickhouse.isEnabled && logs.length) {
          await clickhouse.insertLogs(logs.map((l: any) => toClickHouseRow(l)))
            .catch((e: any) => console.error(`  ⚠️  spool replay CH write failed: ${e?.message ?? String(e)}`));
        }
      }).catch(() => { /* DB may still be down; retried next round */ });
    }
    const s = batchLogWriter.getStats();
    const queued = Object.values(s.queueDepths ?? {}).reduce((a: number, b: any) => a + Number(b || 0), 0);
    if (queued === 0 && !batchLogWriter.hasSpooledData()) return;
    // Back off: during a database outage there is nothing to converge toward
    // until it returns, and spinning only burns CPU next to a recovering server.
    await sleep(Math.min(4000, 250 * (i + 1)));
  }
}

interface Reading {
  persisted: number | null;
  inFlight: number;
  writerDropped: number;
  writerAccepted: number;
  spoolDiskFull: number;
  unexplained: number | null;
  /** Write-path failures as the WRITER counted them — see below. */
  flushErrors: number;
  lastFlushError: string;
  flushSkippedTicks: number;
}

async function takeReading(): Promise<Reading> {
  await settle();
  const persisted = await pgCount();
  const s = batchLogWriter.getStats();
  // What the writer still holds after settling. settle() drains the spool, so
  // anything left is heap-lane depth — but if the spool still reports data (a
  // replay that failed mid-drain), that is NOT silently folded into "in flight":
  // it is surfaced, because a spool that will not drain is itself the finding.
  const queued = Object.values(s.queueDepths ?? {}).reduce((a: number, b: any) => a + Number(b || 0), 0);
  if (batchLogWriter.hasSpooledData()) {
    console.error("  ⚠️  spool still holds data after a full replay — events are stuck, not merely queued");
  }
  return {
    persisted,
    inFlight: queued,
    writerDropped: Number(s.totalDropped ?? 0),
    writerAccepted: Number(s.totalEnqueued ?? 0),
    spoolDiskFull: Number(s.spoolDroppedDiskFull ?? 0),
    unexplained: persisted === null ? null : accepted - persisted - queued - Number(s.totalDropped ?? 0),
    // `dbOutages` counts only the outages the HARNESS's own queries happened to
    // collide with, which is a sampling artefact: a run can survive a full
    // database restart and still report zero, because the checkpoint queries
    // fell either side of it. Measured — an early run here hard-killed
    // PostgreSQL mid-soak and still printed "dbOutages: 0". These come from the
    // writer, which was failing and retrying throughout, so the report reflects
    // what the write path actually experienced rather than what the harness
    // happened to notice.
    flushErrors: Number(s.flushErrors ?? 0),
    lastFlushError: String(s.lastFlushError ?? ""),
    flushSkippedTicks: Number(s.flushSkippedTicks ?? 0),
  };
}

/**
 * Re-settle and re-read until a residual either resolves or proves durable.
 *
 * Returns 0 if the gap closed (it was in-flight work, correctly written), or the
 * final residual if it survived every attempt. Deliberately patient: the cost of
 * waiting is seconds, the cost of a false "event loss" verdict on a beta gate is
 * a real defect hunt for a bug that does not exist.
 */
async function confirmResidual(first: number): Promise<number> {
  let last = first;
  console.error(`  … residual of ${first} events at this checkpoint — re-settling to see whether it is in-flight or lost`);
  for (let attempt = 1; attempt <= 6; attempt++) {
    await sleep(2000 * attempt);
    const r = await takeReading();
    if (r.unexplained === null) continue;            // DB unreachable — inconclusive, try again
    if (r.unexplained === 0) {
      console.error(`  … resolved after ${attempt} attempt(s): the events were in flight, not lost`);
      return 0;
    }
    if (r.unexplained < last) {
      console.error(`  … draining: ${last} → ${r.unexplained}`);
    }
    last = r.unexplained;
  }
  return last;
}

async function main(): Promise<void> {
  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log("  Gate 4 — sustained ingest soak with full event accounting");
  console.log("═══════════════════════════════════════════════════════════════");
  console.log(`  duration        : ${SOAK_SECONDS}s (${(SOAK_SECONDS / 3600).toFixed(1)}h)`);
  console.log(`  target offered  : ${TARGET_EPS} EPS`);
  console.log(`  checkpoint every: ${CHECKPOINT_SECS}s`);
  console.log(`  tenant          : ${TENANT}`);
  console.log(`  spool           : ${process.env.INGEST_SPOOL_ENABLED === "true" ? "ENABLED" : "disabled"}`);
  console.log(`  clickhouse      : ${clickhouse.isEnabled ? "ENABLED (dual-write counted)" : "disabled"}`);
  console.log("");

  if (clickhouse.isEnabled) await (clickhouse as any).initSchema();
  const ok = await resilient(
    () => db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, ${TENANT}, ${TENANT + "@local"}) ON CONFLICT (id) DO NOTHING`),
    "tenant create",
  );
  if (ok === null) { console.error("❌ cannot reach the database at all — aborting before generating load."); process.exit(1); }

  batchLogWriter.start();

  const t0 = Date.now();
  const endAt = t0 + SOAK_SECONDS * 1000;
  let nextCheckpoint = t0 + CHECKPOINT_SECS * 1000;
  let seq = 0;
  let stopping = false;
  process.on("SIGINT", () => { console.log("\n  SIGINT — settling and reporting before exit…"); stopping = true; });

  // Pace the offer rate: one BATCH every (BATCH / TARGET_EPS) seconds.
  const batchIntervalMs = Math.max(1, Math.round((BATCH / Math.max(1, TARGET_EPS)) * 1000));

  while (Date.now() < endAt && !stopping) {
    const batchStart = Date.now();
    const entries: any[] = [];
    for (let i = 0; i < BATCH; i++) entries.push(mkEntry(seq++));
    generated += entries.length;

    const r = batchLogWriter.enqueueMany(entries);
    accepted += r.accepted;
    refused  += r.dropped;

    if (Date.now() >= nextCheckpoint) {
      const reading = await takeReading();
      const elapsed = (Date.now() - t0) / 1000;
      console.log("CHECKPOINT:" + JSON.stringify({
        t: new Date().toISOString(),
        elapsedSec: Math.round(elapsed),
        generated, accepted, refused,
        persisted: reading.persisted,
        inFlight: reading.inFlight,
        writerDropped: reading.writerDropped,
        spoolDiskFull: reading.spoolDiskFull,
        unexplained: reading.unexplained,
        offeredEps: Math.round(generated / Math.max(0.001, elapsed)),
        dbOutages,
        flushErrors: reading.flushErrors,
        flushSkippedTicks: reading.flushSkippedTicks,
      }));
      // Fail FAST on a residual rather than burning 72 hours to report it at the
      // end — an unexplained gap does not heal, and the sooner it is seen the
      // sooner it can be tied to what was happening at that moment.
      if (reading.unexplained !== null && reading.unexplained !== 0) {
        // A residual must be STABLE before it counts as loss. Events genuinely
        // in flight resolve on their own; events genuinely lost do not. Calling
        // the first nonzero reading a failure would make the gate cry wolf on
        // every database hiccup, and a gate that cries wolf gets ignored — which
        // is a worse outcome than not having one.
        const confirmed = await confirmResidual(reading.unexplained);
        if (confirmed !== 0) {
          console.error(`\n❌ UNEXPLAINED RESIDUAL at ${Math.round(elapsed)}s: ${confirmed} events accepted but neither persisted, in flight, nor counted as dropped — and still missing after repeated settling.`);
          await finish(false, `unexplained residual ${confirmed} at ${Math.round(elapsed)}s`);
          return;
        }
      }
      nextCheckpoint = Date.now() + CHECKPOINT_SECS * 1000;
    }

    const spent = Date.now() - batchStart;
    if (spent < batchIntervalMs) await sleep(batchIntervalMs - spent);
  }

  await finish(true, "");
}

async function finish(reachedEnd: boolean, failReason: string): Promise<void> {
  console.log("\n  settling final in-flight events…");
  let reading = await takeReading();
  // Same patience as the checkpoints: the end of a soak is exactly when the
  // last batches are still in the air, so a single reading here would fail runs
  // that lost nothing at all.
  if (reading.unexplained !== null && reading.unexplained !== 0 && !failReason) {
    if (await confirmResidual(reading.unexplained) === 0) reading = await takeReading();
  }
  const distinct = await pgDistinctCount();
  const ch = await chCounts();
  const elapsed = (Date.now() - startedAt) / 1000;

  // Zero on a live schema by construction (id is the PK) — a PK-dropped guard,
  // not the duplicate detector. See pgDistinctCount.
  const pgPkViolation = (reading.persisted !== null && distinct !== null) ? reading.persisted - distinct : null;
  // The writer's own account of what it took, versus what the harness believes
  // it handed over. A disagreement means one of the two is wrong.
  const accountSkew = reading.writerAccepted - accepted;
  // Events that reached Postgres but never ClickHouse — the raw store of record.
  const chGap = (ch !== null && reading.persisted !== null) ? reading.persisted - ch.rows : null;
  // The reachable duplicate: MergeTree accepts the same id twice without complaint.
  const chDuplicates = ch !== null ? ch.rows - ch.distinct : null;

  const failures: string[] = [];
  // failReason carries the checkpoint that tripped the fast-fail. The final
  // reading re-derives the same residual, so only add it when it is NOT already
  // the reason we stopped — otherwise one defect is reported as two.
  if (failReason) failures.push(failReason);
  if (reading.persisted === null) failures.push("could not read the persisted count (database unreachable at the end)");
  if (reading.unexplained !== null && reading.unexplained !== 0 && !failReason.startsWith("unexplained residual")) {
    failures.push(`unexplained residual: ${reading.unexplained} events`);
  }
  if (pgPkViolation !== null && pgPkViolation !== 0) failures.push(`${pgPkViolation} duplicate ids in Postgres — the security_logs primary key on id is not being enforced`);
  if (accountSkew !== 0) failures.push(`account mismatch: writer counted ${reading.writerAccepted} enqueued, harness offered ${accepted}`);
  if (chGap !== null && chGap > 0) failures.push(`${chGap} events in Postgres but NOT in ClickHouse (the raw store of record)`);
  if (chGap !== null && chGap < 0) failures.push(`ClickHouse holds ${-chGap} MORE rows than Postgres`);
  if (chDuplicates !== null && chDuplicates !== 0) failures.push(`${chDuplicates} duplicate rows in ClickHouse (${ch!.rows} rows, ${ch!.distinct} distinct ids)`);

  console.log("\nSOAK_RESULT:" + JSON.stringify({
    tenant: TENANT,
    elapsedSec: Math.round(elapsed),
    reachedEnd,
    generated, accepted, refused,
    persisted: reading.persisted,
    distinctIds: distinct,
    pgPkViolation,
    inFlight: reading.inFlight,
    writerDropped: reading.writerDropped,
    spoolDiskFull: reading.spoolDiskFull,
    unexplained: reading.unexplained,
    accountSkew,
    clickhousePersisted: ch?.rows ?? null,
    clickhouseDistinct: ch?.distinct ?? null,
    clickhouseGap: chGap,
    clickhouseDuplicates: chDuplicates,
    dbOutages, lastOutageAt,
    flushErrors: reading.flushErrors,
    lastFlushError: reading.lastFlushError,
    flushSkippedTicks: reading.flushSkippedTicks,
    offeredEps: Math.round(generated / Math.max(0.001, elapsed)),
    pass: failures.length === 0,
  }));

  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log("  Balance sheet");
  console.log("═══════════════════════════════════════════════════════════════");
  console.log(`  generated      ${generated}`);
  console.log(`   = accepted    ${accepted}`);
  console.log(`   + refused     ${refused}   (backpressure the caller was told about)`);
  console.log("");
  console.log(`  accepted       ${accepted}`);
  console.log(`   = persisted   ${reading.persisted}`);
  console.log(`   + inFlight    ${reading.inFlight}`);
  console.log(`   + dropped     ${reading.writerDropped}   (writer's own sanctioned loss${reading.spoolDiskFull ? `, incl. ${reading.spoolDiskFull} spool disk-full` : ""})`);
  console.log(`   + UNEXPLAINED ${reading.unexplained}`);
  // "Every event arrived" and "nothing went wrong" are different claims. A run
  // that retried its way through a database restart passes the gate — the gate
  // is about loss — but reporting it as a placid run would misrepresent what was
  // actually demonstrated, in the direction that flatters the platform.
  console.log("");
  if (reading.flushErrors > 0) {
    console.log(`  write-path turbulence SURVIVED: ${reading.flushErrors} failed flushes, re-queued and eventually written`);
    console.log(`    last: ${reading.lastFlushError}`);
  } else {
    console.log(`  write path: no flush failures — the retry paths were not exercised by this run`);
  }
  if (reading.flushSkippedTicks > 0) console.log(`  backpressure: ${reading.flushSkippedTicks} flush ticks skipped (a flush was still running)`);
  if (dbOutages > 0) console.log(`  outages the harness's own queries hit: ${dbOutages} (last ${lastOutageAt})`);

  if (!KEEP) {
    console.log(`\n  cleaning up tenant ${TENANT}…`);
    // The performance-metrics persistence loop inserts system_metrics rows for
    // every tenant it sees — including this temporary one — and
    // system_metrics.tenant_id is a plain restrictive FK to tenants.id. So a
    // tenant delete while those rows exist is not a transient outage: it is a
    // guaranteed FK violation, and routing it through resilient() made the
    // harness retry an impossible delete, swallow the error, exit 0 and LEAK
    // the tenant (B35 audit P3-03). Delete referencing rows first, and treat
    // any cleanup failure as a gate failure with the PostgreSQL error
    // preserved — a harness that leaves state behind must say so loudly.
    const cleanupSteps: Array<[what: string, run: () => Promise<unknown>, missingTableOk: boolean]> = [
      ["security_logs rows",  () => db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${TENANT}`), false],
      ["system_metrics rows", () => db.execute(sql`DELETE FROM system_metrics WHERE tenant_id = ${TENANT}`), true],
      ["tenant row",          () => db.execute(sql`DELETE FROM tenants WHERE id = ${TENANT}`), false],
    ];
    for (const [what, run, missingTableOk] of cleanupSteps) {
      try {
        await run();
      } catch (e: any) {
        const msg = String(e?.message ?? e);
        // node_metrics-style optional table: fine for it not to exist yet.
        if (missingTableOk && /does not exist/i.test(msg)) continue;
        failures.push(`cleanup failed deleting ${what} for tenant ${TENANT}: ${msg}`);
        break;
      }
    }
    // Prove the cleanup rather than trusting it: a leaked temporary tenant must
    // fail the gate, never hide behind a green exit.
    try {
      const left: any = await db.execute(sql`SELECT count(*)::int AS n FROM tenants WHERE id = ${TENANT}`);
      if (Number((left.rows ?? left)[0]?.n ?? 0) !== 0) {
        failures.push(`temporary tenant ${TENANT} still exists after cleanup — rows referencing it were not fully removed`);
      }
    } catch { /* the verification query itself failing is already covered by the step error above */ }
  } else {
    console.log(`\n  SOAK_KEEP=1 — rows left in place under tenant ${TENANT}`);
  }

  console.log("\n═══════════════════════════════════════════════════════════════");
  if (failures.length === 0) {
    console.log(`✅ Gate 4: every one of ${generated} offered events is accounted for.`);
    console.log("═══════════════════════════════════════════════════════════════\n");
    process.exit(0);
  }
  console.log("❌ Gate 4 FAILED:");
  for (const f of failures) console.log(`   - ${f}`);
  console.log("═══════════════════════════════════════════════════════════════\n");
  process.exit(1);
}

const startedAt = Date.now();
main().catch(async (e) => {
  console.error("\n❌ soak aborted with an error:", e);
  process.exit(1);
});

/** ExSIEM — release regression test. */
/**
 * EXSIEM-106-005 — the migration CHAIN runs one at a time.
 *
 * WHAT WAS WRONG. `node tools/db-push.cjs` is a chain, not a statement: ensure
 * extensions → read the push ledger → snapshot every non-constraint index →
 * drizzle-kit push → restore what the push dropped → record the fingerprint →
 * verify the sentinel tables → apply-sql-migrations.cjs. Its only
 * serialization was per-STATEMENT (lock_timeout=3s with three retries), which
 * exists to stop a migration parking ingest and does nothing about a second
 * migration.
 *
 * Two copies at once is the normal case. The Helm chart runs this as an init
 * container, so every pod of a `replicaCount: 3` install runs the chain and a
 * rollout does it again — and the chart's own values.yaml asked the operator to
 * work around it ("install with replicaCount: 1 the first time against an empty
 * database, then scale"). The interleavings are worse than the restart that
 * note mentions: pod A snapshots the index catalogue, pod B's push DROPS
 * indexes, A restores from its stale snapshot, and either may RECORD THE
 * FINGERPRINT while the other has applied nothing — a recorded fingerprint is
 * what makes every later upgrade skip the push, so an unapplied push gets
 * marked as done and nothing afterwards looks for the drift.
 *
 * WHAT THIS PINS, against a real PostgreSQL:
 *   1. with the chain lock held, a second copy WAITS, says so, and when its
 *      budget runs out exits non-zero having applied NOTHING — proved by its
 *      output stopping before the chain's own first step;
 *   2. the key is a real advisory lock on the connected database, not a no-op;
 *   3. released, a copy proceeds and runs the chain to completion;
 *   4. nothing unlocks mid-chain: the lock is a SESSION lock held to process
 *      exit, so there is no path that releases it between steps.
 *
 * Run: DATABASE_URL=… npx tsx tests/one-migration-at-a-time.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate takes a real advisory lock on a real database.");
  process.exit(1);
}

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const push = (await import(join(ROOT, "tools", "db-push.cjs"))) as unknown as {
  default?: { MIGRATION_CHAIN_LOCK_KEY: number };
  MIGRATION_CHAIN_LOCK_KEY?: number;
};
const KEY = (push.MIGRATION_CHAIN_LOCK_KEY ?? push.default?.MIGRATION_CHAIN_LOCK_KEY) as number;

/** The chain's own first step — reaching it means the lock did not hold. */
const FIRST_CHAIN_STEP = "ensured extension: pg_trgm";
const WAITING_NOTICE = "another migration is running";

function runPush(waitMs: number, timeoutMs: number) {
  const r = spawnSync(process.execPath, [join(ROOT, "tools", "db-push.cjs")], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: timeoutMs,
    env: { ...process.env, MIGRATION_CHAIN_LOCK_WAIT_MS: String(waitMs), CI: "1" },
  });
  return { status: r.status, out: `${r.stdout ?? ""}${r.stderr ?? ""}` };
}

async function main(): Promise<void> {
  const pg = (await import("pg")).default;
  const holder = new pg.Client({ connectionString: DATABASE_URL });
  const probe = new pg.Client({ connectionString: DATABASE_URL });
  await holder.connect();
  await probe.connect();

  try {
    console.log("\n=== 1. the key is a real advisory lock, held by one session at a time ===");
    {
      ok(Number.isInteger(KEY), `tools/db-push.cjs exports the lock key  [${KEY}]`);
      const got = await holder.query("SELECT pg_try_advisory_lock($1) AS got", [KEY]);
      ok(got.rows[0].got === true, "this test takes the chain lock");
      const second = await probe.query("SELECT pg_try_advisory_lock($1) AS got", [KEY]);
      ok(second.rows[0].got === false,
        "…and a second SESSION cannot take it, so the key really serializes (a no-op lock would answer true)");
      const held = await probe.query(
        "SELECT count(*)::int AS n FROM pg_locks WHERE locktype = 'advisory' AND objid = $1 AND granted",
        [KEY >>> 0]);
      ok(held.rows[0].n === 1, `…and pg_locks shows exactly one granted advisory lock on it  [${held.rows[0].n}]`);
    }

    console.log("\n=== 2. a second copy waits, says so, and applies nothing when its budget runs out ===");
    {
      const { status, out } = runPush(3_000, 120_000);
      ok(status !== 0, `it exits non-zero rather than racing  [status ${status}]`);
      ok(out.includes(WAITING_NOTICE),
        `…after saying it is waiting rather than failing silently  [${JSON.stringify(out.split("\n").find((l) => l.includes(WAITING_NOTICE)) ?? out.slice(0, 160))}]`);
      ok(/Nothing was applied/i.test(out), "…and says that nothing was applied");
      ok(!out.includes(FIRST_CHAIN_STEP),
        `…proved by its output: it never reached the chain's own first step  [${JSON.stringify(FIRST_CHAIN_STEP)}]`);
      ok(!/drizzle-kit|snapshot|rebuilding \d+ index/i.test(out),
        "…nor the push, the index snapshot or any index rebuild");
    }

    console.log("\n=== 3. released, a copy runs the chain ===");
    {
      await holder.query("SELECT pg_advisory_unlock($1)", [KEY]);
      const free = await probe.query("SELECT pg_try_advisory_lock($1) AS got", [KEY]);
      ok(free.rows[0].got === true, "the lock is free once the holder releases it");
      await probe.query("SELECT pg_advisory_unlock($1)", [KEY]);
      const { status, out } = runPush(60_000, 580_000);
      ok(status === 0, `the chain completes  [status ${status}; tail ${JSON.stringify(out.slice(-240))}]`);
      ok(out.includes(FIRST_CHAIN_STEP), `…reaching its first step  [${FIRST_CHAIN_STEP}]`);
      ok(!out.includes(WAITING_NOTICE), "…without waiting on anything");
      const after = await probe.query("SELECT pg_try_advisory_lock($1) AS got", [KEY]);
      ok(after.rows[0].got === true,
        "…and the lock is released when its process exits, with no unlock step to forget");
      await probe.query("SELECT pg_advisory_unlock($1)", [KEY]);
    }

    console.log("\n=== 4. the lock is taken before the chain and never released inside it ===");
    {
      const src = stripComments(readFileSync(join(ROOT, "tools", "db-push.cjs"), "utf8"));
      ok(/const _chainLock = await acquireMigrationChainLock\(url\);/.test(src),
        "main() acquires the chain lock");
      const acquireAt = src.indexOf("await acquireMigrationChainLock(url)");
      const firstStep = src.indexOf("CREATE EXTENSION IF NOT EXISTS");
      const ledgerAt = src.indexOf("SELECT checksum FROM schema_migrations");
      ok(acquireAt > 0 && firstStep > acquireAt && ledgerAt > acquireAt,
        `…before the extensions and before the push ledger is read  [${acquireAt} < ${firstStep}, ${ledgerAt}]`);
      ok(!/pg_advisory_unlock/.test(src),
        "…and nothing in the chain unlocks it: a session lock ends with the process, including on a crash");
      ok(/pg_try_advisory_lock/.test(src) && !/SELECT pg_advisory_lock\(/.test(src),
        "…the wait is a bounded poll, not a blocking pg_advisory_lock that could report nothing");
      ok(/MIGRATION_CHAIN_LOCK_WAIT_MS/.test(src) && /process\.exit\(1\)/.test(src),
        "…and the budget is configurable, with a loud non-zero exit when it runs out");
      // The lock client must use the RAW url: lock_timeout would otherwise
      // cancel the wait, and the session must outlive every statement.
      const fn = src.slice(src.indexOf("async function acquireMigrationChainLock"), src.indexOf("module.exports = { snapshotIndexes"));
      ok(fn.length > 200, `acquireMigrationChainLock was located  [${fn.length} chars]`);
      ok(/new Client\(\{ connectionString: url \}\)/.test(fn) && !/urlWithLockTimeout/.test(fn),
        "…and it connects with the RAW url, so lock_timeout cannot cancel the wait");
    }
  } finally {
    await holder.query("SELECT pg_advisory_unlock_all()").catch(() => {});
    await probe.query("SELECT pg_advisory_unlock_all()").catch(() => {});
    await holder.end().catch(() => {});
    await probe.end().catch(() => {});
  }

  console.log(`\n=== one-migration-at-a-time: ${passed} passed, ${failed} failed ===`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); process.exit(1); });

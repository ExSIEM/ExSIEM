/**
 * An upgrade must not stop the SIEM from doing its job, and must not redo work
 * it has already done.
 *
 * WHAT THIS REPRODUCES. `npm run db:migrate` runs `drizzle-kit push`, which
 * diffs the live database against shared/schema.ts and DROPS every index that
 * file does not declare — the ~125 the SQL migrations create and the 92
 * server/dbOptimize.ts builds at boot. tools/db-push.cjs then rebuilds them.
 * Measured on a throwaway install carrying 477k security_logs rows (599MB):
 *
 *     a no-op upgrade dropped and rebuilt 41 indexes, 9 of them on
 *     security_logs, 25s of rebuild; the trigram index alone was 22.6s
 *
 * and it did that with NO schema change at all. 12 of the last 200 commits on
 * this repo touched shared/schema.ts, so that was the price of nearly every
 * upgrade, scaling with the size of the estate.
 *
 * THE INGEST HALF IS WORSE THAN SLOW. Postgres queues lock requests in order
 * and will not let a later request jump an incompatible one already waiting.
 * A DROP INDEX that parks behind a long-running SELECT — an ExQL search, a
 * dashboard aggregate, a retention sweep — therefore puts every INSERT on that
 * table behind ITSELF. Measured: a one-row INSERT into security_logs stalled
 * 22.5s behind a DROP INDEX waiting on a 20s read, and the stall is unbounded
 * because it lasts exactly as long as the reader does. The service is up and
 * ingesting throughout an upgrade, so that is logs not being recorded.
 *
 * Note what did NOT reproduce, because it is the obvious suspect: the
 * CONCURRENTLY rebuilds do not block writes. Through a full rebuild of all 41,
 * a 50-row insert loop held p50 6ms / p99 22ms with zero errors. The drops are
 * the hazard, not the builds.
 *
 * Run:
 *   DATABASE_URL=postgres://user:pass@localhost:5432/anything \
 *     npx tsx tests/upgrade-does-not-stall-ingest.test.ts
 */
import { execFileSync } from "child_process";
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { requireLiveDb } from "./_require-live-db";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const push = readFileSync(join(ROOT, "tools/db-push.cjs"), "utf8");
const applier = readFileSync(join(ROOT, "tools/apply-sql-migrations.cjs"), "utf8");

console.log("\n=== 1. every migration DDL session is bounded ===");
{
  ok(/lock_timeout/.test(push) && /lock_timeout/.test(applier),
    "both migration tools set a lock_timeout — an unbounded DDL wait is an unbounded ingest stall");
  // drizzle-kit issues the DROPs, and it runs on node-postgres, which ignores
  // PGOPTIONS. The only channel is `options=` in the connection string.
  ok(/urlWithLockTimeout\(url\)/.test(push) && /DATABASE_URL: urlWithLockTimeout\(url\)/.test(push),
    "…including the drizzle-kit child, which is the process that does the dropping");
  ok(/options=/.test(push),
    "…passed the one way node-postgres accepts it, since it does not read PGOPTIONS");
  // A bounded lock means the migration can lose. Losing once must not fail an
  // upgrade that install.sh only warns about before restarting on old schema.
  ok(/MIGRATION_LOCK_RETRIES/.test(push) && /MIGRATION_LOCK_RETRIES/.test(applier),
    "…and a statement that loses its lock race is retried rather than failing the upgrade outright");
}

console.log("\n=== 2. a lock timeout is judged on output, not on the exit code ===");
{
  // Observed: drizzle-kit printed `error: canceling statement due to lock
  // timeout`, applied nothing, and exited 0 — the same untrustworthy exit code
  // its TTY-abort sibling already had to work around. Believing it would mark
  // an unapplied push as done and leave the drift permanent.
  ok(/canceling statement due to lock timeout/.test(push),
    "db-push watches for the lock-timeout signature in drizzle-kit's OUTPUT");
  const abortAt = push.indexOf("canceling statement due to lock timeout");
  const recordAt = push.indexOf("PUSH_FINGERPRINT_KEY, fingerprint");
  ok(abortAt > 0 && recordAt > 0 && abortAt < recordAt,
    "…and refuses before it records the push as applied, or the next upgrade skips the repair");
}

// The source half above runs anywhere. The live half below is gated through
// requireLiveDb rather than a bare DATABASE_URL check: in CI a missing database
// is a broken job, so it exits non-zero instead of reporting a pass for work it
// did not do. (Spelling the exit `process.exit(failed > 0 ? 1 : 0)` happened to
// slip past tests/db-gates-fail-closed.test.ts's detector — evading a check by
// accident is not the same as satisfying it.)
if (!requireLiveDb("the live migration behaviour")) {
  console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}

const { Client } = await import("pg");
const base = new URL(process.env.DATABASE_URL);
const dbName = `exsiem_upgradeguard_${process.pid}_${Date.now().toString(36)}`;
const adminUrl = new URL(base.toString()); adminUrl.pathname = "/postgres";
const target = new URL(base.toString()); target.pathname = `/${dbName}`;
const TARGET = target.toString();

async function withClient<T>(url: string, fn: (c: any) => Promise<T>): Promise<T> {
  const c = new Client({ connectionString: url });
  await c.connect();
  try { return await fn(c); } finally { await c.end().catch(() => {}); }
}
const rows = (url: string, text: string) => withClient(url, async (c) => (await c.query(text)).rows);

function migrate(env: Record<string, string> = {}): { status: number; out: string } {
  try {
    const out = execFileSync("npm", ["run", "db:migrate"], {
      // Deliberately tight. A bounded migration against this throwaway database
      // takes a few seconds; an UNBOUNDED one parks behind section 6's lock
      // until something kills it. Red-proofed with the bound removed, a 10
      // minute timeout turned the regression into a hung CI job instead of a
      // failed assertion. 120s fails fast and still leaves huge headroom.
      cwd: ROOT, encoding: "utf8", stdio: "pipe", timeout: 120_000,
      env: { ...process.env, DATABASE_URL: TARGET, ...env },
    });
    return { status: 0, out };
  } catch (e: any) {
    return { status: e.status ?? 1, out: `${e.stdout ?? ""}${e.stderr ?? ""}` };
  }
}

const indexNames = async () =>
  (await rows(TARGET, "SELECT indexname FROM pg_indexes WHERE schemaname='public' ORDER BY 1")).map((r: any) => r.indexname).join("\n");

await withClient(adminUrl.toString(), (c) => c.query(`CREATE DATABASE ${dbName}`));
try {
  console.log(`\n=== 3. a repeat upgrade changes nothing, so it must DO nothing (${dbName}) ===`);
  const first = migrate();
  ok(first.status === 0, `the first migration succeeds${first.status === 0 ? "" : `\n${first.out.slice(-1500)}`}`);
  const before = await indexNames();
  ok(before.split("\n").length > 100, `…and builds the index catalogue (${before.split("\n").length} indexes)`);

  const second = migrate();
  ok(second.status === 0, "a second migration with an unchanged schema succeeds");
  ok(/skipping drizzle-kit/.test(second.out),
    "…and skips the push, because shared/schema.ts has not moved since the first one");
  const after = await indexNames();
  ok(after === before,
    "…leaving the index catalogue intact (true either way — the churn is what the next line catches)");
  ok(!/re-created/.test(second.out), "…and rebuilding none of them");

  console.log("\n=== 4. a CHANGED schema still pushes — the skip must not hide real work ===");
  {
    await withClient(TARGET, (c) =>
      c.query("UPDATE schema_migrations SET checksum = 'not-the-current-schema' WHERE filename = '@drizzle-push/inputs'"));
    const third = migrate();
    ok(third.status === 0, "a migration whose recorded fingerprint does not match the schema succeeds");
    ok(!/skipping drizzle-kit/.test(third.out) && /Pulling schema from database|Changes applied|No changes detected/i.test(third.out),
      "…and runs drizzle-kit rather than skipping it");
    const recorded = await rows(TARGET, "SELECT checksum FROM schema_migrations WHERE filename = '@drizzle-push/inputs'");
    ok(recorded[0] && recorded[0].checksum !== "not-the-current-schema",
      "…and records the fingerprint it actually pushed");
  }

  console.log("\n=== 5. a DDL statement cannot park ingest behind itself ===");
  {
    await withClient(TARGET, async (c) => {
      await c.query("CREATE TABLE IF NOT EXISTS ingest_stall_probe (id serial primary key, v text)");
      await c.query("CREATE INDEX IF NOT EXISTS ingest_stall_probe_v ON ingest_stall_probe (v)");
    });
    const HOLD_MS = 15_000;
    const holder = new Client({ connectionString: TARGET });
    await holder.connect();
    await holder.query("BEGIN");
    await holder.query("SELECT count(*) FROM ingest_stall_probe"); // a long analytics read
    const release = (async () => { await new Promise((r) => setTimeout(r, HOLD_MS)); await holder.query("COMMIT"); await holder.end(); })();

    // The migration's DDL, bounded the way tools/db-push.cjs bounds it.
    const { urlWithLockTimeout } = await import("../tools/db-push.cjs");
    const ddl = new Client({ connectionString: urlWithLockTimeout(TARGET) });
    await ddl.connect();
    const ddlStart = Date.now();
    const ddlDone = ddl.query("DROP INDEX ingest_stall_probe_v")
      .then(() => ({ ok: true, ms: Date.now() - ddlStart, msg: "" }))
      .catch((e: any) => ({ ok: false, ms: Date.now() - ddlStart, msg: e.message }));

    await new Promise((r) => setTimeout(r, 500)); // let the DDL reach the queue
    const writer = new Client({ connectionString: TARGET });
    await writer.connect();
    const wStart = Date.now();
    await writer.query("INSERT INTO ingest_stall_probe (v) VALUES ('an event arriving mid-upgrade')");
    const writerMs = Date.now() - wStart;
    await writer.end();

    const d = await ddlDone;
    await ddl.end().catch(() => {});
    await release;

    ok(!d.ok && /lock timeout/i.test(d.msg),
      `the DDL gives up instead of waiting out the reader (${(d.ms / 1000).toFixed(1)}s: ${d.msg || "it succeeded"})`);
    // The point of the whole change: the writer is released by the TIMEOUT, not
    // by the long query finishing. Unbounded, this is HOLD_MS.
    ok(writerMs < HOLD_MS * 0.75,
      `…and ingest is released after ${(writerMs / 1000).toFixed(1)}s rather than waiting the reader out (${HOLD_MS / 1000}s)`);

    // Take the probe table away again. shared/schema.ts does not declare it, so
    // to the next push it is a table that has been REMOVED — it proposes a
    // destructive drop, which needs a TTY, and section 6 then aborts on the
    // TTY guard instead of on the lock it is there to test. That is how this
    // section silently stopped testing anything: the abort message was the
    // wrong one and the assertion still matched.
    await withClient(TARGET, (c) => c.query("DROP TABLE IF EXISTS ingest_stall_probe"));
  }

  console.log("\n=== 6. a push that never got its lock is not recorded as applied ===");
  {
    await withClient(TARGET, (c) =>
      c.query("UPDATE schema_migrations SET checksum = 'stale' WHERE filename = '@drizzle-push/inputs'"));
    // A HELD READ, not a manual exclusive lock. That is what an upgrade
    // actually collides with — an ExQL search, a dashboard aggregate — and it
    // is the shape that reaches the abort path being tested: ACCESS SHARE does
    // not block the catalogue snapshot (pg_get_indexdef takes ACCESS SHARE
    // too), so the push gets as far as its DROPs and loses there. An ACCESS
    // EXCLUSIVE blocker stops the snapshot instead and never exercises this.
    //
    // The push needs something to DO on that table. It used to have it for
    // free — every push dropped security_logs' undeclared indexes — and no
    // longer does (an index that exists is kept), so a push with nothing to
    // change on security_logs now simply succeeds beside the reader. Give it
    // real work there: a column the schema file does not have, which the push
    // removes with an ALTER TABLE that needs the lock the reader is in the way of.
    await withClient(TARGET, (c) => c.query("ALTER TABLE security_logs ADD COLUMN zz_stall_drift text"));
    const blocker = new Client({ connectionString: TARGET });
    await blocker.connect();
    await blocker.query("BEGIN");
    await blocker.query("SELECT count(*) FROM security_logs");

    const blocked = migrate({ MIGRATION_LOCK_RETRIES: "1", EXSIEM_FORCE_DB_PUSH: "1", MIGRATION_LOCK_TIMEOUT: "2s" });

    await blocker.query("ROLLBACK");
    await blocker.end();

    ok(blocked.status !== 0, `a push that cannot get its locks FAILS (exit ${blocked.status})`);
    // Either refusal is correct and both are loud: the catalogue read can be the
    // one that loses (pg_get_indexdef locks too), or drizzle-kit can be.
    ok(/could not get its locks|REFUSING TO PUSH/.test(blocked.out),
      `…loudly, so the operator re-runs it rather than finding out at runtime${/ABORTED|REFUSING/.test(blocked.out) ? "" : `\n${blocked.out.slice(-800)}`}`);
    const still = await rows(TARGET, "SELECT checksum FROM schema_migrations WHERE filename = '@drizzle-push/inputs'");
    ok(still[0] && still[0].checksum === "stale",
      "…and does NOT record the fingerprint, or every later upgrade would skip the work it never did");
  }
} finally {
  await withClient(adminUrl.toString(), async (c) => {
    await c.query(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${dbName}' AND pid <> pg_backend_pid()`);
    await c.query(`DROP DATABASE IF EXISTS ${dbName}`);
  }).catch(() => {});
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failures.length) for (const f of failures) console.log(`  - ${f}`);
process.exit(failed > 0 ? 1 : 0);

#!/usr/bin/env node
/**
 * db:push bootstrap (F-006).
 *
 * `drizzle-kit push` diffs the schema and issues DDL, but it does NOT create the
 * PostgreSQL extensions the schema depends on. The alerts search index uses
 * `gin_trgm_ops` (shared/schema.ts), which only exists once `pg_trgm` is
 * installed — so on a FRESH database the raw `drizzle-kit push` emitted
 * `operator class "gin_trgm_ops" does not exist` and (worse) still exited 0,
 * leaving an install that looked successful but was missing its search index.
 *
 * This wrapper creates the required extension(s) FIRST, then runs drizzle-kit,
 * and propagates a non-zero exit on any failure so automation can trust it.
 * drizzle-kit's own exit code cannot be: it exits 0 after a TTY abort, after a
 * lock timeout and after a database error mid-push (each case below), so the
 * push is judged on its OUTPUT, and indexes it dropped are restored before any
 * verdict is reached.
 *
 * Usage: `node tools/db-push.cjs [--force]` (wired to `npm run db:push`).
 */
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const ROOT = path.join(__dirname, "..");

/**
 * How long a DDL statement may WAIT for its lock before giving up.
 *
 * Postgres queues lock requests in order and does not let later requests jump
 * ahead of an incompatible one that is already waiting. So a DROP INDEX that
 * parks behind a long-running SELECT (an ExQL search, a dashboard aggregate, a
 * retention sweep) puts every subsequent INSERT on that table behind ITSELF —
 * including the ingest path. Measured on a 477k-row security_logs: a one-row
 * INSERT was stalled 22.5s by a DROP INDEX waiting on a 20s read, and the stall
 * is unbounded because it lasts as long as the reader does. With lock_timeout
 * set the same test released the INSERT in 4.0s and the DROP failed cleanly,
 * which is the outcome we want: a migration that cannot get its lock quickly
 * must lose, because the alternative is taking ingest down with it.
 */
const LOCK_TIMEOUT = process.env.MIGRATION_LOCK_TIMEOUT || "3s";

/** An index rebuild that has run this long says so, once, so silence is not read as a hang. */
const SLOW_BUILD_NOTICE_MS = 15_000;

/**
 * A database error drizzle-kit swallowed.
 *
 * pgPush wraps its whole statement loop in `try { … } catch (e) { console.error(e) }`
 * and returns normally: a statement that fails mid-push is printed to stderr,
 * every statement after it is skipped, and the process EXITS 0. Observed on a
 * 2.1405.0 upgrade: `ALTER TABLE osv_mirror_advisories DROP CONSTRAINT …_pk` was
 * refused because a foreign key depended on it (SQLSTATE 2BP01) — printed, exit 0,
 * and this wrapper went on to rebuild indexes and record the push as applied.
 *
 * node-postgres prints its errors as `error: <message>`, a stack, then the fields
 * `severity: 'ERROR'`, `code: '…'`; a thrown Error prints `Error: <message>` and a
 * stack. Node's own warnings ("DeprecationWarning: …") have neither shape.
 */
const DRIZZLE_DB_ERROR_RE = /severity: 'ERROR'|^\s*(?:[A-Za-z]*Error|error): [^\n]*\n\s+at /m;

/** Ingest keeps running during an upgrade, so every DDL session is bounded. */
function urlWithLockTimeout(url) {
  const opts = `-c lock_timeout=${LOCK_TIMEOUT}`;
  return `${url}${url.includes("?") ? "&" : "?"}options=${encodeURIComponent(opts)}`;
}

/**
 * The inputs drizzle-kit diffs against the live database. If neither has
 * changed since the last successful push, the push has nothing to apply — but
 * it still DROPS every index shared/schema.ts does not declare, and we then
 * rebuild all of them. On this repo 12 of the last 200 commits touched
 * shared/schema.ts, so ~94% of upgrades paid that cost for no schema change.
 */
const PUSH_INPUTS = ["shared/schema.ts", "drizzle.config.ts"];
const PUSH_FINGERPRINT_KEY = "@drizzle-push/inputs";

function pushFingerprint() {
  const h = crypto.createHash("sha256");
  for (const rel of PUSH_INPUTS) {
    const full = path.join(ROOT, rel);
    h.update(rel);
    h.update("\0");
    // A missing input is not a match with anything — hash the absence.
    h.update(fs.existsSync(full) ? fs.readFileSync(full) : Buffer.from("<absent>"));
    h.update("\0");
  }
  return h.digest("hex");
}

/** The ledger apply-sql-migrations.cjs owns; created here too so either may run first. */
async function ensureLedger(client) {
  await client.query(`CREATE TABLE IF NOT EXISTS schema_migrations (
    filename TEXT PRIMARY KEY,
    checksum TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
}


/**
 * Non-constraint indexes in `public`, name → CREATE INDEX definition.
 *
 * Returns null when the catalogue could not be read, which is NOT the same as
 * "there are no indexes": pushing on an empty snapshot would drop indexes with
 * nothing recorded to restore them from.
 *
 * It needs the bounded URL like every other session here. pg_indexes calls
 * pg_get_indexdef, which opens each index and so takes AccessShareLock on its
 * table — caught by this file's own gate, where the snapshot sat waiting
 * forever behind an ACCESS EXCLUSIVE lock while ingest queued up behind it.
 * A catalogue read does not look like DDL, and blocked just as hard.
 */
async function snapshotIndexes(url) {
  const { Client } = require("pg");
  const client = new Client({ connectionString: urlWithLockTimeout(url) });
  const out = new Map();
  let failed = false;
  try {
    await client.connect();
    const r = await client.query(`
      SELECT i.indexname, i.indexdef
      FROM pg_indexes i
      WHERE i.schemaname = 'public'
        AND NOT EXISTS (SELECT 1 FROM pg_constraint c WHERE c.conname = i.indexname)
    `);
    for (const row of r.rows) out.set(row.indexname, row.indexdef);
  } catch (err) {
    failed = true;
    console.warn(`[db:push] could not snapshot indexes: ${err && err.message ? err.message : String(err)}`);
  } finally {
    await client.end().catch(() => {});
  }
  return failed ? null : out;
}

/**
 * Indexes a failed restore still owes, persisted so the debt survives the run
 * that incurred it (OPS-02). Without this, a rebuild failure was logged and
 * forgotten: the next run's snapshot no longer contains the dropped index, the
 * fingerprint skip suppresses the push entirely, and nothing ever looks for it.
 */
async function ensureIndexDebt(client) {
  await client.query(`CREATE TABLE IF NOT EXISTS schema_index_debt (
    name TEXT PRIMARY KEY,
    def TEXT NOT NULL,
    last_error TEXT,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
}

/** Is `name` present AND valid? */
async function indexIsValid(client, name) {
  const r = await client.query(
    `SELECT x.indisvalid FROM pg_index x JOIN pg_class i ON i.oid = x.indexrelid
       JOIN pg_namespace n ON n.oid = i.relnamespace
      WHERE i.relname = $1 AND n.nspname = 'public'`,
    [name],
  );
  return Boolean(r.rows[0] && r.rows[0].indisvalid === true);
}

/**
 * Re-create each [name, def] pair; return { restored, failed }. A build only
 * counts as restored when the index then exists and is VALID. Failures are
 * recorded in schema_index_debt and successes cleared from it.
 */
async function rebuildIndexes(url, entries, label) {
  const { Client } = require("pg");
  const client = new Client({ connectionString: urlWithLockTimeout(url) });
  const restored = [];
  const failed = [];
  try {
    await client.connect();
    await ensureIndexDebt(client);
    for (const [name, def] of entries) {
      // CONCURRENTLY: a plain CREATE INDEX holds a SHARE lock on the table for the
      // whole build — on security_logs that is every trigram/tsvector GIN over the
      // full table, blocking ingest writes for the duration of an upgrade run
      // against a live service. pg's Client runs each query in its own implicit
      // transaction, which is what CONCURRENTLY requires.
      const stmt = def.replace(/^CREATE (UNIQUE )?INDEX /i, (m, u) => `CREATE ${u || ""}INDEX CONCURRENTLY IF NOT EXISTS `);
      // A CONCURRENTLY build that fails leaves an INVALID index behind, and
      // IF NOT EXISTS then skips it on every later run — so the index is gone
      // for good while still being maintained on every write. Clear it first.
      // (tools/apply-sql-migrations.cjs and server/dbOptimize.ts both already
      // do this; this path was the one that did not.)
      let error = null;
      // A large table's index prints nothing while it builds, and an operator
      // watching the log read fifty quick lines and then silence as "stuck".
      // Say what is happening once a build runs long. Cancelling here would
      // lose every index not yet reached: nothing records them until a build
      // fails, and the snapshot that knows them dies with this process.
      const slow = setTimeout(() => console.log(`[db:push]   still building ${name} — a large table's index can take minutes with no output; nothing is stuck. Progress: SELECT phase, blocks_done, blocks_total FROM pg_stat_progress_create_index;`), SLOW_BUILD_NOTICE_MS);
      try {
        await sweepInvalidIndex(client, name);
        await client.query(stmt);
        if (!(await indexIsValid(client, name))) error = "index is missing or INVALID after the build";
      } catch (err) {
        error = err && err.message ? err.message : String(err);
      } finally {
        clearTimeout(slow);
      }
      if (error) {
        failed.push({ name, def, error });
        console.error(`[db:push] could not ${label} index ${name}: ${error}`);
        if (/lock timeout/i.test(error)) {
          console.error(`[db:push]   it could not get its lock within ${LOCK_TIMEOUT} — something long-running is holding the table. Re-run this command when the estate is quieter.`);
        }
        await client.query(
          `INSERT INTO schema_index_debt (name, def, last_error, recorded_at) VALUES ($1, $2, $3, NOW())
           ON CONFLICT (name) DO UPDATE SET def = EXCLUDED.def, last_error = EXCLUDED.last_error, recorded_at = NOW()`,
          [name, def, error],
        ).catch((e) => console.error(`[db:push] could not record index debt for ${name}: ${e && e.message ? e.message : String(e)}`));
      } else {
        restored.push(name);
        console.log(`[db:push] ${label === "restore" ? "restored index dropped by push" : "repaired owed index"}: ${name}`);
        await client.query("DELETE FROM schema_index_debt WHERE name = $1", [name]).catch(() => {});
      }
    }
  } catch (err) {
    // Could not even connect / create the debt table: every entry is unpaid.
    const msg = err && err.message ? err.message : String(err);
    for (const [name, def] of entries) {
      if (!restored.includes(name) && !failed.some((f) => f.name === name)) failed.push({ name, def, error: msg });
    }
  } finally {
    await client.end().catch(() => {});
  }
  return { restored: restored.length, failed };
}

/**
 * Re-create every snapshotted index that the push removed. Exported for the gate test.
 * Returns { restored, failed } — a non-empty `failed` means the schema is NOT in
 * the state the fingerprint would claim, and the caller must not record it.
 */
async function restoreDroppedIndexes(url, before) {
  if (!before || before.size === 0) return { restored: 0, failed: [] };
  const after = await snapshotIndexes(url);
  if (after === null) {
    return { restored: 0, failed: [...before.keys()].map((name) => ({ name, def: before.get(name), error: "index catalogue unreadable after push" })) };
  }
  const missing = [...before.entries()].filter(([name]) => !after.has(name));
  if (missing.length === 0) return { restored: 0, failed: [] };
  const startedAt = Date.now();
  console.log(`[db:push] rebuilding ${missing.length} index(es) the push dropped — searches and dashboards read without them until this finishes`);
  const res = await rebuildIndexes(url, missing, "restore");
  if (res.restored) {
    console.log(`[db:push] ${res.restored} index(es) re-created in ${((Date.now() - startedAt) / 1000).toFixed(1)}s (drizzle-kit push drops every index shared/schema.ts does not declare)`);
  }
  return res;
}

/**
 * Pay any index debt an earlier run recorded — on EVERY run, including one
 * whose push is skipped by the fingerprint (OPS-02: reconcile drift even on
 * skip runs). Returns the entries still unpaid.
 */
async function reconcileIndexDebt(url) {
  const { Client } = require("pg");
  const c = new Client({ connectionString: urlWithLockTimeout(url) });
  let owed;
  try {
    await c.connect();
    await ensureIndexDebt(c);
    owed = (await c.query("SELECT name, def FROM schema_index_debt ORDER BY name")).rows.map((r) => [r.name, r.def]);
  } catch (err) {
    const msg = err && err.message ? err.message : String(err);
    return [{ name: "<schema_index_debt>", def: "", error: `could not read index debt: ${msg}` }];
  } finally {
    await c.end().catch(() => {});
  }
  if (owed.length === 0) return [];
  console.warn(`[db:push] ${owed.length} index(es) are owed from an earlier run whose rebuild failed — repairing: ${owed.map(([n]) => n).join(", ")}`);
  return (await rebuildIndexes(url, owed, "repair")).failed;
}

/**
 * Drop an index left INVALID by a failed CONCURRENTLY build, so the rebuild
 * below is not skipped by IF NOT EXISTS. Scoped to the one name we are about to
 * re-create: an index being built RIGHT NOW by a DBA is indistinguishable in
 * the catalog, and we must not sabotage that.
 */
async function sweepInvalidIndex(client, name) {
  try {
    const r = await client.query(
      `SELECT 1 FROM pg_index x JOIN pg_class i ON i.oid = x.indexrelid
        WHERE i.relname = $1 AND NOT x.indisvalid`,
      [name],
    );
    if (r.rowCount === 0) return false;
    await client.query(`DROP INDEX CONCURRENTLY IF EXISTS "${name}"`);
    console.warn(`[db:push] dropped INVALID index ${name} left by an earlier failed build — IF NOT EXISTS would have skipped it forever`);
    return true;
  } catch (err) {
    console.warn(`[db:push] could not sweep invalid index ${name}: ${err && err.message ? err.message : String(err)}`);
    return false;
  }
}
/**
 * ONE MIGRATION AT A TIME, FOR THE WHOLE CHAIN (EXSIEM-106-005).
 *
 * This command is a CHAIN, not a statement: ensure extensions → read the push
 * ledger → snapshot every non-constraint index → drizzle-kit push → restore
 * what the push dropped → record the fingerprint → verify the sentinel tables →
 * apply-sql-migrations.cjs. The only serialization it had was per-STATEMENT:
 * lock_timeout=3s with three retries, which is there to stop a migration
 * parking ingest and does nothing about a second migration.
 *
 * Two copies running at once is the normal case, not an edge one. Helm runs
 * this as an init container, so every pod of a `replicaCount: 3` install runs
 * the chain; a rollout does it again. The chart's own values.yaml said so and
 * asked the operator to work around it: "Two pods pushing the same brand-new
 * schema at once can trip over each other's DDL and restart — install with
 * replicaCount: 1 the first time against an empty database, then scale."
 *
 * The interleavings are worse than a restart. Pod A snapshots the index
 * catalogue; pod B's push DROPS indexes; pod A restores from its stale
 * snapshot while B restores from its own; either may record the fingerprint
 * while the other has applied nothing, and a recorded fingerprint makes every
 * LATER upgrade skip the push entirely (the skip is the whole point of the
 * fingerprint). An unapplied push marked as done is schema drift that no
 * subsequent run looks for.
 *
 * So the chain takes a SESSION-level advisory lock, held by a connection of its
 * own from before the first statement to process exit. The second copy waits,
 * then finds the fingerprint already recorded and skips — which is exactly what
 * the first copy's work means. This covers every deployment shape (Helm init
 * containers, both Compose stacks' migrate service, install.sh, a hand-run
 * `npm run db:push`), which is why it is here rather than in a Helm hook.
 *
 * The wait is bounded and loud: pg_try_advisory_lock in a loop rather than
 * pg_advisory_lock, because a blocking wait inherits nothing to report and
 * `lock_timeout` does not bound advisory locks anyway. A session lock needs no
 * unlock path — Postgres releases it when the connection ends, including on
 * every process.exit() below and on a crash.
 */
const MIGRATION_CHAIN_LOCK_KEY = 0x45585349; // "EXSI"
const CHAIN_LOCK_WAIT_MS = Math.max(0, Number(process.env.MIGRATION_CHAIN_LOCK_WAIT_MS ?? 900_000));

async function acquireMigrationChainLock(url) {
  const { Client } = require("pg");
  // The RAW url: lock_timeout must not bound this wait, and the session must
  // outlive every statement below.
  const client = new Client({ connectionString: url });
  await client.connect();
  const startedAt = Date.now();
  let announced = false;
  for (;;) {
    const r = await client.query("SELECT pg_try_advisory_lock($1) AS got", [MIGRATION_CHAIN_LOCK_KEY]);
    if (r.rows[0] && r.rows[0].got === true) {
      if (announced) console.log(`[db:push] got the migration lock after ${Math.round((Date.now() - startedAt) / 1000)}s`);
      return client;
    }
    if (!announced) {
      console.log("[db:push] another migration is running — waiting for it rather than racing it.");
      console.log(`[db:push]   (giving up after ${Math.round(CHAIN_LOCK_WAIT_MS / 1000)}s; MIGRATION_CHAIN_LOCK_WAIT_MS changes that)`);
      announced = true;
    }
    if (Date.now() - startedAt >= CHAIN_LOCK_WAIT_MS) {
      await client.end().catch(() => {});
      console.error(`[db:push] ABORTED: another migration has held the lock for ${Math.round(CHAIN_LOCK_WAIT_MS / 1000)}s. Nothing was applied.`);
      console.error("[db:push] A migration that long is either very large or stuck. Check the other pod/container before raising MIGRATION_CHAIN_LOCK_WAIT_MS.");
      process.exit(1);
    }
    await new Promise((r2) => setTimeout(r2, 1000));
  }
}

module.exports = { snapshotIndexes, restoreDroppedIndexes, reconcileIndexDebt, sweepInvalidIndex, pushFingerprint, urlWithLockTimeout,
  acquireMigrationChainLock, MIGRATION_CHAIN_LOCK_KEY, DRIZZLE_DB_ERROR_RE };

async function main() {
  const url = process.env.DATABASE_URL;
  if (!url) {
    console.error("[db:push] DATABASE_URL is not set — cannot bootstrap extensions or push schema.");
    process.exit(1);
  }

  // Before ANY of the chain below — see acquireMigrationChainLock. Held to
  // process exit; `_chainLock` exists so the connection is not collected.
  const _chainLock = await acquireMigrationChainLock(url);
  void _chainLock;

  // Required extensions:
  //  - pg_trgm : gin_trgm_ops trigram index on alerts.description (log search).
  //  - pgcrypto: gen_random_uuid() is core on PG13+, but pgcrypto is harmless to
  //              ensure and keeps < PG13 installs working.
  let Client;
  try {
    ({ Client } = require("pg"));
  } catch {
    console.error("[db:push] the 'pg' package is unavailable — run `npm install` first.");
    process.exit(1);
  }

  const client = new Client({ connectionString: url });
  try {
    await client.connect();
    for (const ext of ["pg_trgm", "pgcrypto"]) {
      await client.query(`CREATE EXTENSION IF NOT EXISTS ${ext}`);
      console.log(`[db:push] ensured extension: ${ext}`);
    }
  } catch (err) {
    console.error(`[db:push] failed to create required extensions: ${err && err.message ? err.message : String(err)}`);
    console.error("[db:push] the connecting role needs CREATE privilege (or a superadmin must pre-create pg_trgm/pgcrypto).");
    process.exit(1);
  } finally {
    await client.end().catch(() => {});
  }

  // Does the push have anything to do?
  //
  // drizzle-kit push diffs shared/schema.ts against the live database. When the
  // schema file has not changed since the last successful push, that diff is
  // empty of table and column work — but the push still DROPS every index the
  // schema file does not declare (the ~125 from migrations/*.sql and the 92
  // server/dbOptimize.ts builds at boot), and restoreDroppedIndexes then
  // rebuilds all of them. Measured on a 477k-row / 599MB security_logs: a
  // no-op upgrade dropped and rebuilt 41 indexes, 9 of them on security_logs,
  // and the trigram index alone took 22.6s to come back. On a real estate that
  // is the whole "upgrades take forever" complaint, and every one of those
  // drops is another chance to park ingest behind a long-running query.
  //
  // 12 of the last 200 commits on this repo touched shared/schema.ts. So the
  // overwhelmingly common upgrade pays that price for no schema change at all.
  // Fingerprint the inputs, and when they match what the last successful push
  // recorded, skip it: nothing to apply, nothing to drop, nothing to rebuild.
  //
  // EXSIEM_FORCE_DB_PUSH=1 pushes anyway — for a database someone has changed
  // out of band, which no fingerprint of OUR files can see.
  const fingerprint = pushFingerprint();
  let pushNeeded = true;
  let recorded = null;
  {
    const c = new Client({ connectionString: url });
    try {
      await c.connect();
      await ensureLedger(c);
      const r = await c.query("SELECT checksum FROM schema_migrations WHERE filename = $1", [PUSH_FINGERPRINT_KEY]);
      recorded = r.rows[0] ? r.rows[0].checksum : null;
    } catch (err) {
      console.warn(`[db:push] could not read the push ledger (${err && err.message ? err.message : String(err)}) — pushing rather than assuming`);
    } finally {
      await c.end().catch(() => {});
    }
  }
  if (process.env.EXSIEM_FORCE_DB_PUSH === "1") {
    console.log("[db:push] EXSIEM_FORCE_DB_PUSH=1 — pushing regardless of the fingerprint");
  } else if (recorded && recorded === fingerprint) {
    pushNeeded = false;
    console.log(`[db:push] ${PUSH_INPUTS.join(" and ")} are unchanged since the last successful push — skipping drizzle-kit.`);
    console.log("[db:push]   Nothing to apply, so no index is dropped and none has to be rebuilt. Set EXSIEM_FORCE_DB_PUSH=1 to push anyway.");
  }

  // Snapshot every non-constraint index before the push. drizzle-kit DROPS
  // anything shared/schema.ts does not declare — every index the SQL migrations
  // in migrations/*.sql created (the ledger then skips them as "up-to-date", so
  // they never come back) and every index server/dbOptimize.ts builds at boot.
  // Reproduced on a sandbox cluster: run 2 of db:push removed 42 migration
  // indexes, 13 of them for good (idx_alerts_unstitched, idx_agents_api_key,
  // idx_security_logs_dest_ip, …). Re-create whatever vanished, verbatim.
  // Taken even when the push is skipped: it is one catalog query, and it keeps
  // the restore honest if the skip decision is ever wrong.
  // Debt first: an index an earlier run dropped and could not rebuild is no
  // longer in any snapshot, so only the persisted record can bring it back.
  const unpaid = await reconcileIndexDebt(url);
  if (unpaid.length > 0) {
    console.error(`[db:push] FAILED: ${unpaid.length} owed index(es) still could not be rebuilt: ${unpaid.map((f) => `${f.name} (${f.error})`).join("; ")}`);
    console.error("[db:push] Nothing further was applied. Re-run when the estate is quieter, or raise MIGRATION_LOCK_TIMEOUT.");
    process.exit(1);
  }

  const before = await snapshotIndexes(url);
  if (pushNeeded && before === null) {
    console.error("[db:push] REFUSING TO PUSH: the index catalogue could not be read, so there is no record of what the push would drop.");
    console.error("[db:push] Pushing anyway would remove every index shared/schema.ts does not declare with nothing to restore them from. Re-run when the database is reachable and not locked.");
    process.exit(1);
  }

  if (pushNeeded) {

    // Hand off to drizzle-kit. Forward extra args (e.g. --force) verbatim.
    const args = ["drizzle-kit", "push", ...process.argv.slice(2)];
    // --verbose makes drizzle-kit print every statement BEFORE it executes them,
    // so the log carries the record of what a push did — or was about to do when
    // it stopped — instead of the operator reconstructing it from the error.
    // tools/schema-push-plan.ts prints the same list without running anything.
    if (!args.includes("--verbose")) args.push("--verbose");

    // STDIO MODE DECIDES WHETHER A HUMAN CAN ANSWER THE PROMPT AT ALL.
    //
    // Capturing stdout is what makes the abort detection below possible, because
    // drizzle-kit signals that abort only in its text and still exits 0. But
    // drizzle-kit's prompt renderer requires BOTH streams to be terminals:
    //
    //   if (!process.stdin.isTTY || !process.stdout.isTTY)   // bin.cjs render10
    //
    // so piping stdout made `process.stdout.isTTY` false IN THE CHILD on every
    // run — including an operator sitting at a terminal. The prompt could
    // therefore never be answered by anyone, and the abort message below told
    // them to "re-run this command in an interactive terminal" to do the one
    // thing this function had made impossible. Reported from a live install:
    // three attempts, all by hand, all refused for want of a TTY that was there.
    //
    // So: inherit stdin and stdout when there IS a terminal, and let the human
    // answer. stderr is captured in BOTH modes — the prompt checks only stdin
    // and stdout (bin.cjs render10), and stderr is where drizzle-kit prints the
    // database error it swallows (DRIZZLE_DB_ERROR_RE). The capture is written
    // through after the run, so nothing is hidden from the operator, only read.
    // An interactive run used to be the one mode in which that error could not
    // be seen at all: it reached the terminal, the wrapper scanned nothing, and
    // the push was recorded as applied.
    const interactive = Boolean(process.stdin.isTTY && process.stdout.isTTY);
    // drizzle-kit's own DROP/ALTER are the statements that can park ingest, so
    // the child gets the bounded URL, not the raw one. node-postgres (which
    // drizzle-kit runs on) does not read PGOPTIONS, but it does honour
    // `options=` in the connection string — verified against this server:
    // `SHOW lock_timeout` reports the value we pass.
    // A bounded lock means the push can LOSE a race it would previously have
    // won by making ingest wait. Losing is the right outcome for one attempt,
    // not for the upgrade — install.sh only warns on a failed db:migrate and
    // restarts the service on the old schema anyway, so giving up after one
    // unlucky moment would be trading a stall for schema drift. push diffs the
    // live database on every run, so retrying is idempotent: try again, a
    // little later, and only then report failure.
    const ATTEMPTS = Math.max(1, Number(process.env.MIGRATION_LOCK_RETRIES ?? 3));
    let res;
    for (let attempt = 1; attempt <= ATTEMPTS; attempt++) {
      res = spawnSync("npx", args, {
        stdio: interactive ? ["inherit", "inherit", "pipe"] : ["inherit", "pipe", "pipe"],
        encoding: "utf8",
        env: { ...process.env, DATABASE_URL: urlWithLockTimeout(url) },
      });
      // drizzle-kit EXITS 0 ON A LOCK TIMEOUT. Observed here against a live
      // table: the cancellation landed during "Pulling schema from database",
      // it printed `error: canceling statement due to lock timeout`, applied
      // nothing, and returned 0. The exit code cannot be trusted — the same
      // lesson the TTY-abort check below already encodes — so the OUTPUT is
      // what decides. Without this the fingerprint recorded below would mark an
      // unapplied push as done and every later upgrade would skip the repair.
      const out = `${res.stdout ?? ""}${res.stderr ?? ""}`;
      const lockLost = res.status !== 0 || /canceling statement due to lock timeout|lock_timeout/i.test(out);
      if (!lockLost || attempt === ATTEMPTS) break;
      const waitMs = attempt * 5000;
      console.warn(`[db:push] attempt ${attempt}/${ATTEMPTS} could not get a lock within ${LOCK_TIMEOUT} — something long-running is holding a table. Ingest was NOT made to wait for it. Retrying in ${waitMs / 1000}s.`);
      await new Promise((r) => setTimeout(r, waitMs));
    }
    if (res.stdout) process.stdout.write(res.stdout);
    if (res.stderr) process.stderr.write(res.stderr);
    if (res.error) {
      console.error(`[db:push] failed to launch drizzle-kit: ${res.error.message}`);
      process.exit(1);
    }
    // Whatever the push finished, the indexes it dropped come back FIRST. Its
    // DROP INDEX statements run early in drizzle-kit's statement order — before
    // every ALTER and CREATE — so a push that errors, loses a lock or crashes
    // partway through has already removed them, and the snapshot that knows
    // which ones dies with this process. Every exit below comes after this; a
    // failed push must not also cost the estate its indexes.
    const restoreResult = await restoreDroppedIndexes(url, before);

    const finalOut = `${res.stdout ?? ""}${res.stderr ?? ""}`;
    if (/canceling statement due to lock timeout/i.test(finalOut)) {
      console.error(`[db:push] ABORTED: the schema push could not get its locks within ${LOCK_TIMEOUT}, ${ATTEMPTS} attempt(s) running — and it still exited ${res.status}, which is why this is decided on its output, not its exit code.`);
      console.error("[db:push] Ingest was never blocked. Statements before the one that lost its lock are in place, it and everything after it are NOT, and the indexes the push dropped were restored above. The push fingerprint is not recorded, so the next run pushes again. Re-run when the estate is quieter, or raise MIGRATION_LOCK_TIMEOUT (e.g. 30s) accepting that ingest waits that long per statement.");
      process.exit(1);
    }
    if (res.status !== 0) {
      process.exit(res.status == null ? 1 : res.status);
    }

    // drizzle-kit ABORTS — and still exits 0 — when a destructive change needs
    // interactive confirmation but no TTY is attached (Docker, CI, `npm run`
    // with piped output). It prints "Do you want to truncate <table>?", throws
    // "Interactive prompts require a TTY terminal", and returns 0 having applied
    // NOTHING. The sentinel probe below cannot catch this on an UPGRADE: the
    // tables already exist, so it passes while the new COLUMNS are silently
    // missing, `npm run db:push` reports success, and the app then dies at
    // runtime with `column "..." does not exist`. Only a FRESH database is safe
    // (no rows → no destructive prompt), which is why fresh installs look fine
    // and upgrades silently drift. Detect the signature in the captured output
    // and fail loudly instead of trusting the exit code.
    const drizzleOut = `${res.stdout ?? ""}${res.stderr ?? ""}`;
    if (/Interactive prompts require a TTY|prompts require a TTY terminal/i.test(drizzleOut)) {
      console.error("[db:push] ABORTED: drizzle-kit needed interactive confirmation for a destructive schema change, but no TTY was attached — so it applied NOTHING (it still exited 0; that exit code cannot be trusted).");
      console.error("[db:push] Your schema has NOT been updated. Run it again from a terminal — NOT piped, and not through a wrapper that redirects output — and answer the prompt:");
      console.error("[db:push]   cd <install dir> && npm run db:migrate");
      console.error("[db:push] A destructive proposal on a column the SERVER creates at boot is a bug, not a decision for you: answering 'no' is safe and keeps your data. Report the column named above.");
      process.exit(1);
    }
    // The error drizzle-kit swallows: printed, every later statement skipped,
    // exit 0. Judged on stderr in both modes (see the stdio note above).
    if (DRIZZLE_DB_ERROR_RE.test(drizzleOut)) {
      console.error("[db:push] FAILED: drizzle-kit hit a database error (printed above) and still exited 0. It runs its statements in order and stops at the first failure: what came before it is in place, the failing statement and everything after it are NOT.");
      console.error("[db:push] The push fingerprint is NOT recorded, so the next run pushes again, and the indexes this push dropped were restored above. Fix the cause the error names, then re-run:");
      console.error("[db:push]   cd <install dir> && npm run db:migrate");
      if (/cannot drop constraint \S+_pk\b/i.test(drizzleOut)) {
        console.error("[db:push] A DROP CONSTRAINT on a primary key that a foreign key depends on means drizzle-kit read a composite key back in a different column order than shared/schema.ts declares — see tools/lib/drizzle-kit-readback.cjs and tests/composite-keys-survive-a-repeat-push.test.ts.");
      }
      if (/cannot drop sequence/i.test(drizzleOut)) {
        console.error("[db:push] A DROP SEQUENCE that a column default depends on means drizzle-kit listed a sequence a boot-created table's SERIAL column owns — tools/lib/drizzle-kit-readback.cjs leaves those out; if this drizzle-kit changed the statement it rewrites, tests/composite-keys-survive-a-repeat-push.test.ts says so.");
      }
      console.error("[db:push] To see what a push would run before paying for its index rebuild: npx tsx tools/schema-push-plan.ts");
      process.exit(1);
    }
    if (interactive) {
      // stdout went straight to the terminal; stderr was captured, written
      // through, and scanned — either signature above would have failed here.
      console.log("[db:push] ran interactively — drizzle-kit's own output above is the record of what was applied; its stderr was scanned and carried no error.");
    }

    // Only NOW — a push that applied but whose indexes did not come back must
    // not be recorded as done, or the next upgrade skips the repair (OPS-02:
    // this comment used to promise that while the code recorded it anyway).
    if (restoreResult.failed.length > 0) {
      console.error(`[db:push] FAILED: ${restoreResult.failed.length} index(es) the push dropped could not be rebuilt: ${restoreResult.failed.map((f) => f.name).join(", ")}.`);
      console.error("[db:push] The push fingerprint is NOT recorded and the owed indexes are kept in schema_index_debt; the next run repairs them before anything else. Re-run when the estate is quieter.");
      process.exit(1);
    }
    const rec = new Client({ connectionString: url });
    try {
      await rec.connect();
      await ensureLedger(rec);
      await rec.query(
        `INSERT INTO schema_migrations (filename, checksum, applied_at) VALUES ($1, $2, NOW())
         ON CONFLICT (filename) DO UPDATE SET checksum = EXCLUDED.checksum, applied_at = NOW()`,
        [PUSH_FINGERPRINT_KEY, fingerprint],
      );
    } catch (err) {
      console.warn(`[db:push] could not record the push fingerprint (${err && err.message ? err.message : String(err)}) — the next upgrade will push again, which is safe, just slower`);
    } finally {
      await rec.end().catch(() => {});
    }
  }


  // drizzle-kit push can CRASH and still exit 0 (observed: its interactive
  // rename-conflict prompt throws "Interactive prompts require a TTY" in
  // non-TTY environments — Docker, CI — and the process exits 0 having pushed
  // NOTHING). Exit codes alone therefore cannot be trusted; verify the schema
  // actually landed by probing sentinel tables before declaring success.
  // network_flows is a sentinel because it shipped missing once: it was defined
  // inline in the collector module instead of shared/schema.ts, clean installs
  // lacked the relation, and every /api/netflow endpoint 500'd (B50-UI-001).
  const SENTINELS = ["users", "tenants", "security_logs", "alerts", "offenses", "network_flows"];
  const verify = new Client({ connectionString: url });
  try {
    await verify.connect();
    for (const t of SENTINELS) {
      const r = await verify.query("SELECT to_regclass($1) AS reg", [`public.${t}`]);
      if (!r.rows[0] || r.rows[0].reg == null) {
        console.error(`[db:push] VERIFY FAILED: expected table "${t}" does not exist after drizzle-kit push.`);
        console.error("[db:push] drizzle-kit likely hit a non-fatal-looking error (e.g. a TTY prompt in a non-interactive shell). Inspect its output above.");
        process.exit(1);
      }
    }
    console.log("[db:push] schema verified (sentinel tables present)");
  } catch (err) {
    console.error(`[db:push] schema verification failed: ${err && err.message ? err.message : String(err)}`);
    process.exit(1);
  } finally {
    await verify.end().catch(() => {});
  }

  // Schema push succeeded — now apply the supplemental SQL migrations
  // (migrations/*.sql + server/migrations/*.sql). drizzle-kit only diffs
  // shared/schema.ts; the DDL that lives in migration files never runs unless
  // this step does, which is how Docker/npm/update installs drifted from
  // fresh bare-metal installs (audit F-002). Failure fails the whole command:
  // a half-migrated database must not report success to automation.
  const mig = spawnSync(process.execPath, [require("node:path").join(__dirname, "apply-sql-migrations.cjs")], {
    stdio: "inherit",
    env: process.env,
  });
  if (mig.error) {
    console.error(`[db:push] failed to launch apply-sql-migrations: ${mig.error.message}`);
    process.exit(1);
  }
  process.exit(mig.status == null ? 1 : mig.status);
}

if (require.main === module) {
  main().catch((err) => {
    console.error(`[db:push] unexpected error: ${err && err.stack ? err.stack : String(err)}`);
    process.exit(1);
  });
}

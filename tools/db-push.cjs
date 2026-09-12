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
 *
 * Usage: `node tools/db-push.cjs [--force]` (wired to `npm run db:push`).
 */
const { spawnSync } = require("node:child_process");

/** Non-constraint indexes in `public`, name → CREATE INDEX definition. */
async function snapshotIndexes(url) {
  const { Client } = require("pg");
  const client = new Client({ connectionString: url });
  const out = new Map();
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
    console.warn(`[db:push] could not snapshot indexes (${err && err.message ? err.message : String(err)}) — dropped indexes will not be restored`);
  } finally {
    await client.end().catch(() => {});
  }
  return out;
}

/** Re-create every snapshotted index that the push removed. Exported for the gate test. */
async function restoreDroppedIndexes(url, before) {
  if (!before || before.size === 0) return 0;
  const after = await snapshotIndexes(url);
  const missing = [...before.entries()].filter(([name]) => !after.has(name));
  if (missing.length === 0) return 0;
  const { Client } = require("pg");
  const client = new Client({ connectionString: url });
  let restored = 0;
  try {
    await client.connect();
    for (const [name, def] of missing) {
      // CONCURRENTLY: a plain CREATE INDEX holds a SHARE lock on the table for the
      // whole build — on security_logs that is every trigram/tsvector GIN over the
      // full table, blocking ingest writes for the duration of an upgrade run
      // against a live service. pg's Client runs each query in its own implicit
      // transaction, which is what CONCURRENTLY requires.
      const stmt = def.replace(/^CREATE (UNIQUE )?INDEX /i, (m, u) => `CREATE ${u || ""}INDEX CONCURRENTLY IF NOT EXISTS `);
      try {
        await client.query(stmt);
        restored++;
        console.log(`[db:push] restored index dropped by push: ${name}`);
      } catch (err) {
        console.warn(`[db:push] could not restore index ${name}: ${err && err.message ? err.message : String(err)}`);
      }
    }
  } finally {
    await client.end().catch(() => {});
  }
  if (restored) console.log(`[db:push] ${restored} index(es) re-created (drizzle-kit push drops every index shared/schema.ts does not declare)`);
  return restored;
}
module.exports = { snapshotIndexes, restoreDroppedIndexes };

async function main() {
  const url = process.env.DATABASE_URL;
  if (!url) {
    console.error("[db:push] DATABASE_URL is not set — cannot bootstrap extensions or push schema.");
    process.exit(1);
  }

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

  // Snapshot every non-constraint index before the push. `drizzle-kit push`
  // diffs the live catalogue against shared/schema.ts and DROPS anything the
  // schema file does not declare — which is every index the SQL migrations in
  // migrations/*.sql created (the ledger then skips them as "up-to-date", so
  // they never come back) and every index server/dbOptimize.ts builds at boot
  // (rebuilt only after a multi-hour CONCURRENTLY pass on a large table).
  // Reproduced on a sandbox cluster: run 2 of db:push removed 42 migration
  // indexes, 13 of them for good (idx_alerts_unstitched, idx_agents_api_key,
  // idx_security_logs_dest_ip, …). Re-create whatever vanished, verbatim.
  const before = await snapshotIndexes(url);

  // Hand off to drizzle-kit. Forward extra args (e.g. --force) verbatim.
  const args = ["drizzle-kit", "push", ...process.argv.slice(2)];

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
  // So: inherit when there IS a terminal, and let the human answer. The
  // detection is not lost — it is unnecessary in that mode, because the abort
  // it detects happens only when no TTY is attached.
  const interactive = Boolean(process.stdin.isTTY && process.stdout.isTTY);
  const res = spawnSync("npx", args, {
    stdio: interactive ? "inherit" : ["inherit", "pipe", "pipe"],
    encoding: "utf8",
    env: process.env,
  });
  if (res.stdout) process.stdout.write(res.stdout);
  if (res.stderr) process.stderr.write(res.stderr);
  if (res.error) {
    console.error(`[db:push] failed to launch drizzle-kit: ${res.error.message}`);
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
  if (interactive) {
    // Output went straight to the terminal, so there is nothing to scan. Say
    // that rather than implying the absence of a detected abort is a pass.
    console.log("[db:push] ran interactively — drizzle-kit's own output above is the record of what was applied.");
  }

  await restoreDroppedIndexes(url, before);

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

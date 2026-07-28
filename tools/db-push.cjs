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

  // Hand off to drizzle-kit. Forward extra args (e.g. --force) verbatim.
  const args = ["drizzle-kit", "push", ...process.argv.slice(2)];
  const res = spawnSync("npx", args, { stdio: "inherit", env: process.env });
  if (res.error) {
    console.error(`[db:push] failed to launch drizzle-kit: ${res.error.message}`);
    process.exit(1);
  }
  if (res.status !== 0) {
    process.exit(res.status == null ? 1 : res.status);
  }

  // drizzle-kit push can CRASH and still exit 0 (observed: its interactive
  // rename-conflict prompt throws "Interactive prompts require a TTY" in
  // non-TTY environments — Docker, CI — and the process exits 0 having pushed
  // NOTHING). Exit codes alone therefore cannot be trusted; verify the schema
  // actually landed by probing sentinel tables before declaring success.
  const SENTINELS = ["users", "tenants", "security_logs", "alerts", "offenses"];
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

main().catch((err) => {
  console.error(`[db:push] unexpected error: ${err && err.stack ? err.stack : String(err)}`);
  process.exit(1);
});

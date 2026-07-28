#!/usr/bin/env node
/**
 * Supplemental SQL migration applier (audit F-002).
 *
 * `drizzle-kit push` diffs `shared/schema.ts` only — it never executes the SQL
 * files under migrations/ and server/migrations/. Until this tool existed, that
 * DDL (performance indexes, operational tables) ran ONLY on the fresh
 * bare-metal install.sh path: `npm run db:migrate`, the Docker path, and the
 * install.sh update helper all silently skipped it, so deployment modes
 * drifted apart (19 migration-only indexes existed on some installs and not
 * others).
 *
 * This tool makes supplemental SQL a first-class, idempotent step on EVERY
 * path (it is chained from tools/db-push.cjs, which `db:push`/`db:migrate`
 * and the Docker migrate service all call):
 *  - applies migrations/*.sql and server/migrations/*.sql in filename order,
 *    skipping 0000_* (drizzle's baseline dump — push already created the
 *    schema; the baseline lacks IF NOT EXISTS and would only error);
 *  - records each applied file in a `schema_migrations` ledger
 *    (filename, sha256 checksum, applied_at) and skips files whose recorded
 *    checksum is unchanged — re-runs are cheap and safe;
 *  - a file containing CREATE INDEX CONCURRENTLY cannot run inside a
 *    transaction block, so those files are split into statements and executed
 *    one at a time (autocommit); everything else runs as one implicitly
 *    transactional multi-statement query (all-or-nothing);
 *  - exits non-zero on the first failure so automation can trust it.
 *
 * Usage: `node tools/apply-sql-migrations.cjs` (DATABASE_URL required).
 */
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const ROOT = path.resolve(__dirname, "..");
const MIGRATION_DIRS = [path.join(ROOT, "migrations"), path.join(ROOT, "server", "migrations")];

function sha256(text) {
  return crypto.createHash("sha256").update(text).digest("hex");
}

// Statement splitter for CONCURRENTLY files only. Those files are flat DDL
// (no dollar-quoted bodies — the one $$ file, 0002, has no CONCURRENTLY, and
// this is asserted below so a future file can't silently break the split).
function splitStatements(sqlText) {
  return sqlText
    .split(/;\s*(?:\r?\n|$)/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && !/^(--.*\r?\n?)+$/.test(s));
}

async function main() {
  const url = process.env.DATABASE_URL;
  if (!url) {
    console.error("[sql-migrations] DATABASE_URL is not set — cannot apply supplemental migrations.");
    process.exit(1);
  }

  let Client;
  try {
    ({ Client } = require("pg"));
  } catch {
    console.error("[sql-migrations] the 'pg' package is unavailable — run `npm install` first.");
    process.exit(1);
  }

  const files = [];
  for (const dir of MIGRATION_DIRS) {
    if (!fs.existsSync(dir)) continue;
    for (const name of fs.readdirSync(dir).sort()) {
      if (!name.endsWith(".sql")) continue;
      if (/^0000_/.test(name)) continue; // drizzle baseline — push already created the schema
      files.push({ dir, name, full: path.join(dir, name) });
    }
  }
  if (files.length === 0) {
    console.log("[sql-migrations] no supplemental migration files found — nothing to do.");
    return;
  }

  const client = new Client({ connectionString: url });
  await client.connect();
  let failed = false;
  try {
    await client.query(`CREATE TABLE IF NOT EXISTS schema_migrations (
      filename TEXT PRIMARY KEY,
      checksum TEXT NOT NULL,
      applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`);

    const ledger = new Map();
    for (const row of (await client.query("SELECT filename, checksum FROM schema_migrations")).rows) {
      ledger.set(row.filename, row.checksum);
    }

    for (const f of files) {
      // Ledger key includes the parent dir: migrations/ and server/migrations/
      // use overlapping 000N_ prefixes for different files.
      const key = `${path.basename(f.dir) === "migrations" && f.dir.includes("server") ? "server/migrations" : path.relative(ROOT, f.dir)}/${f.name}`;
      const text = fs.readFileSync(f.full, "utf8");
      const sum = sha256(text);
      if (ledger.get(key) === sum) {
        console.log(`[sql-migrations] up-to-date: ${key}`);
        continue;
      }

      const concurrent = /\bCONCURRENTLY\b/i.test(text);
      if (concurrent && text.includes("$$")) {
        console.error(`[sql-migrations] ${key} mixes CONCURRENTLY with dollar-quoted bodies — the statement splitter cannot handle this safely. Refactor the file.`);
        failed = true;
        break;
      }

      try {
        if (concurrent) {
          // CREATE INDEX CONCURRENTLY refuses to run inside a transaction
          // block, and a multi-statement simple query IS one. Run statement
          // by statement (each file is idempotent IF NOT EXISTS DDL, so a
          // mid-file failure heals on re-run).
          for (const stmt of splitStatements(text)) {
            await client.query(stmt);
          }
        } else {
          // Single multi-statement query = implicit transaction: the whole
          // file applies or none of it does.
          await client.query(text);
        }
        await client.query(
          `INSERT INTO schema_migrations (filename, checksum, applied_at) VALUES ($1, $2, NOW())
           ON CONFLICT (filename) DO UPDATE SET checksum = EXCLUDED.checksum, applied_at = NOW()`,
          [key, sum],
        );
        console.log(`[sql-migrations] applied: ${key}`);
      } catch (err) {
        console.error(`[sql-migrations] FAILED: ${key}: ${err && err.message ? err.message : String(err)}`);
        failed = true;
        break;
      }
    }
  } finally {
    await client.end().catch(() => {});
  }
  if (failed) process.exit(1);
}

main().catch((err) => {
  console.error(`[sql-migrations] unexpected error: ${err && err.stack ? err.stack : String(err)}`);
  process.exit(1);
});

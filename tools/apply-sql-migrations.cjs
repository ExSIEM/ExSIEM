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
 *  - a CREATE INDEX CONCURRENTLY that FAILS leaves the index behind, marked
 *    invalid, and `IF NOT EXISTS` then skips it forever — so each such
 *    statement drops an existing invalid index of that name first, and the
 *    index is checked for validity after it is built. See sweepInvalidIndex;
 *  - exits non-zero on the first failure so automation can trust it.
 *
 * Usage: `node tools/apply-sql-migrations.cjs` (DATABASE_URL required).
 */
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const ROOT = path.resolve(__dirname, "..");
const MIGRATION_DIRS = [path.join(ROOT, "migrations"), path.join(ROOT, "server", "migrations")];

/**
 * Indexes the server retires on purpose.
 *
 * server/dbOptimize.ts drops a list of indexes at every start
 * (DROP_HEAVY_INDEXES): duplicates, strict prefixes of another index, ones no
 * query can use — each measured as write cost on security_logs for no read
 * benefit. Several of them are created by migrations/*.sql. This file knew
 * nothing of that list, so on every update it found them "missing", re-applied
 * the migration and BUILT them again over the whole table — nine on
 * security_logs — and the start that followed dropped them again. On an
 * install with months of logs that is most of an hour, every update, for
 * indexes that exist for a few seconds.
 *
 * The list is read from dbOptimize.ts itself (as tools/pg-index-audit.mjs and
 * the index gates already do), so there is one list and it is the one the
 * server runs. A retired index is not counted as missing and is not built.
 * If the file cannot be read the set is empty and nothing is skipped.
 */
function retiredIndexes(root = ROOT) {
  const out = new Set();
  try {
    const src = fs.readFileSync(path.join(root, "server", "dbOptimize.ts"), "utf8");
    const block = /const DROP_HEAVY_INDEXES = \[([\s\S]*?)\n\];/.exec(src);
    if (block) {
      for (const m of block[1].matchAll(/^\s*`DROP INDEX CONCURRENTLY IF EXISTS ([A-Za-z0-9_]+)`/gm)) out.add(m[1]);
    }
  } catch { /* no source tree beside this tool: nothing is treated as retired */ }
  return out;
}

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
    .filter((s) => stripLeadingSqlComments(s).length > 0);
}

/**
 * Remove whitespace, `-- line` comments and `/* block *\/` comments that PRECEDE
 * a statement (OPS-01). The splitter keeps a file's header comment glued to the
 * first statement after it, so a `CREATE INDEX CONCURRENTLY` that followed a
 * comment was not recognised by concurrentIndexName below — neither swept when
 * a previous build had left it INVALID nor checked for validity afterwards, and
 * the file was then recorded as applied. 49 of the 86 shipped CONCURRENTLY
 * statements were in that position. Nested block comments are honoured the way
 * PostgreSQL honours them.
 */
function stripLeadingSqlComments(stmt) {
  let i = 0;
  const n = stmt.length;
  for (;;) {
    while (i < n && /\s/.test(stmt[i])) i++;
    if (stmt.startsWith("--", i)) {
      const nl = stmt.indexOf("\n", i);
      i = nl === -1 ? n : nl + 1;
      continue;
    }
    if (stmt.startsWith("/*", i)) {
      let depth = 1;
      let j = i + 2;
      while (j < n && depth > 0) {
        if (stmt.startsWith("/*", j)) { depth++; j += 2; }
        else if (stmt.startsWith("*/", j)) { depth--; j += 2; }
        else j++;
      }
      if (depth > 0) return ""; // unterminated comment: nothing executable
      i = j;
      continue;
    }
    return stmt.slice(i);
  }
}

/**
 * The name a `CREATE INDEX [UNIQUE] CONCURRENTLY [IF NOT EXISTS] <name>`
 * statement builds, or null for anything else. Leading comments are skipped.
 */
function concurrentIndexName(stmt) {
  const m = /^CREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\s+(?:IF\s+NOT\s+EXISTS\s+)?("?[A-Za-z_][\w$]*"?)/i.exec(stripLeadingSqlComments(stmt));
  return m ? m[1].replace(/"/g, "") : null;
}

/**
 * Every index a file's CONCURRENTLY statements own. A statement that mentions
 * CREATE … INDEX CONCURRENTLY but whose name cannot be read is reported so the
 * caller can refuse it rather than skip its repair/validity checks.
 */
function concurrentIndexesOf(sqlText) {
  const names = [];
  const unrecognised = [];
  for (const stmt of splitStatements(sqlText)) {
    const name = concurrentIndexName(stmt);
    if (name) names.push(name);
    else if (/\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\b/i.test(stripLeadingSqlComments(stmt))) unrecognised.push(stmt.slice(0, 120));
  }
  return { names, unrecognised };
}

/**
 * Indexes the file owns that are missing or INVALID right now. Used on the
 * ledger "up-to-date" path too: the ledger records that a file once applied,
 * not that its indexes are still there and usable (OPS-01).
 */
async function unhealthyOwnedIndexes(client, names) {
  if (names.length === 0) return [];
  const res = await client.query(
    `SELECT c.relname, i.indisvalid
       FROM pg_class c
       JOIN pg_index i ON i.indexrelid = c.oid
       JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE c.relname = ANY($1::text[]) AND n.nspname = ANY (current_schemas(false))`,
    [names],
  );
  const valid = new Set(res.rows.filter((r) => r.indisvalid).map((r) => r.relname));
  return names.filter((n) => !valid.has(n));
}

/**
 * Clear an invalid leftover before rebuilding, or refuse if a build is live.
 *
 * A CREATE INDEX CONCURRENTLY that fails — a cancelled deploy, a lock timeout,
 * a duplicate key on a unique index, the disk filling — does not roll back. It
 * leaves the index in place with pg_index.indisvalid = false. Verified against
 * PostgreSQL 16: after a failed build the index exists with indisvalid = false,
 * and re-running the IDENTICAL `CREATE INDEX CONCURRENTLY IF NOT EXISTS`
 * answers `relation already exists, skipping` and leaves it invalid. So the
 * "a mid-file failure heals on re-run" property this tool relies on is exactly
 * false for the statements that need it most: the migration reports success on
 * every subsequent run while the planner ignores the index and the query it was
 * built for goes back to a sequential scan. Nothing surfaces it.
 *
 * indisvalid = false is ALSO how an in-progress build looks, so this never
 * drops an index another session is still building: it checks pg_locks first
 * and fails loudly instead of racing it.
 */
async function sweepInvalidIndex(client, name) {
  const res = await client.query(
    `SELECT c.oid, i.indisvalid
       FROM pg_class c
       JOIN pg_index i ON i.indexrelid = c.oid
       JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE c.relname = $1 AND n.nspname = ANY (current_schemas(false))`,
    [name],
  );
  const row = res.rows[0];
  if (!row || row.indisvalid) return;

  const held = await client.query(
    `SELECT 1 FROM pg_locks WHERE relation = $1 AND pid <> pg_backend_pid() LIMIT 1`,
    [row.oid],
  );
  if (held.rowCount > 0) {
    throw new Error(
      `index ${name} is invalid but another session holds a lock on it — a CREATE INDEX CONCURRENTLY is probably still running. ` +
      `Refusing to drop it. Wait for that build to finish, then re-run.`,
    );
  }

  console.warn(
    `[sql-migrations] ${name} exists but is INVALID — a previous CREATE INDEX CONCURRENTLY did not finish. ` +
    `Dropping it so it can be rebuilt (IF NOT EXISTS would otherwise skip it forever).`,
  );
  await client.query(`DROP INDEX CONCURRENTLY IF EXISTS "${name}"`);
}

/** Did the index actually come out usable? An invalid one is worse than none. */
async function assertIndexValid(client, name) {
  const res = await client.query(
    `SELECT i.indisvalid
       FROM pg_class c
       JOIN pg_index i ON i.indexrelid = c.oid
       JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE c.relname = $1 AND n.nspname = ANY (current_schemas(false))`,
    [name],
  );
  const row = res.rows[0];
  if (row && row.indisvalid === false) {
    throw new Error(
      `index ${name} was built but is INVALID — the planner will not use it. ` +
      `This file is NOT being recorded as applied; fix the cause and re-run.`,
    );
  }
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
  // Ingest keeps running through an upgrade. Postgres queues lock requests in
  // order and does not let a later one jump an incompatible one already
  // waiting, so a DDL statement that parks behind a long-running SELECT puts
  // every INSERT on that table behind ITSELF. Measured: a one-row INSERT into
  // security_logs stalled 22.5s behind a DROP INDEX waiting on a 20s read, and
  // the stall lasts as long as the reader does. Bounded, the same test released
  // the INSERT in 4.0s and the DDL failed cleanly — which is the right loser.
  // Each file is idempotent IF NOT EXISTS DDL, so a timed-out statement simply
  // re-runs on the next pass instead of being recorded as applied.
  await client.query(`SET lock_timeout = '${(process.env.MIGRATION_LOCK_TIMEOUT || "3s").replace(/'/g, "")}'`);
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

    const retired = retiredIndexes();
    for (const f of files) {
      // Ledger key includes the parent dir: migrations/ and server/migrations/
      // use overlapping 000N_ prefixes for different files.
      const key = `${path.basename(f.dir) === "migrations" && f.dir.includes("server") ? "server/migrations" : path.relative(ROOT, f.dir)}/${f.name}`;
      const text = fs.readFileSync(f.full, "utf8");
      const sum = sha256(text);
      const concurrent = /\bCONCURRENTLY\b/i.test(text);
      if (concurrent && text.includes("$$")) {
        console.error(`[sql-migrations] ${key} mixes CONCURRENTLY with dollar-quoted bodies — the statement splitter cannot handle this safely. Refactor the file.`);
        failed = true;
        break;
      }
      const owned = concurrent ? concurrentIndexesOf(text) : { names: [], unrecognised: [] };
      if (owned.unrecognised.length > 0) {
        console.error(`[sql-migrations] ${key} has CREATE INDEX CONCURRENTLY statement(s) whose index name cannot be read, so their invalid-index repair and validity check would be skipped: ${owned.unrecognised.join(" | ")}`);
        failed = true;
        break;
      }
      if (ledger.get(key) === sum) {
        // The ledger says the file applied once. Its indexes may have been
        // dropped or left INVALID since (a failed rebuild, a DBA, a push) —
        // check them independently of the ledger and re-apply when not.
        const unhealthy = await unhealthyOwnedIndexes(client, owned.names.filter((n) => !retired.has(n)));
        if (unhealthy.length === 0) {
          console.log(`[sql-migrations] up-to-date: ${key}`);
          continue;
        }
        console.warn(`[sql-migrations] ${key} is recorded as applied but owns missing/INVALID index(es): ${unhealthy.join(", ")} — re-applying.`);
      }

      // A bounded lock_timeout means a statement can lose its race with a
      // long-running query. That is the right loser — ingest keeps running —
      // but not a reason to fail the upgrade: every file here is idempotent
      // IF NOT EXISTS DDL and the ledger records only success, so the same
      // file simply applies again. Retry before giving up.
      const ATTEMPTS = Math.max(1, Number(process.env.MIGRATION_LOCK_RETRIES ?? 3));
      let attempt = 0;
      while (true) {
      attempt++;
      try {
        if (concurrent) {
          // CREATE INDEX CONCURRENTLY refuses to run inside a transaction
          // block, and a multi-statement simple query IS one. Run statement
          // by statement (each file is idempotent IF NOT EXISTS DDL, so a
          // mid-file failure heals on re-run).
          for (const stmt of splitStatements(text)) {
            const idx = concurrentIndexName(stmt);
            if (idx && retired.has(idx)) {
              console.log(`[sql-migrations]   not built: ${idx} — the server retires it at start (server/dbOptimize.ts)`);
              continue;
            }
            // Clear an invalid leftover FIRST — IF NOT EXISTS would skip it.
            if (idx) await sweepInvalidIndex(client, idx);
            await client.query(stmt);
            // …and refuse to record the file as applied if it came out invalid.
            if (idx) await assertIndexValid(client, idx);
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
        break;
      } catch (err) {
        const msg = err && err.message ? err.message : String(err);
        if (/lock timeout/i.test(msg) && attempt < ATTEMPTS) {
          const waitMs = attempt * 5000;
          console.warn(`[sql-migrations] ${key}: could not get a lock within ${process.env.MIGRATION_LOCK_TIMEOUT || "3s"} (attempt ${attempt}/${ATTEMPTS}) — ingest was not made to wait. Retrying in ${waitMs / 1000}s.`);
          await new Promise((r) => setTimeout(r, waitMs));
          continue;
        }
        console.error(`[sql-migrations] FAILED: ${key}: ${msg}`);
        if (/lock timeout/i.test(msg)) {
          console.error(`[sql-migrations]   ${ATTEMPTS} attempts, all blocked by something long-running. Nothing was applied from this file and ingest was never blocked. Re-run when quieter, or raise MIGRATION_LOCK_TIMEOUT.`);
        }
        failed = true;
        break;
      }
      }
      if (failed) break;
    }
  } finally {
    await client.end().catch(() => {});
  }
  if (failed) process.exit(1);
}

// Exported so a gate can exercise the real invalid-index sweep rather than a
// copy of it. db-push.cjs spawns this file as a script, so require.main is only
// this module on the CLI path.
module.exports = { retiredIndexes, concurrentIndexName, sweepInvalidIndex, assertIndexValid, splitStatements,
  stripLeadingSqlComments, concurrentIndexesOf, unhealthyOwnedIndexes };

if (require.main === module) {
  main().catch((err) => {
    console.error(`[sql-migrations] unexpected error: ${err && err.stack ? err.stack : String(err)}`);
    process.exit(1);
  });
}

/**
 * Deployment paths must all bootstrap and migrate the database (audit F-001/F-002).
 *
 * What went wrong before:
 *  - The production Docker image carries only dist/ + production deps — no
 *    drizzle-kit, no shared/schema.ts, no migrations/ — and neither compose file
 *    had a migration step, so the documented Docker Quick Start booted the app
 *    against an EMPTY database (boot-time patches only ALTER existing tables).
 *  - `db:push`/`db:migrate` ended at `drizzle-kit push`, which never executes
 *    migrations/*.sql — so npm/update/Docker installs silently skipped every
 *    supplemental index/table and drifted from fresh bare-metal installs.
 *  - Observed while fixing: drizzle-kit push can CRASH (TTY prompt in a
 *    non-interactive shell) and still EXIT 0 — so push success cannot be
 *    trusted without verifying the schema actually landed.
 *
 * The fixed lifecycle, pinned here:
 *  - both compose files define a one-shot `migrate` service built from the
 *    builder stage, and the app waits for service_completed_successfully;
 *  - tools/db-push.cjs verifies sentinel tables exist after push and then
 *    chains tools/apply-sql-migrations.cjs (ledger table schema_migrations,
 *    0000_ baseline skipped, CONCURRENTLY files run outside a transaction,
 *    non-zero exit on failure);
 *  - install.sh runs supplemental SQL on fresh installs (dying on failure)
 *    and its update helper runs `npm run db:migrate` un-silenced.
 *
 * The full chain was executed against a real empty PostgreSQL database while
 * building this (129 tables created, 16 supplemental files applied + ledgered,
 * idempotent re-run all "up-to-date") — these source invariants keep the wiring
 * from regressing.
 *
 * Run: npx tsx tests/deploy-migration-lifecycle.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, "..");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("docker-compose.yml: one-shot migrate service gates the app");
for (const file of ["docker-compose.yml", "deploy/docker-compose.yml"]) {
  const y = readFileSync(join(root, file), "utf8");
  ok(/^\s{2}migrate:\s*$/m.test(y), `${file}: defines a migrate service`);
  ok(/migrate:[\s\S]*?target:\s*builder/.test(y), `${file}: migrate builds the builder stage (has drizzle-kit + schema + migrations)`);
  ok(/migrate:[\s\S]*?command:\s*\["node",\s*"tools\/db-push\.cjs",\s*"--force"\]/.test(y),
    `${file}: migrate runs tools/db-push.cjs --force (unattended, no TTY)`);
  ok(/migrate:[\s\S]*?condition:\s*service_healthy/.test(y), `${file}: migrate waits for healthy postgres`);
  ok(/exsiem[\s\S]*?migrate:\s*\n\s*condition:\s*service_completed_successfully/.test(y),
    `${file}: app waits for migrate to complete successfully`);
}

console.log("tools/db-push.cjs: verified push + chained supplemental migrations");
const dbPush = readFileSync(join(root, "tools/db-push.cjs"), "utf8");
ok(/to_regclass/.test(dbPush) && /SENTINELS/.test(dbPush),
  "db-push verifies sentinel tables actually exist after drizzle-kit push (push can crash and still exit 0)");
ok(/apply-sql-migrations\.cjs/.test(dbPush), "db-push chains apply-sql-migrations after a verified push");
ok(/process\.exit\(mig\.status == null \? 1 : mig\.status\)/.test(dbPush),
  "a supplemental-migration failure fails the whole db:push/db:migrate command");

console.log("tools/apply-sql-migrations.cjs: ledgered, idempotent, CONCURRENTLY-safe");
const applier = readFileSync(join(root, "tools/apply-sql-migrations.cjs"), "utf8");
ok(/CREATE TABLE IF NOT EXISTS schema_migrations/.test(applier), "records applied files in a schema_migrations ledger");
ok(/checksum/.test(applier) && /sha256/.test(applier), "ledger entries carry content checksums (changed file → re-applied)");
ok(/\^0000_/.test(applier), "skips drizzle's 0000_ baseline dump (push already created the schema)");
ok(/CONCURRENTLY/.test(applier) && /splitStatements/.test(applier),
  "CONCURRENTLY files run statement-by-statement outside a transaction block");
ok(/server", "migrations"/.test(applier) || /server\/migrations/.test(applier),
  "applies server/migrations/ as well as migrations/");

console.log("drizzle.config.ts: every boot-created table is excluded from push diffing (closure, both directions)");
// drizzle-kit push diffs the live DB against shared/schema.ts alone, so a table
// created outside the schema — the applier's ledger, or any server module's
// boot-time CREATE TABLE IF NOT EXISTS — looks like a table to DROP. Populated
// ones raise a data-loss prompt, which the non-TTY guard turns into a hard
// failure on EVERY unattended upgrade of a deployment that has ever booted.
// The oracle is the source: the expected set is re-derived here from the same
// files that create the tables, so a new boot-created table cannot ship
// unprotected and a stale filter entry cannot linger.
import { readdirSync, statSync } from "fs";
const drizzleConfig = readFileSync(join(root, "drizzle.config.ts"), "utf8");
const filterEntries = new Set([...drizzleConfig.matchAll(/^\s*"([a-z_]+)",?\s*$/gm)].map(m => m[1]));
const declaredPg = new Set([...readFileSync(join(root, "shared/schema.ts"), "utf8").matchAll(/pgTable\(\s*"([a-z_]+)"/g)].map(m => m[1]));
const NOISE = new Set(["above", "and", "at", "calls", "can", "is", "silently"]);
const bootCreated = new Set<string>(["schema_migrations"]); // tools/apply-sql-migrations.cjs
const interpolated: string[] = [];
function walk(dir: string): string[] {
  return readdirSync(dir).flatMap(f => {
    const p = join(dir, f);
    if (statSync(p).isDirectory()) return walk(p);
    return p.endsWith(".ts") ? [p] : [];
  });
}
for (const f of walk(join(root, "server"))) {
  if (f.endsWith("clickhouseClient.ts")) continue; // ClickHouse DDL — invisible to drizzle
  const src = readFileSync(f, "utf8");
  for (const m of src.matchAll(/CREATE TABLE IF NOT EXISTS\s+"?([a-z_]+)"?/gi)) {
    const name = m[1].toLowerCase();
    if (!NOISE.has(name) && !declaredPg.has(name)) bootCreated.add(name);
  }
  // A name this oracle cannot READ is a table it cannot protect. `CREATE TABLE
  // IF NOT EXISTS ${sql.raw(SOME_CONST)}` matches nothing above, so the table
  // stays absent from BOOT_CREATED_TABLES, drizzle-kit push proposes DROPping
  // it, and — because it has rows — the non-TTY guard turns every unattended
  // upgrade into a hard failure. That is exactly how tenant_content_seed
  // shipped unprotected: the derivation is only as good as its ability to see.
  //
  // Comments are stripped first — several modules DESCRIBE the pattern in prose
  // ("created with CREATE TABLE IF NOT EXISTS (no migration required)") and
  // matching those would report a file with nothing wrong with it.
  const code = src.replace(/^\s*(\/\/|\*).*$/gm, "");
  for (const m of code.matchAll(/CREATE TABLE IF NOT EXISTS\s+(?!"?[a-z_]+"?[\s(])(\S+)([^\n]*)/gi)) {
    // A dynamically named PARTITION OF an already-declared table is fine: the
    // parent is in shared/schema.ts, partition names are necessarily computed,
    // and drizzle-kit does not propose dropping a known table's partitions.
    if (/\bPARTITION\s+OF\b/i.test(m[2])) continue;
    interpolated.push(`${f.slice(root.length + 1)}: ${m[1].slice(0, 40)}`);
  }
}
const unprotected = [...bootCreated].filter(t => !filterEntries.has(t));
const stale = [...filterEntries].filter(t => !bootCreated.has(t));
ok(unprotected.length === 0,
  `every boot-created table outside shared/schema.ts is in tablesFilter — unprotected: ${unprotected.join(", ") || "none"} (each would be proposed for DROP on the next db:push of any deployment that has booted)`);
ok(stale.length === 0,
  `no stale tablesFilter entries — stale: ${stale.join(", ") || "none"} (a filtered table that nothing creates hides a real schema drift)`);
ok(/tablesFilter:\s*BOOT_CREATED_TABLES\.map/.test(drizzleConfig),
  "tablesFilter is derived from the single BOOT_CREATED_TABLES list (no second copy to drift)");
ok(interpolated.length === 0,
  `every boot-created table is named by a literal this check can read — interpolated: ${interpolated.join(" | ") || "none"} (a computed name is invisible here, so the table ships unprotected)`);

console.log("package.json: db scripts route through the full chain");
const pkg = readFileSync(join(root, "package.json"), "utf8");
ok(/"db:migrate":\s*"node [^"]*tools\/db-push\.cjs"/.test(pkg), "db:migrate runs the verified chain");
ok(/"db:push":\s*"node [^"]*tools\/db-push\.cjs"/.test(pkg), "db:push runs the verified chain");
// B53-INST-001: DEPLOYMENT.md tells the operator to write .env and then run
// `npm run db:push`. These scripts did not pass --env-file-if-exists, and
// db-push.cjs does not read .env itself, so the documented command failed with
// "DATABASE_URL is not set" beside a perfectly valid file.
for (const s of ["db:push", "db:migrate", "db:push:force"]) {
  ok(new RegExp(`"${s}":\\s*"node --env-file-if-exists=\\.env `).test(pkg),
    `${s} loads .env, so the documented workflow works without exporting DATABASE_URL by hand`);
}

console.log("install.sh: fresh installs fail on migration errors; updates migrate un-silenced");
const install = readFileSync(join(root, "install.sh"), "utf8");
ok(/die "\$\{_mig_failed\} migration file\(s\) failed/.test(install),
  "fresh install DIES when a supplemental migration fails (no more schema-drift-by-warning)");
ok(/npm run db:migrate/.test(install) && !/npx drizzle-kit push 2>\/dev\/null/.test(install),
  "update helper runs npm run db:migrate with visible output (raw silenced drizzle-kit push is gone)");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

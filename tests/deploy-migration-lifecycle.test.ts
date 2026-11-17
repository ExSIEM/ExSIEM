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
import { readdirSync, readFileSync } from "fs";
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
const bootCreated = new Set<string>(["schema_migrations", "schema_index_debt"]); // tools/apply-sql-migrations.cjs, tools/db-push.cjs (OPS-02 index debt)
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
// INS-15: supplemental SQL runs once, inside tools/db-push.cjs (ledger + chain
// lock), whose failure already exits the install; the raw replay loop is gone.
ok(/node "\$INSTALL_DIR\/tools\/db-push\.cjs" --force[\s\S]{0,400}?\|\| _dk_rc=\$\?/.test(install)
    && /if \[\[ \$_dk_rc -ne 0 \]\]; then[\s\S]{0,2500}?exit 1/.test(install)
    && !/psql "\$db_url" -v ON_ERROR_STOP=1 -f "\$sql_file"/.test(install),
  "fresh install DIES when the ledger-aware migration chain fails, and never replays SQL outside it");
ok(/npm run db:migrate/.test(install) && !/npx drizzle-kit push 2>\/dev\/null/.test(install),
  "update helper runs npm run db:migrate with visible output (raw silenced drizzle-kit push is gone)");

// ── A runtime-added COLUMN on a schema-declared table ────────────────────────
//
// BOOT_CREATED_TABLES protects whole tables that live only in the server's
// CREATE TABLE IF NOT EXISTS statements. Nothing protected a COLUMN added the
// same way to a table that IS declared in shared/schema.ts — and to
// `drizzle-kit push` a column present in the database but absent from the
// schema is a column that has been REMOVED. It stopped a live update with:
//
//   You're about to delete last_manual_scan_at column in
//   credential_monitoring_domains table with 8 items
//   THIS ACTION WILL CAUSE DATA LOSS AND CANNOT BE REVERTED
//
// Unattended that needs a TTY, so nothing was applied and the service came back
// on the old schema; interactively, "yes" destroys the data. Neither outcome is
// one an update should be able to reach, and `tablesFilter` cannot help — the
// table itself is legitimately managed by the schema.
//
// So: every runtime ADD COLUMN targeting a schema-declared, non-excluded table
// must have that column declared in shared/schema.ts too.
console.log("no runtime-added column is invisible to drizzle on a schema-managed table");
{
  const schemaSrc = readFileSync(join(root, "shared", "schema.ts"), "utf8");

  // table -> declared snake_case columns
  const declared = new Map<string, Set<string>>();
  const tableRe = /pgTable\(\s*"([a-z0-9_]+)"\s*,\s*\{/g;
  let t: RegExpExecArray | null;
  while ((t = tableRe.exec(schemaSrc))) {
    let i = schemaSrc.indexOf("{", t.index + t[0].length - 1), depth = 0;
    const start = i;
    for (; i < schemaSrc.length; i++) {
      if (schemaSrc[i] === "{") depth++;
      else if (schemaSrc[i] === "}") { depth--; if (depth === 0) break; }
    }
    const cols = new Set(
      [...schemaSrc.slice(start, i).matchAll(
        /\b(?:varchar|text|boolean|timestamp|integer|bigint|jsonb|json|real|doublePrecision|numeric|uuid|serial|date|time|inet|smallint|decimal)\(\s*"([a-z0-9_]+)"/g)]
        .map((c) => c[1]));
    if (!declared.has(t[1])) declared.set(t[1], new Set());
    for (const c of cols) declared.get(t[1])!.add(c);
  }
  ok(declared.size > 50, `shared/schema.ts parsed (${declared.size} tables) — a parser that found nothing would pass everything`);

  const excluded = new Set(
    [...(drizzleConfig.match(/BOOT_CREATED_TABLES = \[([\s\S]*?)\];/)?.[1] ?? "")
      .matchAll(/"([a-z0-9_]+)"/g)].map((m) => m[1]));
  ok(excluded.size > 10, `BOOT_CREATED_TABLES parsed (${excluded.size} entries)`);

  const serverDir = join(root, "server");
  const offenders: string[] = [];
  let scanned = 0;
  for (const f of readdirSync(serverDir).filter((x) => x.endsWith(".ts"))) {
    // ClickHouse DDL is not Postgres and drizzle never diffs it.
    if (f === "clickhouseClient.ts") continue;
    const src = readFileSync(join(serverDir, f), "utf8");
    const re = /ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?"?([a-z0-9_]+)"?\s+ADD\s+COLUMN\s+IF\s+NOT\s+EXISTS\s+"?([a-z0-9_]+)"?/gi;
    let a: RegExpExecArray | null;
    while ((a = re.exec(src))) {
      scanned++;
      const [, table, col] = a;
      if (excluded.has(table)) continue;          // whole table already protected
      if (!declared.has(table)) continue;         // not a schema-managed table
      if (!declared.get(table)!.has(col)) {
        offenders.push(`${table}.${col} (server/${f}:${src.slice(0, a.index).split("\n").length})`);
      }
    }
  }
  ok(scanned > 20, `runtime ADD COLUMN statements found and checked (${scanned})`);
  ok(offenders.length === 0,
    offenders.length
      ? `these runtime columns are on schema-managed tables but not declared, so db:push will propose DROPping them: ${offenders.join(", ")}`
      : "every runtime-added column on a schema-managed table is declared in shared/schema.ts");
}

// ── The operator must be able to answer the prompt the tool tells them to ────
//
// drizzle-kit's prompt renderer needs BOTH streams to be terminals:
//
//   if (!process.stdin.isTTY || !process.stdout.isTTY)   // bin.cjs render10
//
// db-push.cjs spawned it with stdio ["inherit","pipe","pipe"] — stdin
// inherited, stdout PIPED — to capture the abort signature, which drizzle-kit
// reports only in its text while still exiting 0. Sound reason, but the
// consequence was that `process.stdout.isTTY` was false in the child on EVERY
// run, including an operator sitting at a terminal. The prompt could not be
// answered by anyone, ever, and the abort message then advised them to "re-run
// this command in an interactive terminal" — the one thing the spawn had made
// impossible. Reported from a live install: three attempts by hand, all refused
// for want of a TTY that was right there.
//
// Verified against a real pty: with stdout piped the same command throws the
// TTY error; inheriting it renders the real "No, abort / Yes, remove 1 column"
// selector.
console.log("db-push.cjs lets a terminal answer drizzle-kit's prompt");
{
  const push = readFileSync(join(root, "tools", "db-push.cjs"), "utf8");

  ok(/const interactive = Boolean\(process\.stdin\.isTTY && process\.stdout\.isTTY\)/.test(push),
    "it checks whether BOTH streams are terminals, which is drizzle-kit's own condition");
  ok(/stdio: interactive \? \["inherit", "inherit", "pipe"\] : \["inherit", "pipe", "pipe"\]/.test(push),
    "…and inherits stdin and stdout when they are, so the prompt can render and be answered — stderr is captured in both modes, because the prompt does not need it and the database error drizzle-kit swallows is printed there");
  ok(!push.includes('stdio: ["inherit", "pipe", "pipe"],'),
    "…rather than piping it unconditionally, which is what made the prompt unreachable");

  // The capture path must survive: it is the only way to catch an abort that
  // exits 0, and that is the unattended case the update helper runs in.
  ok(/Interactive prompts require a TTY\|prompts require a TTY terminal/.test(push),
    "the non-interactive abort signature is still detected");
  ok(/process\.exit\(1\)/.test(push.slice(push.indexOf("ABORTED: drizzle-kit needed"))),
    "…and still fails loudly rather than trusting drizzle-kit's exit code");

  // The advice must be followable.
  const advice = push.slice(push.indexOf("ABORTED: drizzle-kit needed"), push.indexOf("ABORTED: drizzle-kit needed") + 1200);
  ok(!/Re-run this command in an interactive terminal to answer the prompt/.test(advice),
    "the abort no longer advises the thing the old stdio prevented");
  ok(/NOT piped/.test(advice),
    "…it names the actual constraint, which is that output must not be redirected");
  ok(/answering 'no' is safe/.test(advice),
    "…and tells the operator that a destructive proposal on a boot-created column is a bug, not their decision");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

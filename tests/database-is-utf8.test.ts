/** ExSIEM — release regression test. */
/**
 * The application database is UTF8, so case-insensitive search folds non-ASCII
 * letters — and an install that is not says so on System Health.
 *
 * WHAT WAS WRONG. Debian and Ubuntu create the PostgreSQL `main` cluster when
 * the package is installed, in the system locale of that moment; with no locale
 * set (minimal and container images, LANG unset) that is SQL_ASCII. install.sh's
 * plain `CREATE DATABASE … OWNER …` inherited it. In SQL_ASCII, lower('Ü') is
 * 'Ü', so a case-insensitive search for an accented or non-Latin term misses
 * events that contain it: tests/keyword-search-index-is-a-superset.test.ts
 * failed on such a database ("ünïcode-needle … EXACT GAVE: none") and passed
 * on a UTF8 one, with nothing in any log either way. exsiem-recovery's restore
 * had the same inheritance: a UTF8 install restored onto such a cluster came
 * back SQL_ASCII.
 *
 * WHAT THIS CHECKS, against a real PostgreSQL (DATABASE_URL, role with CREATEDB):
 *   1. install.sh creates the app database with the options its own helper
 *      chooses (UTF8, C.UTF-8 when the host has it, TEMPLATE template0), in
 *      both of its creation paths — and those options, run here, give a
 *      database where lower('ÜNÏ') = 'ünï' and ILIKE matches across case;
 *   2. the control: SQL_ASCII really does not fold (or this proves nothing);
 *   3. the recovery restore reads the backup's encoding from the dump header
 *      and recreates it: a UTF8 dump → UTF8, a SQL_ASCII dump → SQL_ASCII;
 *   4. the System Health probe says ok on the first and warns on the second.
 *
 * Run: DATABASE_URL=… npx tsx tests/database-is-utf8.test.ts
 */
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes } from "node:crypto";
import pg from "pg";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) { console.error("DATABASE_URL must be set — this gate creates databases on a real PostgreSQL."); process.exit(1); }

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const install = readFileSync(join(ROOT, "install.sh"), "utf8");
const lines = install.split("\n");
const bash = (script: string, env: Record<string, string> = {}) =>
  execFileSync("bash", ["-c", script], { encoding: "utf8", env: { ...process.env, ...env } });

/** Lift a top-level shell function out of install.sh verbatim. */
function shellFn(name: string): string {
  const start = lines.findIndex((l) => l.startsWith(`${name}() {`));
  const end = lines.findIndex((l, i) => i > start && /^\}/.test(l));
  return start >= 0 && end > start ? lines.slice(start, end + 1).join("\n") : "";
}

console.log("\n── 1. install.sh creates the app database UTF8, in both paths ──");
const creates = lines.map((l, i) => ({ l, i })).filter(({ l }) => /^CREATE DATABASE \$\{DB_NAME\} OWNER \$\{DB_USER\}/.test(l));
ok(creates.length === 2, `both creation paths are found  [${creates.length}]`);
ok(creates.every(({ l }) => l.includes("${APP_DB_CREATE_OPTS}")), "each passes ${APP_DB_CREATE_OPTS}");
ok(creates.every(({ i }) => lines.slice(Math.max(0, i - 6), i).some((l) => /^\s+_app_db_create_options$/.test(l))),
  "…and calls _app_db_create_options just before, so the options are set for that statement");
const helper = shellFn("_app_db_create_options");
ok(/ENCODING 'UTF8'/.test(helper) && /TEMPLATE template0/.test(helper), "the helper always chooses UTF8 from template0");
const opts = bash(`print_warning() { :; }\n${helper}\n_app_db_create_options\nprintf '%s' "$APP_DB_CREATE_OPTS"`);
ok(/^ENCODING 'UTF8' LC_COLLATE '(C\.UTF-8|C)' LC_CTYPE '(C\.UTF-8|C)' TEMPLATE template0$/.test(opts), `…here it chooses: ${opts}`);
const fullUnicode = opts.includes("C.UTF-8");

const pool = new pg.Pool({ connectionString: DATABASE_URL });
const S = randomBytes(3).toString("hex");
const utf8Db = `gate_utf8_${S}`, asciiDb = `gate_ascii_${S}`;
const urlFor = (db: string) => { const u = new URL(DATABASE_URL); u.pathname = `/${db}`; return u.toString(); };
const work = mkdtempSync(join(tmpdir(), "exsiem-utf8-"));

async function onDb<T>(db: string, q: string): Promise<T> {
  const c = new pg.Client({ connectionString: urlFor(db) });
  await c.connect();
  try { return (await c.query(q)).rows[0] as T; } finally { await c.end(); }
}

/** Run the real System Health probe in a child process against `db`. */
function probe(db: string): any {
  const out = bash(`npx tsx -e "import('./server/maintenanceMonitor.ts').then(async (m) => { const p = m.MAINTENANCE_PROBES.find((x) => x.key === 'database_encoding'); process.stdout.write('PROBE ' + JSON.stringify(await p.run()) + '\\n'); process.exit(0); })"`,
    { DATABASE_URL: urlFor(db) });
  const line = out.split("\n").find((l) => l.startsWith("PROBE "));
  return line ? JSON.parse(line.slice(6)) : null;
}

async function main() {
  try {
    await pool.query(`CREATE DATABASE ${utf8Db} ${opts}`);
    await pool.query(`CREATE DATABASE ${asciiDb} ENCODING 'SQL_ASCII' LC_COLLATE 'C' LC_CTYPE 'C' TEMPLATE template0`);

    const u = await onDb<any>(utf8Db, "SELECT current_setting('server_encoding') AS enc, lower('ÜNÏ') AS low, ('xx-ÜNÏ-yy' ILIKE '%ünï%') AS ilike");
    ok(u.enc === "UTF8", `the installer's options give a UTF8 database  [${u.enc}]`);
    if (fullUnicode) {
      ok(u.low === "ünï" && u.ilike === true, `…where lower('ÜNÏ') = 'ünï' and ILIKE matches across case  [${u.low}, ${u.ilike}]`);
    } else {
      console.log("  · C.UTF-8 is not installed on this host: the database is UTF8 with C classes (the installer warns); case folding is ASCII-only here");
    }

    console.log("\n── 2. control: SQL_ASCII does not fold non-ASCII case ──");
    const a = await onDb<any>(asciiDb, "SELECT current_setting('server_encoding') AS enc, lower('ÜNÏ') AS low");
    ok(a.enc === "SQL_ASCII" && a.low !== "ünï", `in SQL_ASCII, lower('ÜNÏ') is not 'ünï'  [${a.low}] — the defect this gate exists for`);

    console.log("\n── 3. the recovery restore recreates the backup's own encoding ──");
    const start = lines.findIndex((l) => /^\s+local enc opts=""$/.test(l));
    const end = lines.findIndex((l, i) => i > start && /_psql_admin "CREATE DATABASE \$\(_sql_ident "\$db"\) \$opts"/.test(l));
    ok(start > 0 && end > start, "_restore_db_into reads the encoding before CREATE DATABASE … $opts");
    const block = lines.slice(start, end).join("\n").replace(/^\s+local enc opts=""$/m, 'enc=""; opts=""');
    for (const [db, want] of [[utf8Db, "UTF8"], [asciiDb, "SQL_ASCII"]] as const) {
      const dir = join(work, db);
      bash(`mkdir -p "${dir}" && pg_dump -Fc -d "${urlFor(db)}" -f "${dir}/database.dump"`);
      const got = bash(`_is_local_db() { return 0; }\nB="${dir}"\n${block}\nprintf '%s' "$opts"`);
      ok(got.startsWith(`ENCODING '${want}'`) && got.endsWith("TEMPLATE template0"), `a ${want} backup is restored as ${want}  [${got}]`);
    }

    console.log("\n── 4. System Health says which one it is ──");
    const pu = probe(utf8Db);
    ok(fullUnicode ? pu?.status === "ok" : pu?.status === "warning", `UTF8 database → ${fullUnicode ? "ok" : "warning (C classes)"}  [${pu?.status}: ${pu?.message}]`);
    const pa = probe(asciiDb);
    ok(pa?.status === "warning" && /SQL_ASCII/.test(pa?.title ?? "") && /DEPLOYMENT\.md/.test(pa?.message ?? ""),
      `SQL_ASCII database → warning naming the fix  [${pa?.status}: ${pa?.title}]`);
  } finally {
    for (const db of [utf8Db, asciiDb]) await pool.query(`DROP DATABASE IF EXISTS ${db}`).catch(() => {});
    await pool.end();
    rmSync(work, { recursive: true, force: true });
  }
}

main()
  .catch((e) => { failed++; failures.push(String(e?.stack ?? e)); console.error(e); })
  .finally(() => {
    console.log(`\n${failed === 0 ? "✅" : "❌"} database-is-utf8: ${passed} passed, ${failed} failed`);
    if (failed) { for (const f of failures) console.log(`  - ${f.split("\n")[0]}`); process.exit(1); }
    process.exit(0);
  });

/** ExSIEM — release regression test. */
/**
 * `npm run db:migrate` must not report success after drizzle-kit swallowed a
 * database error.
 *
 * DEFECT (tools/db-push.cjs). drizzle-kit's pgPush wraps its statement loop in
 * `try { … } catch (e) { console.error(e) }` and returns normally: a statement
 * that fails mid-push is printed to stderr, every statement after it is skipped,
 * and the process EXITS 0. Seen on a 2.1405.0 upgrade:
 *
 *     error: cannot drop constraint osv_mirror_advisories_archive_id_pk on table
 *            osv_mirror_advisories because other objects depend on it
 *
 * — printed, exit 0. The wrapper ran interactively (an operator at a terminal),
 * which was the one mode in which it captured nothing: drizzle-kit's output went
 * straight to the terminal, the wrapper's two signature checks scanned an empty
 * string, it rebuilt the indexes the push had dropped, and — had every rebuild
 * succeeded — recorded the push fingerprint, after which every later upgrade
 * would have skipped the push and the skipped statements for good. Only an
 * unrelated index rebuild losing its lock race kept the fingerprint unrecorded.
 *
 * FIX. stderr is captured in BOTH modes (drizzle-kit's prompt checks only stdin
 * and stdout, so the prompt still renders and can be answered), written through,
 * and scanned for the error's shape; on a match the command fails, records no
 * fingerprint, and says what was and was not applied. Indexes the push dropped
 * are restored BEFORE any verdict, because the DROP INDEX statements run early in
 * drizzle-kit's order and an exit before the restore loses them.
 *
 * This drives the REAL tools/db-push.cjs with a fake `npx` on PATH that prints
 * the verbatim error to stderr and exits 0, against a live database whose
 * fingerprint row is set to a sentinel first — so "the fingerprint was not
 * recorded" is a real check, not a row that happened to match already.
 *
 * Remove the DRIZZLE_DB_ERROR_RE check from tools/db-push.cjs and this fails:
 * the wrapper falls through to "schema verified" and exits 0.
 *
 * Run:
 *   DATABASE_URL="postgresql://exsiem:exsiem@localhost:5432/exsiem" \
 *   npx tsx tests/db-push-database-error-not-silent-success.test.ts
 */
import { randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, chmodSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { requireLiveDb } from "./_require-live-db";

process.env.SESSION_SECRET = process.env.SESSION_SECRET || randomBytes(48).toString("hex");

const here = dirname(fileURLToPath(import.meta.url));
const dbPush = join(here, "..", "tools", "db-push.cjs");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

// Verbatim: what drizzle-kit 0.31.10 printed on the failing upgrade and again on
// a clean database here (node-postgres error, stack, then the error's fields).
const SWALLOWED_ERROR = `error: cannot drop constraint osv_mirror_advisories_archive_id_pk on table osv_mirror_advisories because other objects depend on it
    at /x/node_modules/pg-pool/index.js:45:11
    at process.processTicksAndRejections (node:internal/process/task_queues:103:5)
    at async Object.query (/x/node_modules/drizzle-kit/bin.cjs:78906:26)
    at async pgPush (/x/node_modules/drizzle-kit/bin.cjs:82768:13)
    at async Object.handler (/x/node_modules/drizzle-kit/bin.cjs:92226:9)
    at async run (/x/node_modules/drizzle-kit/bin.cjs:91472:7) {
  length: 379,
  severity: 'ERROR',
  code: '2BP01',
  detail: 'constraint osv_mirror_affected_advisory_fk on table osv_mirror_affected depends on index osv_mirror_advisories_archive_id_pk',
  hint: 'Use DROP ... CASCADE to drop the dependent objects too.',
  file: 'dependency.c',
  line: '1204',
  routine: 'reportDependentObjects'
}`;

// ── Source pins: hold without a database, so no run of this file is empty ────
{
  const src = readFileSync(dbPush, "utf8");
  const { DRIZZLE_DB_ERROR_RE } = await import("../tools/db-push.cjs");
  ok(DRIZZLE_DB_ERROR_RE instanceof RegExp, "db-push.cjs exports the signature it fails on (DRIZZLE_DB_ERROR_RE)");
  ok(DRIZZLE_DB_ERROR_RE.test(SWALLOWED_ERROR), "…and it matches the verbatim error drizzle-kit printed before exiting 0");
  ok(DRIZZLE_DB_ERROR_RE.test("Error: connect ECONNREFUSED 127.0.0.1:5432\n    at TCPConnectWrap.afterConnect [as oncomplete] (node:net:1555:16)"),
    "…and a thrown Error with a stack (the other shape drizzle-kit prints)");
  const quiet = [
    "No config path provided, using default 'drizzle.config.ts'\nReading config file\nUsing 'pg' driver for database querying\n[✓] Pulling schema from database...\n[✓] Changes applied\n",
    "(node:4242) [DEP0040] DeprecationWarning: The `punycode` module is deprecated. Please use a userland alternative instead.\n(Use `node --trace-deprecation ...` to show where the warning was created)\n",
    "[i] No changes detected\n",
  ];
  ok(quiet.every((q) => !DRIZZLE_DB_ERROR_RE.test(q)),
    "…while a clean run and Node's own deprecation warnings do not match it");

  ok(/stdio: interactive \? \["inherit", "inherit", "pipe"\] : \["inherit", "pipe", "pipe"\]/.test(src),
    "stderr is captured in both modes — the interactive run was the one that could not see the error");
  const iCheck = src.indexOf("DRIZZLE_DB_ERROR_RE.test(drizzleOut)");
  const iRecord = src.indexOf("[PUSH_FINGERPRINT_KEY, fingerprint]");
  ok(iCheck > 0 && iRecord > iCheck, "the swallowed error is judged before the fingerprint is recorded");
  const iRestore = src.indexOf("const restoreResult = await restoreDroppedIndexes(url, before);");
  const iLock = src.indexOf("/canceling statement due to lock timeout/i.test(finalOut)");
  const iTty = src.indexOf("ABORTED: drizzle-kit needed interactive confirmation");
  ok(iRestore > 0 && iRestore < iLock && iRestore < iTty && iRestore < iCheck,
    "dropped indexes are restored before any verdict exits — a push that failed partway has already dropped them");
}

if (!requireLiveDb("the db-push swallowed-error exercise")) {
  console.log(`\n${passed} passed, ${failed} failed (source pins only — the live exercise was NOT VERIFIED)`);
  process.exit(failed > 0 ? 1 : 0);
}

const FAKE_NPX = `#!/usr/bin/env bash
cat <<'EOF_OUT'
No config path provided, using default 'drizzle.config.ts'
Reading config file 'drizzle.config.ts'
Using 'pg' driver for database querying
[✓] Pulling schema from database...
EOF_OUT
cat >&2 <<'EOF_ERR'
${SWALLOWED_ERROR}
EOF_ERR
exit 0
`;

const { Client } = await import("pg");
const url = process.env.DATABASE_URL!;
const SENTINEL = "not-the-current-schema";
async function fingerprintRow(): Promise<string | null> {
  const c = new Client({ connectionString: url });
  await c.connect();
  try {
    await c.query(`CREATE TABLE IF NOT EXISTS schema_migrations (filename TEXT PRIMARY KEY, checksum TEXT NOT NULL, applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
    const r = await c.query("SELECT checksum FROM schema_migrations WHERE filename = '@drizzle-push/inputs'");
    return r.rows[0]?.checksum ?? null;
  } finally { await c.end().catch(() => {}); }
}
async function setFingerprint(v: string | null) {
  const c = new Client({ connectionString: url });
  await c.connect();
  try {
    if (v === null) await c.query("DELETE FROM schema_migrations WHERE filename = '@drizzle-push/inputs'");
    else await c.query(`INSERT INTO schema_migrations (filename, checksum, applied_at) VALUES ('@drizzle-push/inputs', $1, NOW())
                        ON CONFLICT (filename) DO UPDATE SET checksum = EXCLUDED.checksum, applied_at = NOW()`, [v]);
  } finally { await c.end().catch(() => {}); }
}

const shimDir = mkdtempSync(join(tmpdir(), "dbpush-dberr-"));
const original = await fingerprintRow();
try {
  const shim = join(shimDir, "npx");
  writeFileSync(shim, FAKE_NPX, "utf8");
  chmodSync(shim, 0o755);
  await setFingerprint(SENTINEL);

  const res = spawnSync(process.execPath, [dbPush], {
    encoding: "utf8",
    env: { ...process.env, EXSIEM_FORCE_DB_PUSH: "1", PATH: `${shimDir}:${process.env.PATH ?? ""}` },
    timeout: 180_000,
  });
  const out = `${res.stdout ?? ""}${res.stderr ?? ""}`;

  ok(/pushing regardless of the fingerprint/.test(out),
    `the wrapper ran its push branch (EXSIEM_FORCE_DB_PUSH honoured) — output was:\n${out.slice(0, 600)}`);
  ok(res.status !== 0,
    `db-push.cjs exited ${res.status} after drizzle-kit printed a database error and exited 0 — a half-applied push must NOT report success`);
  ok(/FAILED: drizzle-kit hit a database error/.test(out),
    "it names the cause: drizzle-kit hit a database error and still exited 0");
  ok(/everything after it are NOT/.test(out) && /fingerprint is NOT recorded/.test(out),
    "…says what was and was not applied, and that the next run pushes again");
  ok(/cannot drop constraint osv_mirror_advisories_archive_id_pk/.test(out),
    "drizzle-kit's own error still reaches the console — captured and written through, not swallowed twice");
  ok(!/schema verified/i.test(out), "it does not go on to claim the schema is verified");
  ok(!/\[sql-migrations\] applied/i.test(out), "it does not run the SQL migrations on a half-pushed schema");
  ok((await fingerprintRow()) === SENTINEL,
    "the push fingerprint is NOT recorded, so the next upgrade pushes again instead of skipping the repair for good");
} finally {
  await setFingerprint(original).catch(() => {});
  rmSync(shimDir, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");

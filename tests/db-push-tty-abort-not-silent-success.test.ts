/**
 * Regression: `npm run db:push` reported SUCCESS while the schema push had
 * applied NOTHING.
 *
 * DEFECT (tools/db-push.cjs): drizzle-kit push ABORTS but still exits 0 when a
 * destructive schema change needs interactive confirmation and no TTY is
 * attached — the exact situation in Docker, CI, and any `npm run` with piped
 * output. It prints "Do you want to truncate <table>?", throws
 * "Interactive prompts require a TTY terminal", and returns 0 having applied
 * nothing.
 *
 * db-push.cjs knew exit codes were untrustworthy and probed "sentinel tables"
 * before declaring success — but that probe only checks the tables EXIST. On an
 * UPGRADE (existing database with rows) they always do, so the probe passed,
 * `[db:push] schema verified` was printed, the SQL migrations ran, and the
 * command exited 0 — with the new COLUMNS silently missing. The app then fails
 * at runtime with `column "..." does not exist`.
 *
 * Reproduced live on this repo: an existing DB with 4 rows in `tenants` made
 * drizzle-kit prompt to truncate; it aborted, exited 0, db:push exited 0, and
 * `tenants` was left with 3 of its 12 columns. A FRESH database pushes cleanly
 * (no rows → no destructive prompt), which is why fresh installs look healthy
 * while upgrades silently drift.
 *
 * FIX: capture drizzle-kit's output (still teed to the console) and fail loudly
 * when the TTY-abort signature appears, instead of trusting its exit code.
 *
 * This test drives the REAL tools/db-push.cjs with a fake `npx` on PATH that
 * reproduces the abort exactly (prints the signature, exits 0). It asserts
 * db-push.cjs exits NON-ZERO and says the schema was not updated.
 *
 * ─── Two "force" switches, and only one reaches the branch under test ───────
 * The first version of this test passed `--force`. db-push.cjs forwards that
 * verbatim to drizzle-kit (where it means "accept data-loss prompts") and never
 * reads it itself. Its OWN skip — "shared/schema.ts and drizzle.config.ts are
 * unchanged since the last successful push, skipping drizzle-kit" — is decided
 * by a fingerprint in the schema_migrations ledger and overridden only by
 * EXSIEM_FORCE_DB_PUSH=1. So against any database that had already been pushed
 * once, the wrapper skipped the push, the fake npx never ran, the command
 * exited 0 for a legitimate reason, and this test failed against a correct
 * wrapper (2.1313.0 audit, L-04). It now sets the switch the wrapper reads.
 *
 * Revert the guard in tools/db-push.cjs and this test fails: db-push falls
 * through to the sentinel probe, which passes against the live database, and
 * the command exits 0.
 *
 * Needs a database — the wrapper creates extensions, reads the ledger and
 * snapshots the index catalogue before it ever launches drizzle-kit. Without
 * DATABASE_URL the source pins run and the live exercise is reported NOT
 * VERIFIED (locally) or fails (in CI); it is never a silent pass.
 *
 * Run:
 *   DATABASE_URL="postgresql://exsiem:exsiem@localhost:5432/exsiem" \
 *   npx tsx tests/db-push-tty-abort-not-silent-success.test.ts
 */
import { randomBytes } from "crypto";
import { spawnSync } from "child_process";
import { mkdtempSync, writeFileSync, chmodSync, rmSync, readFileSync } from "fs";
import { tmpdir } from "os";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { requireLiveDb } from "./_require-live-db";

process.env.SESSION_SECRET = process.env.SESSION_SECRET || randomBytes(48).toString("hex");

const here = dirname(fileURLToPath(import.meta.url));
const dbPush = join(here, "..", "tools", "db-push.cjs");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

// ── Source pins: hold without a database, so no run of this file is empty ────
{
  const src = readFileSync(dbPush, "utf8");
  ok(/Interactive prompts require a TTY/.test(src),
     "db-push.cjs scans drizzle-kit's output for the TTY-abort signature (the exit code cannot be trusted)");
  ok(/process\.env\.EXSIEM_FORCE_DB_PUSH === "1"/.test(src),
     "EXSIEM_FORCE_DB_PUSH=1 is the switch that makes the wrapper push regardless of its fingerprint — the switch this test sets");
  ok(!/process\.argv\.includes\("--force"\)/.test(src),
     "…and --force is not read by the wrapper at all (it is forwarded to drizzle-kit), so passing it here would prove nothing about the abort path");
}

if (!requireLiveDb("the db-push TTY-abort exercise")) {
  console.log(`\n${passed} passed, ${failed} failed (source pins only — the live exercise was NOT VERIFIED)`);
  process.exit(failed > 0 ? 1 : 0);
}

// The verbatim drizzle-kit abort: prompt text, the TTY error, then exit 0.
const FAKE_NPX = `#!/usr/bin/env bash
cat <<'EOF'
No config path provided, using default 'drizzle.config.ts'
Using 'pg' driver for database querying
· You're about to add a unique constraint to a table which contains items. Do you want to truncate tenants table?

Error: Interactive prompts require a TTY terminal (process.stdin.isTTY or process.stdout.isTTY is false). This can happen when running in CI, piped input, or non-interactive shells.
    at render10 (/x/node_modules/drizzle-kit/bin.cjs:1450:31)
EOF
exit 0
`;

const shimDir = mkdtempSync(join(tmpdir(), "dbpush-tty-"));
try {
  const shim = join(shimDir, "npx");
  writeFileSync(shim, FAKE_NPX, "utf8");
  chmodSync(shim, 0o755);

  const res = spawnSync(process.execPath, [dbPush], {
    encoding: "utf8",
    // EXSIEM_FORCE_DB_PUSH, not --force: see the header. Without it a database
    // that has been pushed once makes the wrapper skip drizzle-kit entirely, and
    // the abort under test never happens.
    env: { ...process.env, EXSIEM_FORCE_DB_PUSH: "1", PATH: `${shimDir}:${process.env.PATH ?? ""}` },
    timeout: 120_000,
  });
  const out = `${res.stdout ?? ""}${res.stderr ?? ""}`;

  // 0. The branch under test was actually reached — otherwise every assertion
  //    below could pass for an unrelated reason (a refused connection also
  //    exits non-zero without saying "schema verified").
  ok(/pushing regardless of the fingerprint/.test(out),
     `the wrapper ran its push branch (EXSIEM_FORCE_DB_PUSH honoured) — output was:\n${out.slice(0, 600)}`);

  // 1. The command MUST fail — this is the whole defect.
  ok(res.status !== 0,
     `db-push.cjs exited ${res.status} after drizzle-kit aborted on a TTY prompt — a no-op push must NOT report success`);

  // 2. It must NOT claim the schema is verified//pushed.
  ok(!/schema verified/i.test(out),
     "db-push.cjs printed '[db:push] schema verified' even though drizzle-kit applied nothing");

  // 3. It must tell the operator the schema was not updated (actionable, not a bare stack trace).
  ok(/not been updated|ABORTED/i.test(out),
     "db-push.cjs did not tell the operator the schema was NOT updated");

  // 4. drizzle-kit's own output must still reach the console (we capture it, but must tee it).
  ok(/Interactive prompts require a TTY/.test(out),
     "drizzle-kit's output was swallowed — operators lose the underlying error");

  // 5. It must not go on to run the SQL migrations against a half-pushed schema.
  ok(!/\[sql-migrations\] applied/i.test(out),
     "db-push.cjs ran SQL migrations despite the schema push having applied nothing");
} finally {
  rmSync(shimDir, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");

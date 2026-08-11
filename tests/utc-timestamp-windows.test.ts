/**
 * Time windows must not depend on the server's timezone.
 *
 * security_logs.timestamp is `timestamp without time zone` and the app writes
 * JS Dates into it, so the stored instants are UTC. `NOW()` in a session whose
 * timezone is local yields LOCAL wall-clock, and comparing the two shifts every
 * window by the UTC offset — silently, with no error anywhere.
 *
 * Measured on a field install running America/New_York (UTC-4): a query for the
 * last 10 SECONDS returned every row written in the last 4 HOURS. The live
 * monitor therefore reported ~18,700 EPS on a box whose generator had already
 * been stopped, and inside the product the same skew hit the ingest health
 * check ("logs in the last 10 minutes"), the hourly rollup refresher, the
 * asset-risk 30-day scans and the IOC 7-day enrichment window.
 *
 * Reproduced directly in PostgreSQL: with 180 rows spanning 3 hours and the
 * session on America/New_York, `timestamp > now() - interval '10 seconds'`
 * matched all 180; `timestamp > (now() at time zone 'UTC') - interval
 * '10 seconds'` matched 0, and a 90-minute window matched 89.
 *
 * The product fix is to pin every pooled connection to UTC, which corrects all
 * of those queries at once without rewriting them. This pins that, and pins the
 * monitor's own UTC-explicit comparison so it stays correct even against a
 * server that was never reconfigured.
 *
 * Usage: npx tsx tests/utc-timestamp-windows.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const DB    = readFileSync(join(__dirname, "../server/db.ts"), "utf8");
const WATCH = readFileSync(join(__dirname, "../watch_seclogs"), "utf8");
const INST  = readFileSync(join(__dirname, "../install.sh"), "utf8");
const TUNE  = readFileSync(join(__dirname, "../scripts/pg-tune.sh"), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\nUTC timestamp windows\n");

// ── 1. Every pool starts its sessions in UTC ────────────────────────────────
ok(/const UTC_POOL_OPTION = '-c timezone=UTC';/.test(DB),
   "db.ts defines the UTC connection option");
ok(/DURABLE_POOL_OPTIONS = `-c synchronous_commit=on \$\{UTC_POOL_OPTION\}`/.test(DB),
   "the durable pool carries it (main + interactive)");
ok(/-c synchronous_commit=off \$\{UTC_POOL_OPTION\}/.test(DB),
   "the COPY pool carries it even in fast-commit mode");
for (const label of ["main", "copy", "interactive", "replica"]) {
  ok(new RegExp(`_pinSessionUtc\\(\\w+, "${label}"\\)`).test(DB),
     `the ${label} pool also gets the connect-time fallback (drivers that ignore the options string)`);
}

// ── 2. The monitor does not rely on the server being configured ─────────────
ok(!/timestamp > now\(\) - interval/.test(WATCH) && !/created_at > now\(\) - interval/.test(WATCH),
   "watch_seclogs has no bare now() comparison left");
ok((WATCH.match(/now\(\) at time zone 'UTC'/g) || []).length >= 5,
   "every windowed count in watch_seclogs compares against UTC explicitly");

// ── 3. New installs get a UTC server, so manual psql agrees too ─────────────
ok(/^timezone = 'UTC'$/m.test(INST) && /^log_timezone = 'UTC'$/m.test(INST),
   "install.sh pins the server to UTC in its managed tuning block");
ok(/^timezone = 'UTC'$/m.test(TUNE) && /^log_timezone = 'UTC'$/m.test(TUNE),
   "pg-tune.sh pins the server to UTC in its managed tuning block");

console.log(`\n  ${passed} passed, ${failed} failed\n`);
process.exit(failed === 0 ? 0 : 1);

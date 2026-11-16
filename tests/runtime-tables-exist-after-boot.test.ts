/**
 * Every table the server creates at runtime either exists after boot, or is
 * named here with the reason it is safe not to.
 *
 * Seventy-odd tables are created by `CREATE TABLE IF NOT EXISTS` inside
 * server/ rather than by the schema push. Most are made at boot. The hazard is
 * the one that is not, and the trouble is that nothing says which is which:
 * `cases` is created by caseRoutes.ts, and a gate checked that the DDL text
 * existed in "three places" while no gate asked the only question that
 * matters — does the table exist when the first thing that needs it runs?
 * (For `cases` the honest answer turned out to be "yes on a booted primary":
 * registerCaseRoutes had always fired the CREATE, fire-and-forget, at
 * registration. The gap 6c2e893b closed was the window before that CREATE
 * landed and direct callers on a fresh schema, not the every-fresh-install
 * hole its message described. That correction is exactly why a claim about boot
 * belongs in a test that boots.)
 *
 * A static answer is not available: the same export can be referenced at boot
 * and still not run the CREATE, or run it only on one worker. So this gate is
 * dynamic: it derives the runtime-created tables from source, drops the ones
 * boot is expected to create, boots the REAL server the way
 * tests/audit-seal-live-wiring does, waits for /api/health and the staggered
 * engine starts, and then asks Postgres for each table.
 *
 * A table may be absent after boot ONLY if it is listed in FIRST_USE below
 * with the reason — i.e. the only code that reads it is the code that creates
 * it. A new runtime table that is neither present nor listed fails this gate,
 * so its author has to decide which it is. That decision is the whole point.
 *
 * Wholly live (db-simulation). Requires a database; boots a server on a spare
 * port; up to ~4 minutes on a slow boot, usually less.
 *
 * Run:
 *   DATABASE_URL=… npx tsx tests/runtime-tables-exist-after-boot.test.ts
 */
import { requireLiveDb } from "./_require-live-db";
if (!requireLiveDb("runtime-created tables exist after boot")) process.exit(0);

import { readFileSync, readdirSync, statSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { spawn, type ChildProcess } from "child_process";
import pg from "pg";
import { freePort } from "./_free-port";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const DATABASE_URL = process.env.DATABASE_URL!;
const PORT = await freePort();
const BASE = `http://127.0.0.1:${PORT}`;

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

// ── Tables that are created on FIRST USE, by the only code that reads them ──
// Each entry is a claim: nothing reads this table before the code that creates
// it runs. Add to this list only with that claim verified against every
// consumer of the table (see the survey in the commit that added this gate).
const FIRST_USE: Record<string, string> = {
  // The set below is what a 300 s boot against a dropped schema left absent.
  // Everything else the server creates at runtime — including asset_risk_scores,
  // backup_records, breach_likelihood_scores, darkweb_provider_state and the
  // community tables, which only appear once their staggered engine starts —
  // exists after boot and is therefore NOT listed: boot must keep creating it.
  ai_token_budget: "read and written only by aiTokenBudget.ts, whose ensureTables() runs before either",
  ai_token_usage: "read and written only by aiTokenBudget.ts, whose ensureTables() runs before either",
  auth_replay_guard: "read and written only by authReplayGuard.ts, whose ensureTable() runs before either",
  breach_assessments: "read and written only by breachCalculator.ts; created inside its route handler on first request",
  detection_content_sources: "read and written only by detectionContentHub.ts, whose ensureDetectionContentTable() runs before either",
  firewall_connectors: "read and written only by firewallConnectors.ts, which creates it before use",
  ingest_queue: "the only outside consumer, ingestQueueDrain.ts, calls ensureIngestQueueTable() first; created when queue mode is enabled",
  ingest_queue_dead: "read and written only by ingestQueueDrain.ts, which creates it before use",
  security_logs_staging: "exists only in SYSLOG_STAGING_TABLE mode: the writer asks stagingWritesAllowed() (lib/stagingDurability.ts), which creates it, before any COPY; the leftover drain and the search-consistency count both check to_regclass before reading it",
  // The correlation outbox (2.1313.0 audit, M-11) lives beside the queue it
  // records debt for: written in the drain's own CTE and swept by the same
  // module, which creates both tables before its first statement; a
  // deployment that never enables queue mode never has them.
  correlation_outbox: "read and written only by ingestQueueDrain.ts, which creates it before use; queue mode only",
  correlation_outbox_dead: "read and written only by ingestQueueDrain.ts, which creates it before use; queue mode only",
  investigation_reports: "the only outside consumer, autoInvestigationTrigger.ts, treats a missing table as 'not yet investigated' by design, and investigateOffense() creates it",
  sso_configs: "read and written only by ssoConfig.ts, which creates it before use",
  storage_disk_tiers: "read and written only by storageDiskTiers.ts, whose ensureRegistry() runs before either",
  suppression_rules: "read and written only by suppressionEngine.ts, which creates it before use",
  tenant_session_policy: "read and written only by sessionPolicy.ts, which creates it before use",
};

// ── Derive the runtime-created set from source (comments stripped) ─────────
function codeOnly(src: string): string {
  return src.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/(^|[^:"'`])\/\/[^\n]*/g, "$1 ");
}
function walk(dir: string, out: string[] = []): string[] {
  for (const e of readdirSync(dir)) {
    const p = join(dir, e);
    if (e === "node_modules") continue;
    if (statSync(p).isDirectory()) walk(p, out); else if (/\.ts$/.test(e)) out.push(p);
  }
  return out;
}
const schemaSrc = readFileSync(join(root, "shared", "schema.ts"), "utf8");
const pushed = new Set([...schemaSrc.matchAll(/pgTable\("([a-z_]+)"/g)].map((m) => m[1]));
const runtime = new Map<string, string>(); // table -> creator file
for (const f of walk(join(root, "server"))) {
  const src = codeOnly(readFileSync(f, "utf8"));
  // ClickHouse DDL lives in server/clickhouseClient.ts and is not Postgres; a
  // Postgres query for those names would be asking the wrong database.
  if (f.endsWith("clickhouseClient.ts")) continue;
  for (const m of src.matchAll(/CREATE TABLE IF NOT EXISTS\s+"?([a-z][a-z0-9_]*)"?/g)) {
    const t = m[1];
    if (pushed.has(t)) continue;
    if (!runtime.has(t)) runtime.set(t, f.replace(root + "/", ""));
  }
}
console.log(`\n${runtime.size} runtime-created Postgres tables found in server/ (not in the pushed schema)`);
ok(runtime.size >= 40, "the derivation finds the runtime-created set (a parse that found nothing would prove nothing)");
ok(runtime.has("cases") && runtime.has("case_activities"), "…including the case tables this gate was written for");

const expectedAtBoot = [...runtime.keys()].filter((t) => !FIRST_USE[t]).sort();
const firstUse = [...runtime.keys()].filter((t) => FIRST_USE[t]).sort();
for (const t of firstUse) ok(runtime.has(t), `FIRST_USE entry "${t}" names a table that is actually created at runtime (a stale entry hides nothing and must go)`);

// ── Fresh-install state: drop what boot is expected to create ──────────────
const client = new pg.Client({ connectionString: DATABASE_URL });
await client.connect();
async function exists(t: string): Promise<boolean> {
  const r = await client.query("SELECT to_regclass($1) AS t", [t]);
  return r.rows[0]?.t != null;
}
for (const t of expectedAtBoot) await client.query(`DROP TABLE IF EXISTS "${t}" CASCADE`);
ok(!(await exists("cases")) && !(await exists("node_metrics")), "the boot-created tables are absent before the boot under test (the fresh-install state)");

// ── Boot the real server ────────────────────────────────────────────────────
let child: ChildProcess | null = null;
function cleanup(): void {
  if (child?.pid) { try { process.kill(-child.pid, "SIGKILL"); } catch { try { child.kill("SIGKILL"); } catch { /* gone */ } } }
}
process.on("exit", cleanup);
console.log("\n── boot ──");
child = spawn(process.execPath, ["--import", "tsx", join(root, "server", "index.ts")], {
  cwd: root,
  env: {
    ...process.env,
    DATABASE_URL, PORT: String(PORT), NODE_ENV: "development",
    FIELD_ENCRYPTION_KEY: "0".repeat(64),
    SESSION_SECRET: "test-session-secret-at-least-32-chars-long",
    SYSLOG_ENABLED: "false",
    EXSIEM_OFFLINE: "true",
  },
  stdio: ["ignore", "pipe", "pipe"],
  detached: true,
});
const srvLog: string[] = [];
child.stdout?.on("data", (b) => { srvLog.push(String(b)); if (process.env.BOOT_VERBOSE) process.stdout.write(`[srv] ${b}`); });
child.stderr?.on("data", (b) => { srvLog.push(String(b)); if (process.env.BOOT_VERBOSE) process.stdout.write(`[srv] ${b}`); });

let healthy = false;
const tBoot = Date.now();
for (let i = 0; i < 180; i++) {
  try { if ((await fetch(`${BASE}/api/health`)).ok) { healthy = true; break; } } catch { /* not up */ }
  await new Promise((r) => setTimeout(r, 1000));
}
const healthSecs = Math.round((Date.now() - tBoot) / 1000);
ok(healthy, "the server boots and serves /api/health");
// The browser and container lanes give a boot 90 s to answer /api/health. A
// stall inside the startup migration (a lock waiting on itself for its whole
// two-minute bound) passed this gate's 180 s and failed four of those lanes;
// this lane runs first, so it holds the same line.
ok(healthSecs <= 90, `…within the 90 s the other lanes allow (took ${healthSecs}s)`);
if (!healthy) { console.log(srvLog.slice(-30).join("")); cleanup(); await client.end(); process.exit(1); }

// ── Poll until every expected table exists, or the window closes ───────────
// The engines start staggered after leadership, so "after health" is not
// "after boot". Poll rather than sleep a guessed interval: the window only
// has to be longer than the real settle, and a fast boot finishes early.
// index.ts staggers 36 singleton-engine starts 4 s apart after leadership, so
// the last boot-created table can appear ~150 s after /api/health. 240 s covers
// it with margin; a fast boot exits the poll as soon as the set is complete.
const SETTLE_MS = Number(process.env.RUNTIME_TABLES_SETTLE_MS || 240_000);
const t0 = Date.now();
let missing: string[] = expectedAtBoot;
while (Date.now() - t0 < SETTLE_MS) {
  const still: string[] = [];
  for (const t of missing) if (!(await exists(t))) still.push(t);
  missing = still;
  if (!missing.length) break;
  await new Promise((r) => setTimeout(r, 2000));
}
console.log(`\n── ${expectedAtBoot.length - missing.length}/${expectedAtBoot.length} boot-created tables present after ${Math.round((Date.now() - t0) / 1000)}s ──`);

ok(missing.length === 0,
  missing.length === 0
    ? "every table boot is expected to create exists after boot"
    : `these are NOT created by boot — either boot must create them, or each goes in FIRST_USE with the reason nothing reads it first:\n      ${missing.map((t) => `${t}  (created by ${runtime.get(t)})`).join("\n      ")}`);

// The one this gate exists for, named on its own so a regression reads as itself.
ok(await exists("cases") && await exists("case_activities"),
  "the case tables exist after boot — autoCreateCaseForOffense can run before anyone opens the Cases page");

cleanup();
await client.end();
console.log(`\n${failed === 0 ? "✅" : "❌"} runtime-tables-exist-after-boot: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:\n" + fails.map((f) => "  - " + f).join("\n")); process.exit(1); }
process.exit(0);

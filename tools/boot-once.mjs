#!/usr/bin/env node
/**
 * Boot the real server once against DATABASE_URL and stop it as soon as the
 * database looks like a first install: the `default` tenant exists, its
 * out-of-box rules are seeded, and the boot-created tables (the case tables
 * among them) are present.
 *
 * Why: a freshly pushed schema has none of that — boot creates it — and a
 * number of tests assume it, the way an operator's database always has it.
 * The first run of the unwired-gates lane on a bare schema failed nine of
 * them on exactly that: foreign keys to a tenant "default" that no step had
 * created, `ensureRulesLoaded` timing out on zero rules, `relation "cases"
 * does not exist`. Locally they had passed because an earlier boot on the
 * same database had left all of it behind. This makes the dependency a step
 * with a name instead of an accident of ordering.
 *
 *   DATABASE_URL=… node tools/boot-once.mjs
 *
 * Exit 0 once the three conditions hold; exit 1 (with the server's last
 * output) if health or seeding does not arrive inside the window.
 */
import { spawn } from "node:child_process";
import pg from "pg";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) { console.error("[boot-once] DATABASE_URL is not set"); process.exit(1); }
const PORT = 5900 + Math.floor(Math.random() * 100);
const HEALTH_S = Number(process.env.BOOT_ONCE_HEALTH_SECS || 180);
const SEED_S = Number(process.env.BOOT_ONCE_SEED_SECS || 300);

const child = spawn(process.execPath, ["--import", "tsx", "server/index.ts"], {
  env: {
    ...process.env,
    PORT: String(PORT),
    NODE_ENV: process.env.NODE_ENV || "development",
    SYSLOG_ENABLED: "false",
    EXSIEM_OFFLINE: process.env.EXSIEM_OFFLINE || "true",
  },
  stdio: ["ignore", "pipe", "pipe"],
  detached: true,
});
const tail = [];
const keep = (b) => { tail.push(String(b)); while (tail.length > 60) tail.shift(); };
child.stdout.on("data", keep); child.stderr.on("data", keep);
const stop = () => { try { process.kill(-child.pid, "SIGKILL"); } catch { try { child.kill("SIGKILL"); } catch { /* gone */ } } };
process.on("exit", stop);
const fail = (why) => { console.error(`[boot-once] ${why}\n--- server tail ---\n${tail.join("")}`); stop(); process.exit(1); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let healthy = false;
for (let i = 0; i < HEALTH_S && !healthy; i++) {
  try { healthy = (await fetch(`http://127.0.0.1:${PORT}/api/health`)).ok; } catch { /* not up yet */ }
  if (!healthy) await sleep(1000);
}
if (!healthy) fail(`no /api/health within ${HEALTH_S}s`);
console.log(`[boot-once] healthy on :${PORT}; waiting for the first-install state`);

// The seeders run in the background after health and insert in batches, so
// "some rules exist" is not "seeding finished": the first version of this
// stopped the server at 73 of the default tenant's rules and two tests that
// needed the whole library failed on the partial one. Done means the counts
// have not moved for QUIET_MS while every condition holds.
const QUIET_MS = Number(process.env.BOOT_ONCE_QUIET_MS || 20_000);
const client = new pg.Client({ connectionString: DATABASE_URL });
await client.connect();
const t0 = Date.now();
let state = {};
let lastKey = "";
let stableSince = 0;
let done = false;
while (Date.now() - t0 < SEED_S * 1000) {
  const r = await client.query(`
    SELECT (SELECT count(*) FROM tenants WHERE id = 'default')::int AS default_tenant,
           (SELECT count(*) FROM correlation_rules WHERE tenant_id = 'default')::int AS default_rules,
           (SELECT count(*) FROM soar_playbooks)::int AS playbooks,
           (to_regclass('cases') IS NOT NULL AND to_regclass('case_activities') IS NOT NULL) AS case_tables`);
  state = r.rows[0];
  const ready = state.default_tenant > 0 && state.default_rules > 0 && state.case_tables;
  const key = `${state.default_rules}/${state.playbooks}`;
  if (key !== lastKey) { lastKey = key; stableSince = Date.now(); }
  if (ready && Date.now() - stableSince >= QUIET_MS) { done = true; break; }
  await sleep(2500);
}
await client.end();
if (!done) fail(`first-install state did not settle within ${SEED_S}s: ${JSON.stringify(state)}`);
console.log(`[boot-once] first-install state settled after ${Math.round((Date.now() - t0) / 1000)}s: ${JSON.stringify(state)}`);
stop();
process.exit(0);

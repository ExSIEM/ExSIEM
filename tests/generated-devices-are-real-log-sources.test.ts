/** ExSIEM — release regression test. */
/**
 * The generator's devices are real log sources, each showing the traffic it
 * sent — against a real server, through the real syslog listener.
 *
 * Two things made Log Sources a fiction for generated (and real) traffic:
 *
 *   1. The writer credited every syslog event to EVERY enabled syslog source
 *      in the tenant (batchLogWriter flushSourceHealth: one UPDATE per tenant
 *      and type). Five devices meant five rows each claiming the tenant's whole
 *      syslog volume, all "active", with no rate — whoever actually sent.
 *   2. ./generate_seclogs and the Log Simulator write many devices (today
 *      pa-edge-01, dc-01, okta, … — 28 when this was found) but sent them all
 *      through ONE socket. ExSIEM tells
 *      sources apart by the address a line arrives from (never the hostname
 *      inside it, which the sender writes), so it listed one source,
 *      "Auto-discovered syslog (127.0.0.1)".
 *
 * Now each syslog batch names its sender and matched row, the writer credits
 * that one source (counts, hourly window, liveness), and each simulated device
 * sends from its own loopback address (tools/lib/seclog-events.mjs DEVICES).
 *
 * This boots a server with syslog on, then:
 *   A. runs the generator with no credentials — each device is auto-discovered
 *      as its own source; each source's count is exactly what that device
 *      stored; the counts add up to what was stored (no fan-out); each has a
 *      rate on the Log Sources list;
 *   B. runs it with credentials — each device is registered under its name,
 *      the auto-discovered rows are renamed (one row per device, never two),
 *      and so is a row an earlier release registered for the device that held
 *      that address then (the device list grows between releases); counts keep
 *      adding up; a syslog source that sent nothing (a bystander row on an
 *      address no device uses) stays at 0, inactive;
 *   C. runs a Log Simulator backfill — per-device connections, the registered
 *      rows found (not duplicated, a stale one renamed), and each device
 *      credited exactly.
 *
 * Run: DATABASE_URL=… npx tsx tests/generated-devices-are-real-log-sources.test.ts
 */
import { requireLiveDb } from "./_require-live-db";
if (!requireLiveDb("generated devices are real log sources")) process.exit(0);

import { execFile } from "node:child_process";
import pg from "pg";
import { promisify } from "node:util";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { LiveServer } from "./_live-api-key-server";
import { freePort } from "./_free-port";
import { DEVICES, deviceAddress, deviceSourceName } from "../tools/lib/seclog-events.mjs";

const run = promisify(execFile);
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const GEN = join(ROOT, "tools", "seclog-generator.mjs");
const TENANT = "default";   // where the listener files an unmatched loopback sender
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const names = DEVICES.map((d) => d.name);
const addresses = DEVICES.map((d) => deviceAddress(d.name)!);
const deviceAt = new Map(DEVICES.map((d) => [deviceAddress(d.name)!, d.name]));
const BYSTANDER = "127.77.0.250";   // a syslog source no device sends from

const srv = new LiveServer();
const since = new Date();
let userId = "";

type Row = { id: string; name: string; source_ip: string; source_type: string; status: string; events_received: number; events_last_hour: number; hourly_window_start: Date | null };
async function sources(): Promise<Row[]> {
  return (await srv.client.query(
    `SELECT id, name, source_ip, source_type, status, COALESCE(events_received,0)::int AS events_received,
            COALESCE(events_last_hour,0)::int AS events_last_hour, hourly_window_start
       FROM log_ingestion_sources WHERE tenant_id = $1 AND source_ip = ANY($2) ORDER BY source_ip`, [TENANT, addresses])).rows;
}
async function stored(): Promise<Map<string, number>> {
  const r = await srv.client.query(
    `SELECT source, COUNT(*)::int AS n FROM security_logs
      WHERE tenant_id = $1 AND source = ANY($2) AND created_at >= $3 GROUP BY source`, [TENANT, names, since]);
  return new Map(r.rows.map((x: any) => [x.source, x.n]));
}
/** Wait until what the sources were credited equals what was stored, and holds still. */
async function settle(): Promise<{ rows: Row[]; byDevice: Map<string, number> }> {
  let last = "";
  for (let i = 0; i < 60; i++) {
    const rows = await sources();
    const byDevice = await stored();
    const credited = rows.reduce((n, r) => n + r.events_received, 0);
    const total = [...byDevice.values()].reduce((a, b) => a + b, 0);
    const sig = `${credited}/${total}`;
    if (total > 0 && credited === total && sig === last) return { rows, byDevice };
    last = sig;
    await sleep(1000);
  }
  return { rows: await sources(), byDevice: await stored() };
}
function exactPerDevice(rows: Row[], byDevice: Map<string, number>): string[] {
  const wrong: string[] = [];
  for (const r of rows) {
    const dev = deviceAt.get(r.source_ip)!;
    const want = byDevice.get(dev) ?? 0;
    if (r.events_received !== want) wrong.push(`${dev}: credited ${r.events_received}, stored ${want}`);
  }
  return wrong;
}

async function cleanup(): Promise<void> {
  await srv.client.query(`DELETE FROM log_ingestion_sources WHERE tenant_id = $1 AND source_ip = ANY($2)`, [TENANT, [...addresses, BYSTANDER]]).catch(() => {});
  await srv.client.query(`DELETE FROM security_logs WHERE tenant_id = $1 AND source = ANY($2) AND created_at >= $3`, [TENANT, names, since]).catch(() => {});
  if (userId) await srv.client.query(`DELETE FROM users WHERE id = $1`, [userId]).catch(() => {});
}

try {
  const syslogPort = await freePort();
  // Before the boot, not after: the server's routing cache loads Log Sources
  // rows at start, and a row deleted behind its back (a previous run's, or one
  // the Log Simulator test registered) still matches its address until the
  // next 30-second refresh — so this run's devices would be filed to rows that
  // no longer exist.
  {
    const pre = new pg.Client({ connectionString: process.env.DATABASE_URL });
    await pre.connect();
    await pre.query(`DELETE FROM log_ingestion_sources WHERE tenant_id = $1 AND source_ip = ANY($2)`, [TENANT, [...addresses, BYSTANDER]]);
    await pre.end();
  }
  console.log("\n── boot (syslog on) ──");
  const up = await srv.start({
    SYSLOG_ENABLED: "true", SYSLOG_PORT: String(syslogPort), SYSLOG_TCP_PORT: String(syslogPort),
    SOURCE_HEALTH_FLUSH_MS: "1000",
  });
  ok(up, "the server boots with the syslog listener on");
  if (!up) throw new Error("server did not boot");
  const admin = await srv.user("gen-admin", "admin", TENANT);
  userId = admin.id;
  await srv.client.query(
    `INSERT INTO log_ingestion_sources (tenant_id, name, source_type, source_ip, is_enabled, status, events_received)
     VALUES ($1, 'bystander syslog device', 'syslog_udp', $2, true, 'configuring', 0)`, [TENANT, BYSTANDER]);
  await sleep(3000); // the listener binds after /api/health answers

  console.log("\nA. the generator, no credentials: each device is auto-discovered as its own source");
  const a = await run(process.execPath, [GEN, "--15s", "--eps", "60", "--seed", "11", "--burst-rate", "0", "--port", String(syslogPort), "--stats-interval", "0"], { cwd: ROOT, timeout: 90_000 });
  ok(/log sources : one per device/.test(a.stdout) && /log sources : \d+ devices, each from its own address/.test(a.stdout),
    `the generator sends each device from its own address (${(/log sources : [^\n]+/.exec(a.stdout) ?? ["?"]).pop()})`);
  let { rows, byDevice } = await settle();
  const seen = [...byDevice.keys()];
  ok(seen.length >= 20, `the server stored traffic from ${seen.length} devices`);
  ok(rows.length === seen.length, `Log Sources lists one source per device that sent (${rows.length} rows for ${seen.length} devices) — not one for all`);
  ok(rows.every((r) => /^Auto-discovered syslog \(127\.77\.0\.\d+\)$/.test(r.name) && r.source_type === "syslog_udp"),
    "…each auto-discovered under its own address");
  const wrongA = exactPerDevice(rows, byDevice);
  ok(wrongA.length === 0, `each source is credited exactly what its device stored${wrongA.length ? `: ${wrongA.slice(0, 4).join("; ")}` : ""}`);
  const totalA = [...byDevice.values()].reduce((x, y) => x + y, 0);
  ok(rows.reduce((n, r) => n + r.events_received, 0) === totalA,
    `the sources' counts add up to what was stored (${rows.reduce((n, r) => n + r.events_received, 0)} = ${totalA}) — no source is credited another's events`);
  ok(rows.every((r) => r.events_last_hour === r.events_received && r.hourly_window_start !== null), "…and each keeps its own rolling hour");
  const cookie = await srv.login(admin.email);
  const list = await srv.request("GET", "/api/siem/log-sources", { cookie });
  const listed = (Array.isArray(list.json) ? list.json : []).filter((x: any) => addresses.includes(x.sourceIp));
  ok(listed.length === rows.length && listed.every((x: any) => typeof x.eventsPerSecond === "number" && x.eventsPerSecond > 0 && x.status === "active"),
    `the Log Sources list shows each one active with its own rate (${listed.slice(0, 3).map((x: any) => `${x.name.replace("Auto-discovered syslog ", "")}: ${x.eventsPerSecond}/s`).join(", ")})`);

  console.log("\nB. with credentials: each device is registered under its name, once");
  // One address as an earlier release left it: registered by the generator for
  // the device that held it then.
  const staleAt = addresses[0];
  await srv.client.query(
    `UPDATE log_ingestion_sources SET name = 'fw-edge-01 — Firewall',
            description = 'Simulated firewall from generate_seclogs. Its lines arrive from ' || source_ip || ' over the syslog listener, like a real device''s.'
      WHERE tenant_id = $1 AND source_ip = $2`, [TENANT, staleAt]);
  const staleSeen = seen.includes(names[0]) ? 1 : 0;
  const b = await run(process.execPath, [GEN, "--10s", "--eps", "60", "--seed", "12", "--burst-rate", "0", "--port", String(syslogPort), "--stats-interval", "0",
    "--api", srv.base, "--email", admin.email, "--password", srv.password], { cwd: ROOT, timeout: 90_000 });
  const reg = /sources\s+: (\d+) created, (\d+) renamed from auto-discovered, (\d+) already registered/.exec(b.stdout);
  ok(!!reg && Number(reg[1]) === DEVICES.length - seen.length && Number(reg[2]) === seen.length - staleSeen,
    `the generator registers the devices it had not seen and renames the auto-discovered ones (${reg?.[0] ?? b.stdout.slice(0, 300)})`);
  ok(!staleSeen || new RegExp(`, 1 renamed to the current device list`).test(b.stdout),
    `…and renames the row an earlier release registered for another device (${(/\bsources\s+: \d+ created[^\n]*/.exec(b.stdout) ?? ["?"])[0]})`);
  ({ rows, byDevice } = await settle());
  const perIp = new Map<string, number>();
  for (const r of rows) perIp.set(r.source_ip, (perIp.get(r.source_ip) ?? 0) + 1);
  ok(rows.length === DEVICES.length && [...perIp.values()].every((n) => n === 1), `one row per device, never two (${rows.length} rows for ${DEVICES.length} devices)`);
  ok(rows.every((r) => r.name === deviceSourceName(deviceAt.get(r.source_ip)!)), `each is listed under its name (e.g. "${rows.find((r) => /pa-edge/.test(r.name))?.name}")`);
  const wrongB = exactPerDevice(rows, byDevice);
  ok(wrongB.length === 0, `each is credited exactly what its device stored, across both runs${wrongB.length ? `: ${wrongB.slice(0, 4).join("; ")}` : ""}`);
  const silent = (await srv.client.query(
    `SELECT COALESCE(events_received,0)::int AS events_received, status, last_event_at FROM log_ingestion_sources WHERE tenant_id = $1 AND source_ip = $2`, [TENANT, BYSTANDER])).rows[0];
  ok(silent && silent.events_received === 0 && silent.status !== "active" && silent.last_event_at === null,
    `a syslog source that sent nothing stays at 0, not active, never seen (${silent?.events_received} events, ${silent?.status}) — counts and liveness are not shared out`);

  console.log("\nC. a Log Simulator run: per-device connections, the registered rows found");
  await srv.client.query(
    `UPDATE log_ingestion_sources SET name = 'dc-01 — Domain controller',
            description = 'Simulated domain controller from the Log Simulator. Its lines arrive from ' || source_ip || ' over the syslog listener, like a real device''s.'
      WHERE tenant_id = $1 AND source_ip = $2`, [TENANT, staleAt]);
  const start = await srv.request("POST", "/api/log-simulator/start", { cookie }, { mode: "backfill", days: 1, events: 400, campaignCount: 0, seed: 5 });
  ok(start.status < 300, `the simulator starts (${start.status} ${start.json?.error ?? ""})`);
  let sim: any = null;
  for (let i = 0; i < 60; i++) {
    sim = (await srv.request("GET", "/api/log-simulator", { cookie })).json?.run ?? null;
    if (sim && ["finished", "stopped", "failed"].includes(sim.state)) break;
    await sleep(1000);
  }
  ok(sim?.state === "finished", `the run finishes (${sim?.state}: ${sim?.reason})`);
  ok(sim?.sources?.perDevice === true && sim.sources.devices === DEVICES.length && sim.sources.existing === DEVICES.length - 1 && sim.sources.updated === 1 && sim.sources.created === 0,
    `every device connects from its own address and its registered row is found, not duplicated, the stale one renamed (${JSON.stringify(sim?.sources)})`);
  ({ rows, byDevice } = await settle());
  const wrongC = exactPerDevice(rows, byDevice);
  ok(rows.length === DEVICES.length && wrongC.length === 0, `still one row per device, each credited exactly what it stored${wrongC.length ? `: ${wrongC.slice(0, 4).join("; ")}` : ""}`);
  console.log("\nD. the documents say what the generator does");
  const { readFileSync } = await import("node:fs");
  const readme = readFileSync(join(ROOT, "README.md"), "utf8");
  ok(readme.includes(`each of its ${DEVICES.length} simulated devices`) && readme.includes("`--single-source`") && readme.includes("`--no-register-sources`"),
    `README's Log sources section gives the device count (${DEVICES.length}) and both new options`);
  ok(readFileSync(join(ROOT, "docs", "MOCK-SECLOGS.md"), "utf8").includes(`One per simulated device (${DEVICES.length})`), "docs/MOCK-SECLOGS.md gives the same count");
} catch (e: any) {
  ok(false, `the run completes (${e?.message ?? e})`);
} finally {
  await cleanup();
  srv.kill();
  await srv.client.end().catch(() => {});
}

console.log(`\n${failed === 0 ? "✅" : "❌"} generated devices are real log sources: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
process.exit(0);

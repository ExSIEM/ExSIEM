/** ExSIEM — release regression test. */
/**
 * A server started while its database is unreachable stays up, keeps what it
 * is sent, and stores it once the database is there.
 *
 * WHY. The service unit gives up after ten failed starts in five minutes
 * (StartLimitBurst). A server that exited when it could not reach the database
 * would use those up in under two minutes of a database restart and then stay
 * down until someone noticed — and every syslog datagram of that time would be
 * refused. It does not exit; this had been checked by hand and by nothing else.
 *
 * WHAT IS PINNED, against a real built server whose database is reached
 * through a relay the test controls (closed at first, then open):
 *   - twenty seconds after starting with no database, the process is still
 *     running and the UDP syslog port is bound;
 *   - it does not claim to be ready;
 *   - once the relay opens it becomes ready without a restart;
 *   - 40 lines sent while there was no database are all stored, once each.
 *
 * Not covered: a database that goes away AFTER start-up (that is
 * tests/a-killed-node-loses-no-accepted-lines.test.ts and the spool gates),
 * and more than one process.
 *
 * Run: npx tsx --env-file=.env tests/a-server-started-without-its-database-waits-for-it.test.ts
 *      (needs dist/index.js — `npm run build` — and the database)
 */
import { spawn } from "node:child_process";
import { createSocket } from "node:dgram";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createConnection, createServer, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import pg from "pg";
import { freePort } from "./_free-port";

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const root = join(import.meta.dirname, "..");
const run = Date.now().toString(36);

if (!process.env.DATABASE_URL) { console.error("DATABASE_URL must be set"); process.exit(2); }
if (!existsSync(join(root, "dist/index.js"))) { console.error("dist/index.js is missing — run `npm run build` first"); process.exit(2); }

const real = new URL(process.env.DATABASE_URL);
const realHost = real.hostname || "127.0.0.1", realPort = Number(real.port || 5432);
const sqlPool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 2 });
const q = async (text: string, params: any[] = []) => (await sqlPool.query(text, params)).rows;

// The relay: a TCP port that refuses the database's clients until it is opened.
let open = false;
const live = new Set<Socket>();
const RELAY = await freePort();
const relay = createServer((client) => {
  if (!open) { client.destroy(); return; }
  const upstream = createConnection({ host: realHost, port: realPort });
  live.add(client); live.add(upstream);
  client.pipe(upstream); upstream.pipe(client);
  const end = () => { client.destroy(); upstream.destroy(); live.delete(client); live.delete(upstream); };
  client.on("error", end); upstream.on("error", end); client.on("close", end); upstream.on("close", end);
});
await new Promise<void>((r) => relay.listen(RELAY, "127.0.0.1", () => r()));
const viaRelay = new URL(process.env.DATABASE_URL); viaRelay.hostname = "127.0.0.1"; viaRelay.port = String(RELAY);

const base = mkdtempSync(join(tmpdir(), "exsiem-nodb-"));
const PORT = await freePort(), SYSLOG = await freePort(), NETFLOW = await freePort(), IPFIX = await freePort();
const marker = `nodb-${run}`;
const udpBound = () => { const hex = SYSLOG.toString(16).toUpperCase().padStart(4, "0"); return readFileSync("/proc/net/udp", "utf8").split("\n").some((l) => new RegExp(`^\\s*\\d+: [0-9A-F]+:${hex} `).test(l)); };
const ready = async () => { try { return (await fetch(`http://127.0.0.1:${PORT}/api/readiness`, { signal: AbortSignal.timeout(2000) })).ok; } catch { return false; } };

const node = spawn(process.execPath, ["--import", "./dist/syslog-early.js", "dist/index.js"], {
  cwd: root, stdio: "ignore", detached: true,
  env: { ...process.env, DATABASE_URL: viaRelay.toString(), NODE_ENV: "production", PORT: String(PORT), EXSIEM_OFFLINE: "true", CLUSTER_WORKERS: "1",
         BEATS_ENABLED: "false", SYSLOG_PORT: String(SYSLOG), NETFLOW_PORT: String(NETFLOW), IPFIX_PORT: String(IPFIX),
         SYSLOG_JOURNAL_RETRY_MS: "2000", INGEST_SPOOL_DIR: join(base, "spool"), EXSIEM_LOG_DIR: join(base, "logs") },
});
let exited = false;
node.once("exit", () => { exited = true; });

try {
  console.log("\n1. started with no database");
  await sleep(20_000);
  ok(!exited, "twenty seconds on, the process is still running — it has not used up one of the unit's ten starts");
  ok(udpBound(), "the UDP syslog port is bound");
  ok(!(await ready()), "it does not claim to be ready");
  const c = createSocket("udp4");
  for (let i = 0; i < 40; i++) { await new Promise((r) => c.send(`<14>${new Date().toISOString()} nodb-host app[1]: ${marker} line ${i} end`, SYSLOG, "127.0.0.1", () => r(null))); await sleep(10); }
  c.close();
  await sleep(3000);
  ok(!exited, "40 lines later it is still running");
  ok(Number((await q(`SELECT count(*)::int AS n FROM security_logs WHERE message LIKE $1`, [`%${marker} line %`]))[0].n) === 0, "none of them is stored yet: there is nowhere to store them");

  console.log("\n2. the database becomes reachable");
  open = true;
  let becameReady = -1; const t0 = Date.now();
  for (let i = 0; i < 480 && becameReady < 0 && !exited; i++) { if (await ready()) becameReady = Date.now() - t0; else await sleep(500); }
  ok(becameReady >= 0, `the same process becomes ready, without a restart  [${becameReady < 0 ? "not within 4 min" : (becameReady / 1000).toFixed(1) + " s"}]`);
  const distinct = async () => Number((await q(`SELECT count(DISTINCT message)::int AS n FROM security_logs WHERE message LIKE $1`, [`%${marker} line %`]))[0].n);
  for (let i = 0; i < 120 && (await distinct()) < 40; i++) await sleep(1500);
  await sleep(4000);
  const d = await distinct();
  const rows = Number((await q(`SELECT count(*)::int AS n FROM security_logs WHERE message LIKE $1`, [`%${marker} line %`]))[0].n);
  ok(d === 40, `every line sent while there was no database is stored  [${d}/40]`);
  ok(rows === d, `once each  [${rows} rows]`);
  await q(`DELETE FROM security_logs WHERE message LIKE $1`, [`%${marker} line %`]);
} finally {
  try { process.kill(-node.pid!, "SIGTERM"); } catch { /* gone */ }
  await sleep(3000);
  try { process.kill(-node.pid!, "SIGKILL"); } catch { /* gone */ }
  for (const s of live) s.destroy();
  relay.close();
  await sqlPool.end();
  try { rmSync(base, { recursive: true, force: true }); } catch { /* best effort */ }
}
console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);

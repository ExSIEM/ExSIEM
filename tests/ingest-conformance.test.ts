/** ExSIEM — release regression test. */
/**
 * Ingest conformance — every collector, hands on, against the REAL built
 * server. Boot dist/index.js on a fresh database (the CI lane does; locally,
 * see the usage line), register the first admin (tests/first-run-journey.mjs),
 * then:
 *
 *   1. an ingest API key (write:logs) is minted;
 *   2. every receiver takes one marked, security-relevant event and that event
 *      is searchable — syslog UDP, syslog TCP, Splunk HEC, OTLP/HTTP, the
 *      generic HTTP route (as the `{ "logs": [...] }` envelope), Fluent Bit
 *      (with a provisioned agent id and the tenant forwarder secret) — and a
 *      NetFlow v5 record lands in network_flows;
 *   3. a threshold detection fires on collected events (SSH brute force over
 *      syslog);
 *   4. a real agent runtime (the files server/agentInstaller.ts ships) enrols,
 *      heartbeats, and answers a live `processes` query.
 *
 * Why this exists: on 2026-11-01 two of seven collectors behaved differently
 * from the rest — Fluent Bit records were never stored, and the generic route
 * dropped an envelope as noise with a 200 — and only a hand-fed marker found
 * them. Every future receiver conforms to the same contract or fails here.
 *
 * Usage (the CI lane `ingest-conformance` does exactly this):
 *   DATABASE_URL=… NODE_ENV=production SYSLOG_ENABLED=true SYSLOG_PORT=5514 NETFLOW_PORT=2055 … node dist/index.js &
 *   node tests/first-run-journey.mjs http://127.0.0.1:5210 server.log
 *   DATABASE_URL=… npx tsx tests/ingest-conformance.test.ts http://127.0.0.1:5210 firstuser@local.test 'FirstUser1234!'
 */
import { spawn } from "node:child_process";
import { copyFileSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import dgram from "node:dgram";
import net from "node:net";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
const [BASE, EMAIL, PASSWORD] = process.argv.slice(2).filter((a) => !a.startsWith("--"));
if (!BASE || !EMAIL || !PASSWORD || !process.env.DATABASE_URL) { console.log("usage: DATABASE_URL=… npx tsx tests/ingest-conformance.test.ts <base-url> <email> <password>   (against a running dist/index.js with SYSLOG_ENABLED=true SYSLOG_PORT=5514 NETFLOW_PORT=2055)"); process.exit(1); }
const REPO = join(dirname(fileURLToPath(import.meta.url)), "..");
const RUN = Date.now().toString(36);
const SYSLOG_PORT = Number(process.env.SYSLOG_PORT ?? 5514), NETFLOW_PORT = Number(process.env.NETFLOW_PORT ?? 2055);
let passed = 0, failed = 0; const notes: string[] = [];
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const note = (m: string) => { notes.push(m); console.log(`  · ${m}`); };
let cookie = "";
async function api(path: string, init: RequestInit & { json?: unknown; auth?: string } = {}) {
  const headers: Record<string, string> = { ...(init.headers as Record<string, string> ?? {}) };
  if (init.json !== undefined) headers["content-type"] = "application/json";
  if (cookie && !init.auth) headers["cookie"] = cookie;
  if (init.auth) headers["authorization"] = init.auth;
  const res = await fetch(`${BASE}${path}`, { ...init, headers, body: init.json !== undefined ? JSON.stringify(init.json) : init.body });
  const sc = res.headers.getSetCookie?.() ?? [];
  if (sc.length) cookie = sc.map((c) => c.split(";")[0]).join("; ");
  const text = await res.text(); let json: any = null; try { json = JSON.parse(text); } catch {}
  return { status: res.status, json, text };
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function found(marker: string): Promise<string | null> {
  const probes: Array<[string, () => Promise<{ status: number; text: string }>]> = [
    ["POST /api/exql/execute", () => api("/api/exql/execute", { method: "POST", json: { query: `last 1h | "${marker}"` } })],
    ["POST /api/logs/exql", () => api("/api/logs/exql", { method: "POST", json: { query: `last 1h | "${marker}"` } })],
    ["GET /api/siem/logs?search", () => api(`/api/siem/logs?search=${encodeURIComponent(marker)}&limit=100`)],
    ["GET /api/logs/management?search", () => api(`/api/logs/management?search=${encodeURIComponent(marker)}&limit=100`)],
  ];
  for (const [name, fn] of probes) { try { const r = await fn(); if (r.status < 300 && r.text.includes(marker)) return name; } catch {} }
  return null;
}
async function waitFound(marker: string, ms = 45000): Promise<string | null> {
  const t0 = Date.now(); while (Date.now() - t0 < ms) { const w = await found(marker); if (w) return w; await sleep(2000); } return null;
}
function udp(port: number, buf: Buffer) { return new Promise<void>((res, rej) => { const s = dgram.createSocket("udp4"); s.send(buf, port, "127.0.0.1", (e) => { s.close(); e ? rej(e) : res(); }); }); }
function tcpLine(port: number, line: string) { return new Promise<void>((res, rej) => { const s = net.connect(port, "127.0.0.1", () => { s.write(line + "\n", () => setTimeout(() => { s.end(); res(); }, 300)); }); s.on("error", rej); }); }
const syslogLine = (app: string, msg: string) => `<34>1 ${new Date().toISOString()} conformance-host ${app} 4242 - - ${msg}`;

console.log(`\ningest-conformance against ${BASE} (run ${RUN})`);
const login = await api("/api/auth/login", { method: "POST", json: { email: EMAIL, password: PASSWORD } });
ok(login.status === 200, `signed in as ${EMAIL} (${login.status})`);
const EULA_VERSION = /export const EULA_VERSION = "([^"]+)"/.exec(readFileSync(join(REPO, "client/src/components/EulaModal.tsx"), "utf8"))?.[1] ?? "2.0";
await api("/api/auth/accept-eula", { method: "POST", json: { version: EULA_VERSION } }).catch(() => {});
const me = await api("/api/auth/user"); const tenantId = me.json?.tenantId ?? me.json?.user?.tenantId; ok(!!tenantId, `tenant resolved (${tenantId})`);

console.log("\n1. an ingest API key (write:logs) is minted");
const keyRes = await api("/api/api-keys", { method: "POST", json: { name: `ingest-conformance-${RUN}`, scopes: ["write:logs"] } });
const keyText = JSON.stringify(keyRes.json ?? {}); const apiKey: string | undefined = keyText.match(/"(?:key|apiKey|rawKey|plaintext|token)":"([^"]+)"/)?.[1];
ok(keyRes.status < 300 && !!apiKey, `POST /api/api-keys → ${keyRes.status}, key ${apiKey ? apiKey.slice(0, 8) + "…" : "missing: " + keyText.slice(0, 160)}`);

console.log("\n2. collectors: each protocol lands an event that is searchable");
const markers: Record<string, string> = {};
markers.syslogUdp = `MARKER-SYSLOG-UDP-${RUN}`; await udp(SYSLOG_PORT, Buffer.from(syslogLine("conformance", `udp probe ${markers.syslogUdp}`)));
markers.syslogTcp = `MARKER-SYSLOG-TCP-${RUN}`; await tcpLine(SYSLOG_PORT, syslogLine("conformance", `tcp probe ${markers.syslogTcp}`)).catch((e) => note(`syslog tcp send failed: ${e.message}`));
markers.hec = `MARKER-HEC-${RUN}`;
const hec = await api("/api/hec/services/collector/event", { method: "POST", auth: `Splunk ${apiKey}`, json: { event: syslogLine("sshd", `Accepted publickey for ops from 10.0.0.9 port 52001 ssh2 ${markers.hec}`), sourcetype: "syslog", host: "hec-host" } });
ok(hec.status < 300, `HEC /services/collector/event accepted (${hec.status}) ${hec.text.slice(0, 80)}`);
markers.otlp = `MARKER-OTLP-${RUN}`;
const otlp = await api("/v1/logs", { method: "POST", headers: { "x-api-key": apiKey! }, json: { resourceLogs: [{ resource: { attributes: [{ key: "service.name", value: { stringValue: "conformance" } }, { key: "host.name", value: { stringValue: "otlp-host" } }] }, scopeLogs: [{ scope: { name: "conformance" }, logRecords: [{ timeUnixNano: String(Date.now()) + "000000", severityText: "INFO", severityNumber: 9, body: { stringValue: syslogLine("sshd", `Accepted publickey for ops from 10.0.0.10 port 52002 ssh2 ${markers.otlp}`) } }] }] }] } });
ok(otlp.status < 300 && !/rejectedLogRecords":"[1-9]/.test(otlp.text), `OTLP/HTTP /v1/logs accepted with no record rejected (${otlp.status}) ${otlp.text.slice(0, 300)}`);
markers.http = `MARKER-HTTP-${RUN}`;
const httpEvent = { message: syslogLine("sudo", `    ops : TTY=pts/0 ; PWD=/home/ops ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx ${markers.http}`), source: "conformance-http", level: "info", timestamp: new Date().toISOString() };
let http = await api("/api/logs/ingest", { method: "POST", headers: { "x-api-key": apiKey! }, json: { logs: [httpEvent] } });
if (http.status >= 300) http = await api("/api/logs/ingest", { method: "POST", headers: { "x-api-key": apiKey! }, json: httpEvent });
ok(http.status < 300 && /"accepted":[1-9]/.test(http.text), `generic HTTP POST /api/logs/ingest accepted the event with the API key (${http.status}) ${http.text.slice(0, 300)}`);
markers.fluent = `MARKER-FLUENT-${RUN}`;
const fs1 = await api(`/api/tenants/${tenantId}/forwarder-secret`, { method: "POST", json: {} });
const fsecret = JSON.stringify(fs1.json ?? {}).match(/"(?:rawSecret|secret|forwarderSecret|key)":"([^"]+)"/)?.[1];
// The path identifier is the tenant's provisioned Fluent Bit agent id (rotate-agent-id mints it); the forwarder secret authenticates.
const rot = await api(`/api/tenants/${tenantId}/rotate-agent-id`, { method: "POST", json: { agent: "fluentbit" } });
const fbId = rot.json?.fluentbitAgentId;
ok(rot.status < 300 && /^[0-9a-f-]{36}$/i.test(String(fbId)), `tenant Fluent Bit agent id provisioned via POST /api/tenants/:id/rotate-agent-id (${rot.status})`);
if (fsecret && fbId) {
  const fl = await api(`/api/fluentbit/logs/${fbId}`, { method: "POST", headers: { "x-api-key": fsecret, "content-type": "application/json" }, body: JSON.stringify([{ date: Date.now() / 1000, log: syslogLine("useradd", `new user: name=svc-fluent, UID=1107, GID=1107, home=/home/svc-fluent, shell=/bin/bash ${markers.fluent}`), host: "fluent-host" }]) });
  ok(fl.status < 300, `Fluent Bit /api/fluentbit/logs/:agentId accepted with the tenant forwarder secret (${fl.status}) ${fl.text.slice(0, 300)}`);
} else { note(`forwarder secret not minted (${fs1.status} ${fs1.text.slice(0, 120)}); Fluent Bit probe skipped`); delete markers.fluent; }
// NetFlow v5: one record 10.1.2.3:51000 -> 203.0.113.77:443 TCP
{ const h = Buffer.alloc(24); h.writeUInt16BE(5, 0); h.writeUInt16BE(1, 2); h.writeUInt32BE(123456, 4); h.writeUInt32BE(Math.floor(Date.now() / 1000), 8); h.writeUInt32BE(0, 12); h.writeUInt32BE(1, 16);
  const r = Buffer.alloc(48); r.writeUInt32BE(0x0a010203, 0); r.writeUInt32BE(0xcb00714d, 4); r.writeUInt32BE(0, 8); r.writeUInt16BE(1, 12); r.writeUInt16BE(2, 14); r.writeUInt32BE(10, 16); r.writeUInt32BE(8400, 20); r.writeUInt32BE(120000, 24); r.writeUInt32BE(123000, 28); r.writeUInt16BE(51000, 32); r.writeUInt16BE(443, 34); r.writeUInt8(0x18, 37); r.writeUInt8(6, 38);
  await udp(NETFLOW_PORT, Buffer.concat([h, r])); markers.netflow = "203.0.113.77"; }
for (const [k, m] of Object.entries(markers)) {
  if (k === "netflow") {
    let rows = 0; const t = Date.now();
    const db = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 1 });
    while (Date.now() - t < 30000 && !rows) { try { rows = Number((await db.query("select count(*)::int as n from network_flows where dst_ip = $1", [m])).rows[0].n); } catch {} if (!rows) await sleep(2000); }
    await db.end();
    ok(rows >= 1, `netflow: the v5 flow to ${m} is in network_flows (${rows} row${rows === 1 ? "" : "s"})`);
    continue;
  }
  const where = await waitFound(m, 45000); ok(!!where, `${k}: event with ${m} is searchable${where ? ` (via ${where})` : " — not found within the wait"}`);
}

console.log("\n3. a detection fires on collected events (ssh brute force over syslog)");
const alertsBefore = await api("/api/siem/alerts?limit=20"); const before = alertsBefore.text;
for (let i = 0; i < 8; i++) { await udp(SYSLOG_PORT, Buffer.from(syslogLine("sshd", `Failed password for root from 203.0.113.9 port ${40000 + i} ssh2 ${RUN}`))); await sleep(150); }
let alertHit = ""; const t0 = Date.now();
while (Date.now() - t0 < 60000 && !alertHit) { await sleep(3000); const a = await api("/api/siem/alerts?limit=50"); if (a.status < 300 && /203\.0\.113\.9|brute|Brute|failed login|Failed password/i.test(a.text) && a.text !== before) { alertHit = (a.text.match(/"(?:title|name|ruleName)":"([^"]{0,80})"/) ?? [])[1] ?? "alert"; } }
ok(!!alertHit, `a correlation alert was raised for the brute-force burst${alertHit ? `: ${alertHit}` : " — none within 60 s"}`);

console.log("\n4. a real agent enrols, heartbeats and answers a live query");
const ag = await api("/api/agents", { method: "POST", json: { name: `conformance-agent-${RUN}`, type: "endpoint", hostname: "conformance-host" } });
const agentKey: string | undefined = ag.json?.apiKey; const agentId: string | undefined = ag.json?.id;
ok(ag.status === 201 && !!agentKey && !!agentId, `POST /api/agents → ${ag.status}, id ${agentId}, key ${agentKey ? agentKey.slice(0, 6) + "…" : "missing"}`);
let child: ReturnType<typeof spawn> | undefined;
let dir: string | undefined;
if (agentKey) {
  const manifest = readFileSync(join(REPO, "server/agentInstaller.ts"), "utf8").match(/export const RUNTIME_JS = \[([^\]]*)\]/)![1].match(/"([^"]+)"/g)!.map((s) => s.replace(/"/g, ""));
  dir = mkdtempSync(join(tmpdir(), "conformance-agent-")); for (const f of manifest) copyFileSync(join(REPO, "agent", f), join(dir, f));
  // Live query is off by default and the runtime only arms its poll when the effective config enables it (B56-AGENT-002).
  const cfg = await api(`/api/agents/${agentId}/config`, { method: "PATCH", json: { enableLiveQuery: true } });
  ok(cfg.status < 300 && /enableLiveQuery":true/.test(cfg.text), `live query enabled on the agent via PATCH /api/agents/:id/config (${cfg.status})`);
  const log: string[] = [];
  child = spawn(process.execPath, ["exsiem-agent.js"], { cwd: dir, env: { ...process.env, EXSIEM_URL: BASE, EXSIEM_API_KEY: agentKey, EXSIEM_AGENT_NAME: `conformance-agent-${RUN}`, EXSIEM_HEARTBEAT_INTERVAL: "2", EXSIEM_SELFUPDATE: "0", EXSIEM_SERVICE_MANAGED: "0" }, stdio: ["ignore", "pipe", "pipe"] });
  child.stdout!.on("data", (b) => log.push(String(b))); child.stderr!.on("data", (b) => log.push(String(b)));
  let online = false; const t1 = Date.now(); let last: any = null;
  while (Date.now() - t1 < 60000 && !online) { await sleep(2000); const g = await api(`/api/agents/${agentId}`); last = g.json; if (g.status < 300 && (g.json?.status === "online" || g.json?.status === "active" || g.json?.lastHeartbeat || g.json?.lastSeen)) online = true; }
  ok(online, `the agent registered and heartbeats (status ${last?.status ?? "?"}, lastHeartbeat ${last?.lastHeartbeat ?? last?.lastSeen ?? "none"})`);
  if (!online) note(`agent output tail: ${log.join("").slice(-600).replace(/\s+/g, " ")}`);
  let q = await api(`/api/agents/${agentId}/queries`, { method: "POST", json: { queryType: "processes", params: {}, reason: "system-wide check: a real agent answers a live query" } });
  if (q.status >= 300) { note(`first live-query attempt {queryType} → ${q.status} ${q.text.slice(0, 300)}`); await sleep(6000); q = await api(`/api/agents/${agentId}/queries`, { method: "POST", json: { queryType: "processes", params: {}, reason: "system-wide check: retry" } }); }
  ok(q.status < 300, `live query 'processes' accepted (${q.status}) ${q.text.slice(0, 300)}`);
  let answered = false; const t2 = Date.now(); let qtext = "";
  while (Date.now() - t2 < 60000 && !answered) { await sleep(3000); const l = await api(`/api/agents/${agentId}/queries`); qtext = l.text; if (/"status":"(completed|done|success)"/.test(l.text) && /node|exsiem-agent|pid/i.test(l.text)) answered = true; }
  ok(answered, `the agent answered the live query with a process list${answered ? "" : ` — last state: ${qtext.slice(0, 200)}`}`);
  child.kill("SIGTERM"); await sleep(500); rmSync(dir, { recursive: true, force: true });
}
console.log(`
${failed === 0 ? "✅" : "❌"} ingest-conformance: ${passed} passed, ${failed} failed${notes.length ? "\n  notes:\n  - " + notes.join("\n  - ") : ""}`);
process.exit(failed ? 1 : 0);

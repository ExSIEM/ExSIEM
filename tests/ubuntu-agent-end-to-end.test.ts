/** ExSIEM — release regression test. */
/**
 * The REAL Linux agent runtime (agent/*.js, the files server/agentInstaller.ts
 * ships) against a running server, doing the things the last four commits
 * promised, on this host:
 *
 *   1. it enrols with its own hostname and heartbeats;
 *   2. a query pack's first run is its baseline; a process started on the host
 *      shows up in the next run as a "new processes" event, and after it dies
 *      as a "gone processes" event (category agent_query_pack);
 *   3. a SOAR kill_process step, executed through the API, reaches the agent as
 *      a signed action and the agent kills that process;
 *   4. the AI investigator's agent_live_query, called over MCP by an admin key
 *      with side effects on, is answered by the agent (the server's own
 *      listening port is in the rows);
 *   5. the AI investigator's isolate_host, over MCP, queues a signed isolation;
 *      the agent writes real iptables rules (DROP policies, the SIEM link kept),
 *      the server records the lease and the alert, the SIEM link survives, and
 *      an unisolate_host action restores the previous rules.
 *
 * Needs root and iptables (the agent's own requirements). The host's ruleset is
 * saved first and restored on exit whatever happens.
 *
 * usage: DATABASE_URL=… npx tsx tests/ubuntu-agent-end-to-end.test.ts <base-url> <email> <password>
 *        against a running dist/index.js started with EXSIEM_MCP_SIDE_EFFECTS=on.
 */
import { spawn, spawnSync } from "node:child_process";
import { copyFileSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";

const [BASE, EMAIL, PASSWORD] = process.argv.slice(2).filter((a) => !a.startsWith("--"));
if (!BASE || !EMAIL || !PASSWORD || !process.env.DATABASE_URL) { console.log("usage: DATABASE_URL=… npx tsx tests/ubuntu-agent-end-to-end.test.ts <base-url> <email> <password>"); process.exit(2); }
const REPO = join(dirname(fileURLToPath(import.meta.url)), "..");
const RUN = Date.now().toString(36);
const HOST = `ubuntu-agent-${RUN}`;
const VICTIM = `exv${RUN}`.slice(0, 15); // a comm name pkill -x can match (15 chars max)
let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const note = (m: string) => console.log(`  · ${m}`);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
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
const db = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const ipt = (table: "iptables" | "ip6tables", args: string[]) => spawnSync(table, args, { encoding: "utf8" });
const rules = () => ipt("iptables", ["-S"]).stdout ?? "";
const alive = (pid: number) => { try { process.kill(pid, 0); return true; } catch { return false; } };

const dir = mkdtempSync(join(tmpdir(), "ubuntu-agent-lane-"));
const savedRules = { v4: spawnSync("iptables-save", { encoding: "utf8" }).stdout ?? "", v6: spawnSync("ip6tables-save", { encoding: "utf8" }).stdout ?? "" };
let child: ReturnType<typeof spawn> | undefined; let victim: ReturnType<typeof spawn> | undefined; let agentId = "";
const agentLog: string[] = [];
async function cleanup(): Promise<void> {
  try { victim?.kill("SIGKILL"); } catch {}
  try { child?.kill("SIGTERM"); } catch {}
  if (/-P (INPUT|OUTPUT) DROP/.test(rules())) {
    note("host still isolated at exit — restoring the saved ruleset");
    for (const [t, saved] of [["iptables", savedRules.v4], ["ip6tables", savedRules.v6]] as const) {
      const restore = spawnSync(`${t}-restore`, { input: saved, encoding: "utf8" });
      if (restore.status !== 0) { ipt(t, ["-F"]); for (const c of ["INPUT", "OUTPUT", "FORWARD"]) ipt(t, ["-P", c, "ACCEPT"]); }
    }
  }
  try { rmSync(dir, { recursive: true, force: true }); } catch {}
  await db.end().catch(() => undefined);
}

try {
  console.log(`\nubuntu-agent-end-to-end against ${BASE} (run ${RUN}, host ${HOST}, uid ${process.getuid?.()})`);
  ok(process.getuid?.() === 0 && ipt("iptables", ["-S"]).status === 0, "running as root with iptables available (the agent's own requirements for isolation)");
  const login = await api("/api/auth/login", { method: "POST", json: { email: EMAIL, password: PASSWORD } });
  ok(login.status === 200, `signed in as ${EMAIL} (${login.status})`);
  const EULA_VERSION = /export const EULA_VERSION = "([^"]+)"/.exec(readFileSync(join(REPO, "client/src/components/EulaModal.tsx"), "utf8"))?.[1] ?? "2.0";
  await api("/api/auth/accept-eula", { method: "POST", json: { version: EULA_VERSION } }).catch(() => {});
  const me = await api("/api/auth/user"); const tenantId: string = me.json?.tenantId ?? me.json?.user?.tenantId; ok(!!tenantId, `tenant resolved (${tenantId})`);

  console.log("\n1. the real agent enrols with its own hostname and heartbeats");
  const ag = await api("/api/agents", { method: "POST", json: { name: `ubuntu-agent-${RUN}`, type: "endpoint", hostname: HOST } });
  const agentKey: string = ag.json?.apiKey; agentId = ag.json?.id;
  ok(ag.status === 201 && !!agentKey && !!agentId, `POST /api/agents → ${ag.status}, id ${agentId}`);
  const cfg = await api(`/api/agents/${agentId}/config`, { method: "PATCH", json: { enableLiveQuery: true, enableActiveResponse: true, actionPollSecs: 10, queryPollSecs: 10 } });
  ok(cfg.status < 300 && /enableActiveResponse":true/.test(cfg.text) && /enableLiveQuery":true/.test(cfg.text), `live query and active response enabled via PATCH /api/agents/:id/config (${cfg.status})`);
  const manifest = readFileSync(join(REPO, "server/agentInstaller.ts"), "utf8").match(/export const RUNTIME_JS = \[([^\]]*)\]/)![1].match(/"([^"]+)"/g)!.map((s) => s.replace(/"/g, ""));
  for (const f of manifest) copyFileSync(join(REPO, "agent", f), join(dir, f));
  child = spawn(process.execPath, ["exsiem-agent.js"], { cwd: dir, env: { ...process.env, EXSIEM_URL: BASE, EXSIEM_API_KEY: agentKey, EXSIEM_AGENT_NAME: `ubuntu-agent-${RUN}`, AGENT_HOSTNAME: HOST, ENABLE_ACTIVE_RESPONSE: "true", ACTION_POLL_SECS: "10", QUERY_POLL_SECS: "10", EXSIEM_HEARTBEAT_INTERVAL: "2", EXSIEM_SELFUPDATE: "0", EXSIEM_SERVICE_MANAGED: "0" }, stdio: ["ignore", "pipe", "pipe"] });
  child.stdout!.on("data", (b) => agentLog.push(String(b))); child.stderr!.on("data", (b) => agentLog.push(String(b)));
  let online = false; let rec: any = null; const t1 = Date.now();
  while (Date.now() - t1 < 60000 && !online) { await sleep(2000); const g = await api(`/api/agents/${agentId}`); rec = g.json; if (g.status < 300 && (rec?.status === "online" || rec?.status === "active") && (rec?.lastHeartbeat || rec?.lastHeartbeatAt || rec?.lastSeen)) online = true; }
  ok(online, `the agent is online (status ${rec?.status ?? "?"})`);
  ok(rec?.hostname === HOST, `…and reports the hostname it was given (${rec?.hostname})`);
  if (!online) note(`agent output tail: ${agentLog.join("").slice(-600).replace(/\s+/g, " ")}`);

  const queryDone = async (batchId: string, ms = 60000): Promise<any> => {
    const t = Date.now();
    while (Date.now() - t < ms) { const r = await db.query(`SELECT status, row_count FROM agent_queries WHERE query_batch_id = $1 AND agent_id = $2`, [batchId, agentId]); const q = r.rows[0]; if (q && ["completed", "failed", "expired"].includes(q.status)) return q; await sleep(2000); }
    return null;
  };
  const events = async () => (await db.query(`SELECT message FROM security_logs WHERE tenant_id = $1 AND category = 'agent_query_pack' AND message LIKE $2 ORDER BY timestamp`, [tenantId, `%${VICTIM}%`])).rows.map((r: any) => String(r.message));
  const waitEvents = async (pred: (m: string[]) => boolean, ms = 45000) => { const t = Date.now(); let m: string[] = []; while (Date.now() - t < ms) { m = await events(); if (pred(m)) return m; await sleep(2000); } return m; };

  console.log("\n2. a query pack sees a process appear and vanish on the host");
  const pk = await api("/api/agent-query-packs", { method: "POST", json: { name: `Processes ${RUN}`, queryType: "processes", params: {}, targetSpec: { mode: "all" }, intervalSecs: 60, severity: "high", emitEvents: true, emitRemoved: true } });
  ok(pk.status === 201 && pk.json?.id, `pack created (${pk.status})`);
  const run1 = await api(`/api/agent-query-packs/${pk.json.id}/run`, { method: "POST" });
  ok(run1.status === 201 && run1.json?.totalTargets >= 1, `run 1 fanned out to ${run1.json?.totalTargets} agent(s)`);
  const q1 = await queryDone(run1.json?.batchId);
  ok(q1?.status === "completed" && q1.row_count > 0, `the agent answered run 1 with ${q1?.row_count ?? "?"} processes (the baseline)`);
  // The victim is a renamed copy of the node running this test, idling: its comm
  // (what pkill -x matches) is the file name, and node runs whatever it is called.
  // A renamed /bin/sleep stopped working on Ubuntu 26.04, whose coreutils are
  // uutils — ONE multicall binary that picks the utility from its own name — so
  // `exv… 600` printed "600: function/utility not found" and exited at once.
  copyFileSync(process.execPath, join(dir, VICTIM));
  victim = spawn(join(dir, VICTIM), ["-e", "setInterval(() => {}, 1 << 30)"], { stdio: ["ignore", "ignore", "pipe"], env: { PATH: process.env.PATH ?? "" } });
  let victimErr = ""; victim.stderr?.on("data", (d) => { victimErr += String(d); });
  await sleep(500);
  ok(victim.pid! > 0 && alive(victim.pid!), `a victim process is running: ${VICTIM} pid ${victim.pid}${alive(victim.pid!) ? "" : ` — it exited: ${JSON.stringify(victimErr.slice(-200))}`}`);
  const run2 = await api(`/api/agent-query-packs/${pk.json.id}/run`, { method: "POST" });
  const q2 = await queryDone(run2.json?.batchId);
  const ev2 = await waitEvents((m) => m.some((x) => /new processes/.test(x)));
  ok(q2?.status === "completed" && ev2.some((m) => /new processes on .*: cmd=.*exv/.test(m)), `run 2 reported it as a new process: "${ev2.find((m) => /new processes/.test(m))?.slice(0, 120) ?? "(no event)"}"`);
  const siem = await api(`/api/siem/logs?search=${encodeURIComponent(VICTIM)}&limit=20`);
  ok(siem.status < 300 && siem.text.includes("agent_query_pack"), "…and the event is searchable in the SIEM under category agent_query_pack");

  console.log("\n3. a SOAR kill_process step reaches the agent and the process dies");
  const [pb] = (await db.query(`INSERT INTO soar_playbooks (tenant_id, name, description, category, trigger_type, is_enabled) VALUES ($1, $2, 'ubuntu agent lane', 'test', 'manual', true) RETURNING id`, [tenantId, `Kill ${VICTIM}`])).rows;
  await db.query(`INSERT INTO soar_playbook_steps (playbook_id, step_order, name, action_type, action_config, on_success, on_failure, timeout_seconds) VALUES ($1, 1, 'kill', 'kill_process', $2, 'continue', 'stop', 60)`, [pb.id, JSON.stringify({ hostname: HOST, processName: VICTIM })]);
  const ex = await api(`/api/soar/playbooks/${pb.id}/execute`, { method: "POST", json: { triggerSource: "manual", inputData: { hostname: HOST } } });
  ok(ex.status < 300, `POST /api/soar/playbooks/:id/execute → ${ex.status} ${ex.text.slice(0, 100)}`);
  let killAct: any = null; const t3 = Date.now();
  while (Date.now() - t3 < 60000 && !(killAct && ["completed", "failed", "expired"].includes(killAct.status))) { await sleep(2000); const acts = await api(`/api/agents/${agentId}/actions`); killAct = (acts.json ?? []).find((a: any) => a.actionType === "kill_process") ?? null; }
  ok(killAct?.status === "completed", `the agent executed the signed kill_process action (${killAct?.status ?? "no action seen"}${killAct?.result ? ` — ${JSON.stringify(killAct.result).slice(0, 120)}` : ""})`);
  ok(!alive(victim.pid!), `…and ${VICTIM} (pid ${victim.pid}) is dead`);
  ok(/SOAR playbook "Kill /.test(String(killAct?.reason)), `the action's audit reason names the playbook ("${killAct?.reason}")`);
  const run3 = await api(`/api/agent-query-packs/${pk.json.id}/run`, { method: "POST" });
  await queryDone(run3.json?.batchId);
  const ev3 = await waitEvents((m) => m.some((x) => /gone processes/.test(x)));
  ok(ev3.some((m) => /gone processes on .*: cmd=.*exv/.test(m)), `run 3 reported it gone: "${ev3.find((m) => /gone processes/.test(m))?.slice(0, 120) ?? "(no event)"}"`);
  // The pack targets every agent and runs every minute: left behind, it sends
  // each later agent in this tenant a stream of new/gone process events.
  const del = await api(`/api/agent-query-packs/${pk.json.id}`, { method: "DELETE" });
  ok(del.status < 300, `the pack is deleted once its runs are checked (${del.status})`);

  console.log("\n4. the AI investigator asks the host over MCP and the agent answers");
  // manage:config is what a live query needs on a scoped key (AC-02,
  // server/lib/agentCapabilityScopes.ts): POST /api/agents/:id/queries is a read
  // of /api/agents AND a write, and manage:config is the one scope that is both.
  // Without it the MCP server does not offer agent_live_query at all.
  const keyRes = await api("/api/api-keys", { method: "POST", json: { name: `mcp-admin-${RUN}`, scopes: ["use:ai", "manage:ai", "respond:actions", "manage:config", "read:agents", "read:logs"] } });
  const mcpKey = JSON.stringify(keyRes.json ?? {}).match(/"(?:key|apiKey|rawKey|plaintext|token)":"([^"]+)"/)?.[1];
  ok(keyRes.status < 300 && !!mcpKey, `an admin API key with use:ai is minted (${keyRes.status})`);
  const mcp = async (id: number, name: string, args: Record<string, unknown>) => api("/api/mcp", { method: "POST", auth: `Bearer ${mcpKey}`, headers: { accept: "application/json, text/event-stream" }, json: { jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } } });
  const listed = await api("/api/mcp", { method: "POST", auth: `Bearer ${mcpKey}`, headers: { accept: "application/json, text/event-stream" }, json: { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} } });
  ok(listed.status < 300 && /"name":"agent_live_query"/.test(listed.text) && /"name":"isolate_host"/.test(listed.text), "tools/list offers agent_live_query and isolate_host to the admin key (side effects on)");
  const lq = await mcp(2, "agent_live_query", { hostname: HOST, queryType: "processes", waitSecs: 60, reason: "ubuntu agent lane: what is running" });
  const lqText = JSON.stringify(lq.json?.result ?? lq.json ?? {});
  const sc: any = lq.json?.result?.structuredContent?.data ?? {};
  ok(lq.status < 300 && !lq.json?.result?.isError && /"answered":true/.test(lqText), `agent_live_query answered through the real agent (${lq.status}) ${lqText.slice(0, 150)}`);
  ok((sc.rowCount ?? 0) > 0 && Array.isArray(sc.rows) && sc.rows.some((r: any) => /node/.test(JSON.stringify(r))), `…and the real process list came back into the investigation (${sc.rowCount ?? 0} rows), the agent's own node process among them`);

  console.log("\n5. the AI investigator isolates the host over MCP; the agent writes real iptables rules; the lease and alert are recorded; unisolate restores");
  ok(!/-P INPUT DROP/.test(rules()), "before: the host is not isolated");
  const iso = await mcp(3, "isolate_host", { hostname: HOST, reason: "ubuntu agent lane: C2 beacon confirmed", minutes: 5 });
  const isoText = JSON.stringify(iso.json?.result ?? iso.json ?? {});
  ok(iso.status < 300 && !iso.json?.result?.isError && /isolated via agent/.test(isoText), `isolate_host accepted and routed to the agent (${iso.status}) ${isoText.slice(0, 160)}`);
  let isolated = false; const t5 = Date.now();
  while (Date.now() - t5 < 60000 && !isolated) { await sleep(2000); isolated = /-P INPUT DROP/.test(rules()) && /-P OUTPUT DROP/.test(rules()); }
  const r5 = rules();
  ok(isolated, `the agent isolated the host: INPUT and OUTPUT policies are DROP (${r5.split("\n").filter((l) => l.startsWith("-P")).join(" ")})`);
  const siemPort = new URL(BASE).port || (BASE.startsWith("https:") ? "443" : "80");
  ok(new RegExp(`--dport ${siemPort}\\b`).test(r5) && /-A OUTPUT -o lo -j ACCEPT/.test(r5), `…keeping the SIEM link (port ${siemPort}) and loopback`);
  const still = await api(`/api/agents/${agentId}`);
  ok(still.status === 200 && still.json?.hostname === HOST, "…and the SIEM link survives: the API still answers while isolated");
  let isoAct: any = null; const t6 = Date.now();
  while (Date.now() - t6 < 30000 && isoAct?.status !== "completed") { await sleep(2000); const acts = await api(`/api/agents/${agentId}/actions`); isoAct = (acts.json ?? []).find((a: any) => a.actionType === "isolate_host") ?? null; }
  ok(isoAct?.status === "completed" && /AI investigator/.test(String(isoAct?.reason)), `the agent reported the isolate_host action completed, reason "${String(isoAct?.reason).slice(0, 80)}"`);
  const lease = await db.query(`SELECT verb, target, via, expires_at, lifted_at FROM containment_leases WHERE tenant_id = $1 AND target = $2 ORDER BY created_at DESC LIMIT 1`, [tenantId, HOST]);
  const leaseMin = lease.rows[0] ? Math.round((new Date(lease.rows[0].expires_at).getTime() - Date.now()) / 60000) : null;
  ok(lease.rows.length === 1 && lease.rows[0].via === "agent" && lease.rows[0].lifted_at === null && leaseMin !== null && leaseMin >= 4 && leaseMin <= 5, `a 5-minute lease is recorded (lifts in ~${leaseMin} min via ${lease.rows[0]?.via})`);
  const al = await api(`/api/siem/alerts?limit=50`);
  ok(al.status < 300 && al.text.includes(`Host Isolation: ${HOST}`), "the critical alert says the host was isolated and when it lifts");
  const un = await api(`/api/agents/${agentId}/actions`, { method: "POST", json: { actionType: "unisolate_host", params: {}, reason: "ubuntu agent lane: lift the isolation" } });
  ok(un.status < 300, `unisolate_host queued through the manual route (${un.status})`);
  let restored = false; const t7 = Date.now();
  while (Date.now() - t7 < 60000 && !restored) { await sleep(2000); restored = !/-P (INPUT|OUTPUT) DROP/.test(rules()); }
  ok(restored, `the agent restored the previous ruleset (${rules().split("\n").filter((l) => l.startsWith("-P")).join(" ")})`);
} finally {
  await cleanup();
}
console.log(`\n${failed ? "✗" : "✓"} ubuntu-agent-end-to-end: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);

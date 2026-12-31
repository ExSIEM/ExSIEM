/** ExSIEM — release regression test. */
/**
 * The Windows agent, installed the way an administrator installs it, against a
 * running ExSIEM server, doing what the agent promises on a real Windows host:
 *
 *   1. the console creates the agent and its features are switched on centrally
 *      (PATCH /api/agents/:id/config) before anything is installed;
 *   2. ExSIEMAgent.exe is downloaded from the server's own installer route
 *      (GET /api/agents/:id/installer?os=windows-exe — the server builds it),
 *      run with no arguments, and installs itself as the SYSTEM scheduled task;
 *   3. it enrols with the machine's own hostname and heartbeats;
 *   4. Windows Event Log: an Application event and a failed logon (4625) written
 *      on this host arrive in the SIEM;
 *   5. process telemetry (4688): a uniquely named process started here arrives;
 *   6. persistence: a Run-key value added here is reported;
 *   7. file integrity: a file written under a watched directory is reported;
 *   8. deception: a connection to a decoy port becomes a critical alert and an
 *      endpoint honeypot in the Deception dashboard; touching a canary file does
 *      the same;
 *   9. live query: the console asks the host for its processes and gets rows;
 *  10. active response: kill_process kills a process; block_ip writes a Windows
 *      Firewall rule and unblock_ip removes it;
 *  11. --uninstall removes the task, the process and the install directory.
 *
 * Isolation (isolate_host) is NOT exercised: on a CI runner it would cut the
 * runner's own connection to GitHub. Its command plan is pinned by
 * tests/agent-actions*.test.ts.
 *
 * On Linux the same script runs the agent's JavaScript directly (no installer,
 * no Windows-only steps) so the harness itself can be debugged without a
 * Windows machine; every Windows-only step is reported as skipped there.
 *
 * usage: DATABASE_URL=… npx tsx tests/windows-agent-end-to-end.test.ts <base-url> <server-log>
 *        against a running server on a fresh database; the first admin is
 *        registered with the bootstrap token read from <server-log>.
 */
import { spawn, spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, appendFileSync } from "node:fs";
import { connect, createServer as createNetServer } from "node:net";
import { hostname, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";

const [BASE, SERVER_LOG] = process.argv.slice(2).filter((a) => !a.startsWith("--"));
if (!BASE || !SERVER_LOG || !process.env.DATABASE_URL) {
  console.log("usage: DATABASE_URL=… npx tsx tests/windows-agent-end-to-end.test.ts <base-url> <server-log>");
  process.exit(2);
}
const IS_WIN = process.platform === "win32";
const REPO = join(dirname(fileURLToPath(import.meta.url)), "..");
const STARTED = Date.now();
const RUN = STARTED.toString(36);
const MARK = `exsiem-e2e-${RUN}`;
const EMAIL = "winagent@local.test";
const PASSWORD = "WinAgentLane1234!";
let passed = 0, failed = 0, skipped = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const skip = (m: string) => { skipped++; console.log(`  - skipped: ${m}`); };
const note = (m: string) => console.log(`  · ${m}`);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const db = new pg.Pool({ connectionString: process.env.DATABASE_URL });

let cookie = "";
async function api(path: string, init: RequestInit & { json?: unknown } = {}) {
  const headers: Record<string, string> = { ...(init.headers as Record<string, string> ?? {}) };
  if (init.json !== undefined) headers["content-type"] = "application/json";
  if (cookie) headers["cookie"] = cookie;
  const res = await fetch(`${BASE}${path}`, { ...init, headers, body: init.json !== undefined ? JSON.stringify(init.json) : init.body });
  const sc = res.headers.getSetCookie?.() ?? [];
  if (sc.length) cookie = sc.map((c) => c.split(";")[0]).join("; ");
  const buf = Buffer.from(await res.arrayBuffer());
  const text = buf.toString("utf8"); let json: any = null; try { json = JSON.parse(text); } catch { /* not JSON */ }
  return { status: res.status, json, text, buf, headers: res.headers };
}
/** Poll until fn returns a truthy value or ms elapse; returns the last value. */
async function waitFor<T>(fn: () => Promise<T>, ms: number, every = 3000): Promise<T> {
  const t = Date.now(); let v = await fn();
  while (!v && Date.now() - t < ms) { await sleep(every); v = await fn(); }
  return v;
}
const run = (cmd: string, args: string[]) => {
  const r = spawnSync(cmd, args, { encoding: "utf8", windowsHide: true });
  return { code: r.status, out: `${r.stdout ?? ""}${r.stderr ?? ""}`.trim() };
};
const ps = (script: string) => run("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script]);

let tenantId = "";
/** Events of this tenant whose whole row (message, source, payload…) mentions `needle`. */
async function eventsMentioning(needle: string, extra = ""): Promise<any[]> {
  const r = await db.query(
    `SELECT s.source, s.category, s.level, s.message FROM security_logs s
      WHERE s.tenant_id = $1 AND to_jsonb(s)::text ILIKE $2 AND s.timestamp >= $3 ${extra} ORDER BY s.timestamp DESC LIMIT 20`,
    [tenantId, `%${needle}%`, new Date(STARTED - 60_000)]);
  return r.rows;
}
// On the first event that does not arrive, say where the pipeline stands: what
// arrived, how far behind the newest arrival is, and the agent's own counters.
let diagnosed = false;
async function diagnosePipeline(what: string) {
  if (diagnosed) return;
  diagnosed = true;
  try {
    const r = await db.query(
      `SELECT s.source, count(*)::int AS n, max(s.timestamp) AS newest FROM security_logs s
        WHERE s.tenant_id = $1 AND s.timestamp >= $2 GROUP BY s.source ORDER BY n DESC LIMIT 15`, [tenantId, new Date(STARTED - 60_000)]);
    const total = r.rows.reduce((n: number, x: any) => n + x.n, 0);
    const newest = r.rows.reduce((m: number, x: any) => Math.max(m, new Date(x.newest).getTime()), 0);
    note(`pipeline at "${what}": ${total} events stored since the lane began, newest stamped ${newest ? Math.round((Date.now() - newest) / 1000) + "s ago" : "never"}; by source: ${r.rows.map((x: any) => `${x.source}=${x.n}`).join(", ")}`);
  } catch (e: any) { note(`pipeline query failed: ${e.message}`); }
  // The server's own speed, measured from here: three 100-event batches from a
  // throwaway agent, timed. ~150 ms each on a Linux workstation.
  try {
    const probe = await api("/api/agents", { method: "POST", json: { name: `probe-${RUN}`, type: "endpoint", hostname: `probe-${RUN}` } });
    const key = probe.json?.apiKey;
    if (key) {
      const auth = { authorization: `Bearer ${key}` };
      await api("/api/agents/register", { method: "POST", headers: auth, json: { hostname: `probe-${RUN}`, os: "windows", version: "probe" } });
      const times: string[] = [];
      for (let b = 0; b < 3; b++) {
        const batch = Array.from({ length: 100 }, (_, i) => ({ message: `exec: probe${b}-${i}.exe`, source: "process-exec", level: "info", category: "process", hostname: `probe-${RUN}`, timestamp: new Date().toISOString(), metadata: { pid: i, comm: `probe${i}.exe` } }));
        const t = Date.now();
        const r = await api("/api/agents/logs", { method: "POST", headers: auth, json: batch });
        times.push(`${Date.now() - t}ms/${r.status}`);
      }
      note(`the server takes, per 100-event agent batch sent from here: ${times.join(" ")}`);
      await api(`/api/agents/${probe.json.id}`, { method: "DELETE" }).catch(() => undefined);
    }
  } catch (e: any) { note(`server probe failed: ${e.message}`); }
  if (IS_WIN) {
    try { const st = JSON.parse(readFileSync(join(INSTALL_DIR, "status.json"), "utf8")); note(`agent status.json: sent=${st.eventsSent} queued=${st.eventsQueued} dropped=${st.eventsDropped} deliveryMs(avg/max)=${st.deliveryMsAvg}/${st.deliveryMsMax} loopLagMax=${st.loopLagMaxMs}ms lastContact=${st.lastContactAt} lastFailure=${st.lastFailure ?? "none"}`); } catch (e: any) { note(`status.json unreadable: ${e.message}`); }
    try { const lg = readFileSync(join(INSTALL_DIR, "agent.log"), "utf8").split("\n").filter(Boolean).slice(-15).join(" ⏎ "); note(`agent.log: ${lg.slice(-1500)}`); } catch (e: any) { note(`agent.log unreadable: ${e.message}`); }
  }
}
const show = (rows: any[]) => rows.slice(0, 2).map((r) => `[${r.source}/${r.category}/${r.level}] ${String(r.message).slice(0, 110)}`).join(" | ") || "(none)";

// ── Where things live on this host ──────────────────────────────────────────
const work = mkdtempSync(join(tmpdir(), "exsiem-win-e2e-"));
const FIM_DIR = IS_WIN ? `C:\\ProgramData\\exsiem-e2e-fim-${RUN}` : join(work, "fim");
const CANARY = IS_WIN ? `C:\\ProgramData\\exsiem-e2e-canary-${RUN}\\passwords.txt` : join(work, "canary", "passwords.txt");
// A port the OS says is free, so this lane can run beside another copy of the
// suite (tests/tests-bind-ephemeral-ports.test.ts).
const DECOY_PORT: number = await new Promise((resolve, reject) => {
  const probe = createNetServer();
  probe.once("error", reject);
  probe.listen(0, "127.0.0.1", () => { const p = (probe.address() as any).port; probe.close(() => resolve(p)); });
});
const RUN_KEY = "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const RUN_VALUE = `ExsiemE2E${RUN}`;
const INSTALL_DIR = join(process.env.ProgramFiles || "C:\\Program Files", "ExSIEM Agent");
const EXE = join(INSTALL_DIR, "ExSIEMAgent.exe");
let linuxAgent: ReturnType<typeof spawn> | undefined;
const agentOut: string[] = [];
const victims: ReturnType<typeof spawn>[] = [];

async function cleanup(): Promise<void> {
  for (const v of victims) { try { v.kill(); } catch { /* gone */ } }
  if (IS_WIN) {
    run("reg", ["delete", RUN_KEY, "/v", RUN_VALUE, "/f"]);
    run("netsh", ["advfirewall", "firewall", "delete", "rule", "name=ExSIEM Block 192.0.2.77"]);
    if (existsSync(EXE)) run(EXE, ["--uninstall"]);
    for (const d of [FIM_DIR, dirname(CANARY)]) { try { rmSync(d, { recursive: true, force: true }); } catch { /* best effort */ } }
  }
  try { linuxAgent?.kill("SIGTERM"); } catch { /* gone */ }
  try { rmSync(work, { recursive: true, force: true }); } catch { /* best effort */ }
  await db.end().catch(() => undefined);
}

try {
  console.log(`\nwindows-agent-end-to-end against ${BASE} on ${process.platform} (run ${RUN}, host ${hostname()})`);

  // ── 0. a first admin, as a new installation gets one ────────────────────────
  const logText = () => { try { return readFileSync(SERVER_LOG, "utf8").replace(/\x1b\[[0-9;]*m/g, ""); } catch { return ""; } };
  // A rerun against the same server finds the admin already there.
  const already = (await api("/api/auth/login", { method: "POST", json: { email: EMAIL, password: PASSWORD } })).status === 200;
  if (!already) {
    // What the registration page does first: GET setup-status is what makes the
    // server issue (and print) the one-time token on a fresh install.
    await api("/api/auth/setup-status");
    let token = await waitFor(async () => /FIRST-ADMIN BOOTSTRAP TOKEN[^\n]*\n+\s*(\S+)/.exec(logText())?.[1] ?? "", 20000, 1000);
    if (!token) {
      // On windows-latest the server's stderr (where the token is printed) reaches
      // a redirected file only when the process exits. The lane is not testing the
      // banner (tests/first-run-journey.mjs is), so it sets a token of its own
      // through the same stored hash the server checks.
      const hashed = await waitFor(async () => (await db.query(`SELECT 1 FROM system_settings WHERE key = 'first_admin_bootstrap_token_hash'`)).rowCount, 60000, 1000);
      token = `lane-${RUN}-bootstrap`;
      const bcrypt = (await import("bcrypt")).default;
      await db.query(`UPDATE system_settings SET value = $1 WHERE key = 'first_admin_bootstrap_token_hash'`, [await bcrypt.hash(token, 12)]);
      note(`the token banner was not in ${SERVER_LOG} after 20 s (${logText().length} bytes); set a lane token through the stored hash (row present: ${!!hashed})`);
    }
    ok(!!token, `a first-admin bootstrap token is available`);
    const reg = await api("/api/auth/register", { method: "POST", json: { email: EMAIL, password: PASSWORD, firstName: "Win", lastName: "Agent", bootstrapToken: token } });
    ok(reg.status < 300, `the first admin registers (${reg.status}${reg.status >= 300 ? ` ${reg.text.slice(0, 120)}` : ""})`);
  }
  const login = await api("/api/auth/login", { method: "POST", json: { email: EMAIL, password: PASSWORD } });
  ok(login.status === 200, `signed in (${login.status})`);
  const EULA_VERSION = /export const EULA_VERSION = "([^"]+)"/.exec(readFileSync(join(REPO, "client/src/components/EulaModal.tsx"), "utf8"))?.[1] ?? "2.0";
  await api("/api/auth/accept-eula", { method: "POST", json: { version: EULA_VERSION } }).catch(() => undefined);
  const me = await api("/api/auth/user");
  tenantId = me.json?.tenantId ?? me.json?.user?.tenantId ?? "";
  ok(!!tenantId, `tenant resolved (${tenantId})`);

  // ── 1. the agent is created in the console and configured centrally ─────────
  console.log("\n1. the console creates the agent and switches its features on centrally");
  const HOST = IS_WIN ? (process.env.COMPUTERNAME || hostname()) : `linux-lane-${RUN}`;
  const ag = await api("/api/agents", { method: "POST", json: { name: `win-e2e-${RUN}`, type: "endpoint", hostname: HOST } });
  const agentId: string = ag.json?.id;
  ok(ag.status === 201 && !!agentId, `POST /api/agents → ${ag.status}, id ${agentId}`);
  const config = {
    enableFim: true, enableFimRealtime: true, fimPaths: [FIM_DIR], fimIntervalSecs: 30,
    enableWinEventLog: true, winlogChannels: ["Application", "Security", "System"], winlogPollSecs: 15,
    enableProcessExec: true, procExecPollSecs: 2,
    enablePersistence: true, persistPollSecs: 30,
    enableDecoy: true, decoyPorts: `${DECOY_PORT}=telnet`, decoyFiles: CANARY,
    enableLiveQuery: true, queryPollSecs: 10,
    enableActiveResponse: true, actionPollSecs: 10,
  };
  const cfg = await api(`/api/agents/${agentId}/config`, { method: "PATCH", json: config });
  ok(cfg.status < 300, `PATCH /api/agents/:id/config accepted the feature set (${cfg.status}${cfg.status >= 300 ? ` ${cfg.text.slice(0, 200)}` : ""})`);

  // ── 2. install ──────────────────────────────────────────────────────────────
  console.log("\n2. the agent is installed");
  if (IS_WIN) {
    // The audit policy a Windows administrator turns on for 4625 and 4688; the
    // runner ships with neither, and the agent can only read what Windows logs.
    for (const sub of ["Logon", "Process Creation"]) {
      const a = run("auditpol", ["/set", `/subcategory:${sub}`, "/success:enable", "/failure:enable"]);
      ok(a.code === 0, `auditpol: ${sub} auditing on (${a.out.split("\n")[0]})`);
    }
    run("reg", ["add", "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit", "/v", "ProcessCreationIncludeCmdLine_Enabled", "/t", "REG_DWORD", "/d", "1", "/f"]);

    const t0 = Date.now();
    const dl = await api(`/api/agents/${agentId}/installer?os=windows-exe`);
    ok(dl.status === 200 && dl.buf.length > 1_000_000 && dl.buf.subarray(0, 2).toString() === "MZ",
      `GET /api/agents/:id/installer?os=windows-exe → ${dl.status}, ${dl.buf.length} bytes, built by the server in ${Math.round((Date.now() - t0) / 1000)} s${dl.status !== 200 ? ` — ${dl.text.slice(0, 300)}` : ""}`);
    if (dl.status !== 200 || dl.buf.subarray(0, 2).toString() !== "MZ") throw new Error("no executable to install — the download above failed");
    const downloaded = join(work, "ExSIEMAgent.exe");
    writeFileSync(downloaded, dl.buf);
    const inst = await new Promise<{ code: number | null; out: string }>((resolve) => {
      // The setup window, for real: --gui opens it, and EXSIEM_UI_AUTOTEST makes
      // it press Install (with the status icon ticked) and close itself when the
      // installer is done, printing what it showed as GUI-… lines.
      const c = spawn(downloaded, ["--gui"], { stdio: ["ignore", "pipe", "pipe"], windowsHide: true, env: { ...process.env, EXSIEM_UI_AUTOTEST: "1", EXSIEM_UI_AUTOTEST_TRAY: "1" } });
      let out = ""; c.stdout.on("data", (d) => { out += d; }); c.stderr.on("data", (d) => { out += d; });
      const t = setTimeout(() => { try { c.kill(); } catch { /* gone */ } }, 300_000);
      c.on("close", (code) => { clearTimeout(t); resolve({ code, out }); });
    });
    ok(inst.code === 0 && /DONE — this endpoint is installed and talking to ExSIEM/.test(inst.out),
      `running the downloaded ExSIEMAgent.exe installs it (exit ${inst.code}): ${inst.out.trim().split("\n").filter(Boolean).slice(-4).join(" / ")}`);
    ok(/GUI-SHOWN-FORM/.test(inst.out), `the setup window was shown (not the console fallback): ${inst.out.split("\n").filter((l) => /^GUI-|setup window/.test(l)).join(" / ").slice(0, 300) || "no GUI- lines"}`);
    ok(/GUI-DONE ok=True verdict=Installed and confirmed/.test(inst.out), `…and ended on the confirmed verdict: ${(/GUI-DONE[^\n]*/.exec(inst.out) ?? ["(none)"])[0].slice(0, 200)}`);
    ok(/GUI-SHOWN lines=\d{2,}/.test(inst.out), `…having shown the installer's lines as they came (${(/GUI-SHOWN [^\n]*/.exec(inst.out) ?? ["(none)"])[0]})`);
    ok(/CONFIRMED by ExSIEM — agent id /.test(inst.out), `the installer finished only once ExSIEM answered the agent: ${(/CONFIRMED by ExSIEM[^\n]*/.exec(inst.out) ?? ["(no confirmation line)"])[0].slice(0, 160)}`);
    const task = ps("$t = Get-ScheduledTask -TaskName 'ExSIEM Agent' -ErrorAction Stop; \"$($t.State)|$($t.Principal.UserId)|$($t.Actions[0].Execute)\"");
    ok(/^Running\|.*SYSTEM.*\|.*ExSIEMAgent\.exe/i.test(task.out), `the "ExSIEM Agent" task runs the installed copy as SYSTEM (${task.out})`);

    // status.json: what the agent last heard, readable by signed-in users, secret-free.
    const statusPath = join(INSTALL_DIR, "status.json");
    const st = await waitFor(async () => { try { const j = JSON.parse(readFileSync(statusPath, "utf8")); return j.lastContactAt ? j : null; } catch { return null; } }, 60000, 2000);
    ok(st && st.agentId === agentId, `status.json names this agent (${st?.agentId} vs ${agentId}), last contact ${st?.lastContactAt}`);
    const stText = existsSync(statusPath) ? readFileSync(statusPath, "utf8") : "";
    ok(stText && !/apiKey|enrollToken|uninstallToken|exs_|decoy|canary/i.test(stText), "…and carries no credential and nothing about the decoys");
    const aclStatus = run("icacls", [statusPath]).out;
    ok(/BUILTIN\\Users:\(R\)/i.test(aclStatus) && !/BUILTIN\\Users:\([^)]*[FMW]/i.test(aclStatus), `…readable (not writable) by Users: ${aclStatus.split("\n").slice(0, 4).join(" | ").replace(/\s+/g, " ")}`);
    const aclCfg = run("icacls", [join(INSTALL_DIR, "agent-config.json")]).out;
    ok(!/BUILTIN\\Users/i.test(aclCfg), "agent-config.json stays SYSTEM and Administrators only");

    // The notification-area icon.
    const trayExe = join(INSTALL_DIR, "ExSIEMAgentTray.exe");
    const trayBytes = existsSync(trayExe) ? readFileSync(trayExe) : Buffer.alloc(0);
    const sub = trayBytes.length > 0x40 ? trayBytes.readUInt16LE(trayBytes.readUInt32LE(0x3c) + 24 + 68) : -1;
    ok(sub === 2, `ExSIEMAgentTray.exe is installed as a GUI-subsystem program, so no console opens at sign-in (subsystem ${sub})`);
    const aclTray = run("icacls", [trayExe]).out;
    ok(/BUILTIN\\Users:\(RX\)/i.test(aclTray), `…and signed-in users may run it (${aclTray.split("\n").slice(0, 4).join(" | ").replace(/\s+/g, " ")})`);
    const runKey = run("reg", ["query", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "/v", "ExSIEM Agent Tray"]).out;
    ok(/ExSIEMAgentTray\.exe/i.test(runKey), `it starts at every sign-in (HKLM Run: ${runKey.split("\n").find((l) => /REG_SZ/.test(l))?.trim() ?? "absent"})`);
    const selfTest = await new Promise<string>((resolve) => {
      const c = spawn(trayExe, [], { stdio: ["ignore", "pipe", "pipe"], windowsHide: true, env: { ...process.env, EXSIEM_UI_SELFTEST: "1" } });
      let out = ""; c.stdout.on("data", (d) => { out += d; }); c.stderr.on("data", (d) => { out += d; });
      const t = setTimeout(() => { try { c.kill(); } catch { /* gone */ } }, 60_000);
      c.on("close", () => { clearTimeout(t); resolve(out); });
      c.on("error", (e) => { clearTimeout(t); resolve(`spawn error: ${e.message}`); });
    });
    ok(/TRAY-SELFTEST state=ok rows=11 items=\d+ open=True/.test(selfTest), `the icon reads status.json, shows Connected, fills its status window and offers Open ExSIEM: ${selfTest.trim().slice(0, 220) || "(no output)"}`);

    // Settings → Apps.
    const arp = run("reg", ["query", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\ExSIEMAgent"]).out;
    ok(/DisplayName\s+REG_SZ\s+ExSIEM Agent/.test(arp) && /UninstallString[^\n]*--uninstall/.test(arp), `it is listed in Settings → Apps with an Uninstall that runs --uninstall (${arp.split("\n").filter((l) => /DisplayName|DisplayVersion|UninstallString/.test(l)).map((l) => l.trim()).join(" | ")})`);

    // --status reports the agent's own link, not only this command's.
    const stOut = run(EXE, ["--status"]).out;
    ok(/agent link\s+CONNECTED/.test(stOut), `--status reports the running agent's link to ExSIEM: ${(/agent link[^\n]*/.exec(stOut) ?? ["(none)"])[0].trim()}`);

    // The agent console: console.json is Administrators-only, --agent-console
    // prints its address, and the page's API answers with the key.
    const cjson = join(INSTALL_DIR, "console.json");
    const cAcl = existsSync(cjson) ? run("icacls", [cjson]).out : "";
    ok(existsSync(cjson) && !/BUILTIN\\Users|Everyone|Authenticated Users/i.test(cAcl), `console.json is in the install directory and signed-in users cannot read it (${cAcl.split("\n").slice(0, 3).join(" | ").replace(/\s+/g, " ").slice(0, 200)})`);
    const acOut = run(EXE, ["--agent-console"]).out;
    const link = /http:\/\/127\.0\.0\.1:(\d+)\/#t=([0-9a-f]{64})/.exec(acOut);
    ok(!!link, `ExSIEMAgent.exe --agent-console prints the console's address with its key: ${acOut.replace(/#t=[0-9a-f]{64}/, "#t=…").replace(/\s+/g, " ").slice(0, 200)}`);
    if (link) {
      const ov = await fetch(`http://127.0.0.1:${link[1]}/api/overview`, { headers: { Authorization: `Bearer ${link[2]}` } }).then(async (r) => ({ code: r.status, j: await r.json().catch(() => null) as any })).catch((e) => ({ code: 0, j: { error: String(e) } }));
      ok(ov.code === 200 && ov.j?.status?.connected === true && ov.j?.status?.platform === "win32" && (ov.j?.modules ?? []).some((m: any) => m.name === "Windows channels"),
        `the console's overview: ${ov.code}, connected ${ov.j?.status?.connected}, ${(ov.j?.modules ?? []).length} modules`);
      const noKey = await fetch(`http://127.0.0.1:${link[1]}/api/overview`).then((r) => r.status).catch(() => 0);
      ok(noKey === 401, `…and without the key it answers 401 (${noKey})`);
    }
  } else {
    // The harness on Linux: the same agent code, run directly with the key the
    // console returned when it created the agent.
    const key: string = ag.json?.apiKey ?? "";
    const manifest = readFileSync(join(REPO, "server/agentInstaller.ts"), "utf8").match(/export const RUNTIME_JS = \[([^\]]*)\]/)![1].match(/"([^"]+)"/g)!.map((s) => s.replace(/"/g, ""));
    for (const f of manifest) copyFileSync(join(REPO, "agent", f), join(work, f));
    linuxAgent = spawn(process.execPath, ["exsiem-agent.js"], { cwd: work, env: { ...process.env, EXSIEM_URL: BASE, EXSIEM_API_KEY: key, EXSIEM_AGENT_NAME: `win-e2e-${RUN}`, AGENT_HOSTNAME: HOST, EXSIEM_SELFUPDATE: "0", EXSIEM_SERVICE_MANAGED: "0" }, stdio: ["ignore", "pipe", "pipe"] });
    linuxAgent.stdout!.on("data", (b) => agentOut.push(String(b))); linuxAgent.stderr!.on("data", (b) => agentOut.push(String(b)));
    ok(!!key, "the agent runs from the repository's agent/*.js (Linux harness)");
  }
  const AGENT_ID = agentId;

  // ── 3. online ───────────────────────────────────────────────────────────────
  console.log("\n3. the agent enrols and heartbeats");
  const rec = await waitFor(async () => {
    const g = await api(`/api/agents/${AGENT_ID}`);
    return g.status < 300 && /^(online|active)$/.test(g.json?.status ?? "") ? g.json : null;
  }, 90000);
  ok(!!rec, `the agent is online (status ${rec?.status ?? "never online"})`);
  ok(String(rec?.hostname ?? "").toLowerCase() === HOST.toLowerCase(), `…reporting this machine's hostname (${rec?.hostname} vs ${HOST})`);
  if (!rec) note(`agent output: ${agentOut.join("").slice(-800).replace(/\s+/g, " ")}`);
  // The features armed at boot from the central config. Give the collectors a
  // first cycle (a decoy listener binds, the event-log cursor seeds at newest).
  await sleep(20000);

  // ── 4. Windows Event Log ────────────────────────────────────────────────────
  console.log("\n4. Windows Event Log events written here arrive in the SIEM");
  if (IS_WIN) {
    const ec = run("eventcreate", ["/T", "ERROR", "/ID", "901", "/L", "APPLICATION", "/SO", "ExSIEME2E", "/D", MARK]);
    ok(ec.code === 0, `eventcreate wrote an Application event carrying ${MARK} (${ec.out.split("\n")[0]})`);
    // The Application event itself, not the eventcreate.exe process start that names the same marker.
    const app = await waitFor(() => eventsMentioning(MARK).then((r) => { const x = r.filter((e: any) => e.source !== "process-exec"); return x.length ? x : null; }), 90000);
    ok(!!app, `the Application event arrived: ${show(app ?? [])}`);
    const badUser = `nouser${RUN}`;
    run("net", ["use", "\\\\127.0.0.1\\IPC$", `/user:${badUser}`, "wrong-password-e2e"]);
    // Wait for the LOGON event itself: the net.exe process start (process
    // telemetry) names the same user and usually arrives first.
    const isFailedLogon = (r: any) => r.source !== "process-exec" && /4625|fail/i.test(JSON.stringify(r));
    const fl = await waitFor(() => eventsMentioning(badUser).then((r) => r.some(isFailedLogon) ? r.filter(isFailedLogon) : null), 90000);
    ok(!!fl, `a failed logon (4625) for ${badUser} arrived: ${show(fl ?? [])}`);
  } else skip("Windows Event Log (Windows only)");

  // ── 5. process telemetry ────────────────────────────────────────────────────
  console.log("\n5. a process started here is reported with its command line");
  const PROC = `exv${RUN}`;
  const victimPath = join(work, IS_WIN ? `${PROC}.exe` : PROC);
  copyFileSync(process.execPath, victimPath);
  const startVictim = () => { const v = spawn(victimPath, ["-e", "setInterval(() => {}, 1 << 30)"], { stdio: "ignore", windowsHide: true }); victims.push(v); return v; };
  const v1 = startVictim();
  if (IS_WIN) {
    const pe = await waitFor(() => eventsMentioning(PROC).then((r) => r.length ? r : null), 90000);
    ok(!!pe, `the process ${PROC}.exe was reported: ${show(pe ?? [])}`);
    if (!pe) await diagnosePipeline(`the process ${PROC}.exe`);
    if (!pe) {
      // Say what DID arrive, so a miss is diagnosable from the log alone.
      const bySource = await db.query(
        `SELECT s.source, count(*)::int AS n, max(s.message) FILTER (WHERE s.source = 'process-exec') AS sample FROM security_logs s
          WHERE s.tenant_id = $1 AND s.timestamp >= $2 GROUP BY s.source ORDER BY n DESC LIMIT 12`, [tenantId, new Date(STARTED - 60_000)]);
      note(`events since the lane started, by source: ${bySource.rows.map((r: any) => `${r.source}=${r.n}`).join(", ") || "(none)"}`);
      const sample = bySource.rows.find((r: any) => r.source === "process-exec");
      if (sample) note(`a process-exec event: ${String(sample.sample).slice(0, 200)}`);
    }
  } else skip("process-creation telemetry (the Windows source is 4688/Sysmon)");

  // ── 6. persistence ──────────────────────────────────────────────────────────
  console.log("\n6. a Run-key autostart added here is reported");
  if (IS_WIN) {
    const ra = run("reg", ["add", RUN_KEY, "/v", RUN_VALUE, "/t", "REG_SZ", "/d", `C:\\Users\\Public\\${RUN_VALUE}.exe`, "/f"]);
    ok(ra.code === 0, `reg add ${RUN_KEY}\\${RUN_VALUE}`);
    const pr = await waitFor(() => eventsMentioning(RUN_VALUE).then((r) => r.length ? r : null), 120000);
    ok(!!pr, `the new autostart was reported: ${show(pr ?? [])}`);
    if (!pr) await diagnosePipeline("the new autostart");
  } else skip("Run-key persistence (Windows only)");

  // ── 7. file integrity ───────────────────────────────────────────────────────
  console.log("\n7. a file written under a watched directory is reported");
  mkdirSync(FIM_DIR, { recursive: true });
  const fimFile = join(FIM_DIR, `${MARK}.txt`);
  await sleep(3000);
  writeFileSync(fimFile, "first\n");
  await sleep(4000);
  appendFileSync(fimFile, "changed\n");
  const fim = await waitFor(() => eventsMentioning(`${MARK}.txt`).then((r) => r.length ? r : null), 120000);
  ok(!!fim, `the change to ${fimFile} was reported: ${show(fim ?? [])}`);
  if (!fim) await diagnosePipeline(`the change to ${fimFile}`);

  // ── 8. deception ────────────────────────────────────────────────────────────
  console.log("\n8. endpoint deception: a decoy port and a canary file");
  const bannerAndSend = await new Promise<string>((resolve) => {
    const s = connect(DECOY_PORT, "127.0.0.1");
    let got = "";
    s.on("data", (d) => { got += d.toString(); });
    s.on("connect", () => { setTimeout(() => s.write(`root ${MARK}\r\n`), 500); setTimeout(() => s.end(), 1500); });
    s.on("error", (e) => resolve(`error: ${e.message}`));
    s.on("close", () => resolve(got || "(connected, no banner)"));
    setTimeout(() => { s.destroy(); resolve(got || "(timeout)"); }, 8000);
  });
  ok(!/^error/.test(bannerAndSend), `the decoy listener on port ${DECOY_PORT} accepted a connection (${bannerAndSend.replace(/\s+/g, " ").slice(0, 60)})`);
  const dEv = await waitFor(() => eventsMentioning(String(DECOY_PORT), "AND s.category = 'deception'").then((r) => r.length ? r : null), 90000);
  // security_logs.level tops out at "error"; the severity that matters is the alert's, checked below.
  ok(!!dEv && dEv.some((r) => r.level === "error" && r.source === "decoy"), `the decoy hit is a deception event at the highest log level: ${show(dEv ?? [])}`);
  if (!dEv) await diagnosePipeline("the decoy hit");
  // The server creates the row on the first hit, then writes the alert and the
  // deception event, and only then counts the hit: wait for the count, not just
  // the row (read between the two, it showed "0 hit(s)" once on the runner).
  const readHp = async () => (await db.query(`SELECT name, honeypot_type, trigger_count FROM honeypots WHERE tenant_id = $1 AND lower(path) = lower($2)`, [tenantId, `agent://${HOST}/${DECOY_PORT}`])).rows[0] ?? null;
  const hp = (await waitFor(async () => { const r = await readHp(); return r && r.trigger_count >= 1 ? r : null; }, 60000)) ?? await readHp();
  ok(!!hp && hp.trigger_count >= 1, `…the trap registered itself as an endpoint honeypot (${hp ? `${hp.name}, ${hp.honeypot_type}, ${hp.trigger_count} hit(s)` : "no honeypot row"})`);
  const decoyAlert = await waitFor(async () => {
    const al = await api(`/api/siem/alerts?limit=100`);
    const list: any[] = Array.isArray(al.json) ? al.json : (al.json?.alerts ?? al.json?.data ?? []);
    return list.find((a) => /decoy|honeypot|deception/i.test(`${a.title} ${a.description} ${a.category}`) &&
      new Date(a.createdAt ?? a.timestamp ?? 0).getTime() >= STARTED - 5000) ?? null;
  }, 60000);
  ok(decoyAlert?.severity === "critical", `…and raised a critical alert (${decoyAlert ? `${decoyAlert.severity}: ${String(decoyAlert.title).slice(0, 90)}` : "no alert"})`);
  const canaryPlanted = await waitFor(async () => existsSync(CANARY), 30000, 1000);
  ok(canaryPlanted, `the canary file was planted at ${CANARY}`);
  if (canaryPlanted) {
    appendFileSync(CANARY, `touched ${MARK}\n`);
    const cEv = await waitFor(() => eventsMentioning("passwords.txt", "AND s.category = 'deception'").then((r) => r.length ? r : null), 90000);
    ok(!!cEv, `touching the canary is a deception event: ${show(cEv ?? [])}`);
    if (!cEv) await diagnosePipeline("touching the canary");
    const cHp = await waitFor(async () => (await db.query(`SELECT name, trigger_count FROM honeypots WHERE tenant_id = $1 AND honeypot_type = 'canary_file' AND path LIKE $2`, [tenantId, `agent-canary://${HOST}/%passwords.txt`])).rows.find((r: any) => r.trigger_count >= 1) ?? null, 60000);
    ok(!!cHp, `…and the agent's canary is registered as a triggered honeypot (${cHp ? `${cHp.name}, ${cHp.trigger_count} hit(s)` : "none"})`);
  }

  // ── 9. live query ───────────────────────────────────────────────────────────
  console.log("\n9. live query: the console asks the host what is running");
  const lq = await api(`/api/agents/${AGENT_ID}/queries`, { method: "POST", json: { queryType: "processes", params: {}, reason: "windows agent lane" } });
  ok(lq.status < 300, `POST /api/agents/:id/queries → ${lq.status}${lq.status >= 300 ? ` ${lq.text.slice(0, 160)}` : ""}`);
  const lqDone = await waitFor(async () => (await db.query(`SELECT status, row_count, result FROM agent_queries WHERE agent_id = $1 ORDER BY created_at DESC LIMIT 1`, [AGENT_ID])).rows.find((q: any) => ["completed", "failed", "expired"].includes(q.status)) ?? null, 90000);
  ok(lqDone?.status === "completed" && lqDone.row_count > 0, `the agent answered with ${lqDone?.row_count ?? "?"} processes (${lqDone?.status ?? "no answer"})`);
  ok(JSON.stringify(lqDone?.result ?? "").includes(PROC), `…and ${PROC} is among them`);

  // ── 10. active response ─────────────────────────────────────────────────────
  console.log("\n10. active response: kill a process, block and unblock an address");
  const actionDone = async (type: string) => waitFor(async () => {
    const acts = await api(`/api/agents/${AGENT_ID}/actions`);
    const a = (Array.isArray(acts.json) ? acts.json : []).find((x: any) => x.actionType === type);
    return a && ["completed", "failed", "expired"].includes(a.status) ? a : null;
  }, 90000);
  const alive = (pid: number) => { try { process.kill(pid, 0); return true; } catch { return false; } };
  ok(alive(v1.pid!), `${PROC} (pid ${v1.pid}) is running`);
  const kp = await api(`/api/agents/${AGENT_ID}/actions`, { method: "POST", json: { actionType: "kill_process", params: { pid: v1.pid }, reason: "windows agent lane: kill the test process" } });
  ok(kp.status < 300, `kill_process queued (${kp.status}${kp.status >= 300 ? ` ${kp.text.slice(0, 160)}` : ""})`);
  const kDone = await actionDone("kill_process");
  ok(kDone?.status === "completed", `the agent executed kill_process (${kDone?.status ?? "no result"}${kDone?.result ? ` — ${JSON.stringify(kDone.result).slice(0, 160)}` : ""})`);
  ok(!(await waitFor(async () => !alive(v1.pid!), 10000, 500)) === false, `…and ${PROC} is gone`);
  if (IS_WIN) {
    const bi = await api(`/api/agents/${AGENT_ID}/actions`, { method: "POST", json: { actionType: "block_ip", params: { ip: "192.0.2.77" }, reason: "windows agent lane: block a documentation address" } });
    ok(bi.status < 300, `block_ip queued (${bi.status})`);
    const bDone = await actionDone("block_ip");
    ok(bDone?.status === "completed", `the agent executed block_ip (${bDone?.status ?? "no result"}${bDone?.result?.message ? ` — ${bDone.result.message}` : ""})`);
    const rule = run("netsh", ["advfirewall", "firewall", "show", "rule", "name=all"]);
    ok(/192\.0\.2\.77/.test(rule.out), "…and Windows Firewall has a rule for 192.0.2.77");
    const ub = await api(`/api/agents/${AGENT_ID}/actions`, { method: "POST", json: { actionType: "unblock_ip", params: { ip: "192.0.2.77" }, reason: "windows agent lane: lift the block" } });
    ok(ub.status < 300, `unblock_ip queued (${ub.status})`);
    const uDone = await actionDone("unblock_ip");
    ok(uDone?.status === "completed", `the agent executed unblock_ip (${uDone?.status ?? "no result"})`);
    const rule2 = run("netsh", ["advfirewall", "firewall", "show", "rule", "name=all"]);
    ok(!/192\.0\.2\.77/.test(rule2.out), "…and the rule is gone");
  } else skip("block_ip / unblock_ip through Windows Firewall (Windows only)");

  // ── 10b. patch posture ──────────────────────────────────────────────────────
  // A new agent's first inventory starts a random 1–5 minutes after boot
  // (exsiem-schedule.js); on Windows it then waits for the Windows Update
  // search (up to 10 minutes on a first online scan, asynchronously).
  // Whether the runner's search succeeds is the runner's business: either a
  // result or the reason it failed must arrive, never silence.
  console.log("\n10b. inventory and Windows patch posture");
  const asset = await waitFor(async () => (await db.query(
    `SELECT metadata FROM network_assets WHERE tenant_id = $1 AND lower(hostname) = lower($2) AND metadata ? 'patches'`, [tenantId, HOST],
  )).rows[0]?.metadata ?? null, IS_WIN ? 16 * 60000 : 7 * 60000, 5000);
  ok(!!asset && Array.isArray(asset.packages) && asset.packages.length > 0, `the agent's inventory arrived (${asset ? `${asset.packages?.length ?? 0} programs` : "none"})`);
  if (IS_WIN) {
    const p = asset?.patches ?? {};
    ok(/^10\.0\.\d+\.\d+$/.test(p.windowsBuild?.build ?? "") && !!p.windowsBuild?.installationType,
      `it reports the full Windows build from the registry (${p.windowsBuild?.build ?? "none"}, ${p.windowsBuild?.installationType ?? "?"}, ${p.windowsBuild?.productName ?? "?"})`);
    ok(Array.isArray(p.installedKbs), `…the installed updates (${Array.isArray(p.installedKbs) ? p.installedKbs.length : "none"} KBs)`);
    ok(p.pendingAvailable === true || (typeof p.searchError === "string" && p.searchError.length > 0),
      `…and the Windows Update search's result or why it failed (${p.pendingAvailable === true ? `searched via ${p.updateService ?? "?"}: ${(p.pending ?? []).length} pending` : `not searched: ${p.searchError ?? "no reason"}`})`);
  } else skip("Windows build, installed KBs and the Windows Update search (Windows only)");

  // ── 11. uninstall ───────────────────────────────────────────────────────────
  console.log("\n11. --restart, then --uninstall removes everything it installed");
  if (IS_WIN) {
    const rs = run(EXE, ["--restart"]);
    ok(rs.code === 0 && /confirmed/.test(rs.out), `--restart restarts the task and waits for ExSIEM to answer (exit ${rs.code}): ${rs.out.split("\n").filter(Boolean).slice(-2).join(" / ")}`);
    const un = run(EXE, ["--uninstall"]);
    ok(un.code === 0, `ExSIEMAgent.exe --uninstall (exit ${un.code}): ${un.out.split("\n").filter(Boolean).slice(-4).join(" / ")}`);
    const task = ps("Get-ScheduledTask -TaskName 'ExSIEM Agent' -ErrorAction SilentlyContinue | Measure-Object | % Count");
    ok(task.out.trim() === "0", `the scheduled task is gone (${task.out})`);
    const proc = run("tasklist", ["/FI", "IMAGENAME eq ExSIEMAgent.exe"]);
    ok(!/ExSIEMAgent\.exe/i.test(proc.out), "no ExSIEMAgent.exe process is left");
    const folderGone = await waitFor(async () => !existsSync(INSTALL_DIR), 75000, 1000);
    ok(folderGone, `the install folder ${INSTALL_DIR} is removed (the running uninstaller deletes it after exiting)`);
    if (!folderGone) {
      const left = ps(`Get-ChildItem -LiteralPath '${INSTALL_DIR.replace(/'/g, "''")}' -Recurse -Force | ForEach-Object { $_.FullName + ' ' + $_.Length }`);
      note(`still in the folder: ${left.out.replace(/\s+/g, " ").slice(0, 400) || "(nothing listed)"}`);
      const removalLog = join(tmpdir(), "exsiem-agent-uninstall.log");
      if (existsSync(removalLog)) note(`removal log: ${readFileSync(removalLog, "utf8").slice(-400)}`);
      const holders = run("tasklist", ["/V", "/FO", "CSV"]).out.split("\n").filter((l) => /ExSIEM|powershell/i.test(l)).slice(0, 6);
      note(`processes: ${holders.join(" | ").slice(0, 500)}`);
    }
    const runGone = run("reg", ["query", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "/v", "ExSIEM Agent Tray"]);
    ok(runGone.code !== 0, "the status icon no longer starts at sign-in");
    const arpGone = run("reg", ["query", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\ExSIEMAgent"]);
    ok(arpGone.code !== 0, "and the Settings → Apps entry is gone");
  } else skip("--uninstall of the scheduled task (Windows only)");
} catch (e: any) {
  failed++;
  console.log(`  ✗ FAIL: the lane threw: ${e?.stack ?? e}`);
} finally {
  if (failed && agentOut.length) note(`agent output tail: ${agentOut.join("").slice(-1500).replace(/\s+/g, " ")}`);
  if (failed && IS_WIN) {
    const log = join(INSTALL_DIR, "agent.log");
    for (const f of [log, join(INSTALL_DIR, "install.log")]) if (existsSync(f)) note(`${f} tail: ${readFileSync(f, "utf8").slice(-2500)}`);
  }
  await cleanup();
}
console.log(`\n${failed ? "✗" : "✓"} windows-agent-end-to-end: ${passed} passed, ${failed} failed, ${skipped} skipped`);
process.exit(failed ? 1 : 0);

/** ExSIEM — release regression test. */
/**
 * Every agent has a local console for the person debugging it: a page on
 * 127.0.0.1 (status, modules, settings with their sources, the agent's log,
 * debug tools) and the same in a terminal (`sudo exsiem-console`), usable only
 * with the key in a root-only console.json (agent/exsiem-console.js).
 *
 *   1. the module: the key, Host/Origin checks, redaction, actions, debug switch
 *   2. the page: its script parses, builds the page with textContent only, and
 *      talks to nothing but this console's /api/
 *   3. a REAL agent process against a stand-in ExSIEM: console.json is private,
 *      the overview says connected, settings carry their sources and hide the
 *      key, the log holds the banner without the key, the tools work, the
 *      terminal command reads the same, and a stop removes console.json
 *   4. shipped: in RUNTIME_JS, the Linux/macOS/.deb installers write the
 *      command, the exe and the icon offer it, documented
 *
 * Run: npx tsx tests/the-agent-has-a-local-console.test.ts   (no database)
 */
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { gunzipSync } from "node:zlib";

process.env.SESSION_SECRET ??= "test-session-secret-at-least-16-chars-long";
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const require = createRequire(import.meta.url);
const con = require("../agent/exsiem-console.js");

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); } else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function req(port: number, method: string, path: string, opts: { token?: string; host?: string; origin?: string; body?: string } = {}): Promise<{ code: number; json: any; text: string; headers: http.IncomingHttpHeaders }> {
  return new Promise((resolve, reject) => {
    const headers: Record<string, string> = { Host: opts.host ?? `127.0.0.1:${port}` };
    if (opts.token) headers.Authorization = `Bearer ${opts.token}`;
    if (opts.origin) headers.Origin = opts.origin;
    if (opts.body !== undefined) { headers["Content-Type"] = "application/json"; headers["Content-Length"] = String(Buffer.byteLength(opts.body)); }
    const r = http.request({ host: "127.0.0.1", port, method, path, headers }, (res) => {
      const parts: Buffer[] = []; res.on("data", (c) => parts.push(c));
      res.on("end", () => { const text = Buffer.concat(parts).toString("utf8"); let json: any = null; try { json = JSON.parse(text); } catch {} resolve({ code: res.statusCode || 0, json, text, headers: res.headers }); });
    });
    r.on("error", reject);
    if (opts.body !== undefined) r.write(opts.body);
    r.end();
  });
}

async function main() {
  // ───────────────────────────── 1. the module
  console.log("\n1. the console module");
  {
    const dir = mkdtempSync(join(tmpdir(), "exsiem-console-"));
    const SECRET = "sk_live_" + "9".repeat(30);
    const ring = con.createLogRing(50, () => [SECRET]);
    ring.add("info", [`[agent] using key ${SECRET} and header Bearer abcdefghijklmnop for https://user:hunter2pass@proxy.example:3128`]);
    let now = 1_800_000_000_000;
    const dbg = con.createDebugSwitch({ now: () => now, minutes: 30 });
    let ran = 0;
    const c = con.createLocalConsole({
      dir, version: "test", log: () => {},
      overview: () => ({ status: { connected: true, hostname: "h" }, modules: [{ name: "FIM", state: "enabled" }] }),
      settings: () => [{ key: "url", value: "https://siem.example", source: "agent-config.json" }, { key: "apiKey", value: SECRET, source: "agent-config.json" }, { key: "enrollToken", value: "", source: "default" }, { key: "enableFim", value: true, source: "ExSIEM" }],
      logs: ring,
      actions: { "test-connection": { label: "Contact ExSIEM now", run: async () => { ran++; return { ok: true, detail: "answered" }; } }, boom: { label: "Boom", run: async () => { throw new Error("it broke"); } } },
      debug: dbg,
    });
    const port = await c.start();
    ok(typeof port === "number" && port > 0, `it listens on a port the kernel chose (${port})`);
    const st = JSON.parse(readFileSync(join(dir, "console.json"), "utf8"));
    const mode = statSync(join(dir, "console.json")).mode & 0o777;
    ok(mode === 0o600, `console.json is readable by its owner only (mode ${mode.toString(8)})`);
    ok(st.port === port && /^[0-9a-f]{64}$/.test(st.token) && st.pid === process.pid, "…and holds the port, a 256-bit key and the pid");
    const T = st.token;

    // only on the loopback address
    const lsof = spawnSync("ss", ["-ltnH", `sport = :${port}`], { encoding: "utf8" });
    // Only the local column counts: a listener's peer column reads 0.0.0.0:*.
    const locals = (lsof.stdout || "").split("\n").filter(Boolean).map((l) => l.trim().split(/\s+/)[3] ?? "");
    if (lsof.status === 0 && locals.length) ok(locals.every((a) => a.startsWith("127.0.0.1:")), `it listens on 127.0.0.1 only (${locals.join(", ")})`);
    else ok(true, "(ss not available — the bind address is checked in the source below)");
    ok(/listen\([^)]*"127\.0\.0\.1"/.test(readFileSync(join(ROOT, "agent/exsiem-console.js"), "utf8")), "…the source binds 127.0.0.1, nothing wider");

    const page = await req(port, "GET", "/");
    ok(page.code === 200 && /ExSIEM agent console/.test(page.text), "the page itself is served without the key (it holds no data)");
    ok(/default-src 'none'/.test(String(page.headers["content-security-policy"])) && page.headers["x-frame-options"] === "DENY" && page.headers["cache-control"] === "no-store", "…with a strict CSP, no framing and no caching");
    ok((await req(port, "GET", "/api/overview")).code === 401, "the API refuses a request without the key");
    ok((await req(port, "GET", "/api/overview", { token: "0".repeat(64) })).code === 401, "…and one with a wrong key");
    const ov = await req(port, "GET", "/api/overview", { token: T });
    ok(ov.code === 200 && ov.json.status.connected === true && ov.json.modules[0].name === "FIM" && ov.json.actions.length === 2, "with the key: status, modules and the tools");
    ok((await req(port, "GET", "/api/overview", { token: T, host: "evil.example" })).code === 421, "a request naming another host is refused even with the key (DNS rebinding)");
    ok((await req(port, "GET", "/api/overview", { token: T, host: `localhost:8765` })).code === 200, "…while localhost on another port (an ssh -L forward) is accepted");
    ok((await req(port, "POST", "/api/action/test-connection", { token: T, origin: "https://evil.example", body: "{}" })).code === 403 && ran === 0, "a cross-origin call is refused and runs nothing");

    const se = await req(port, "GET", "/api/settings", { token: T });
    const byKey = Object.fromEntries(se.json.settings.map((r: any) => [r.key, r]));
    ok(byKey.apiKey.value === "(set)" && byKey.enrollToken.value === "(not set)" && !se.text.includes(SECRET), "secrets show only as (set) / (not set); the value never leaves");
    ok(byKey.url.value === "https://siem.example" && byKey.url.source === "agent-config.json" && byKey.enableFim.source === "ExSIEM", "…other settings show their value and where it came from");

    const lg = await req(port, "GET", "/api/logs", { token: T });
    const line = lg.json.lines[0].text;
    ok(!line.includes(SECRET) && !line.includes("abcdefghijklmnop") && !line.includes("hunter2pass") && line.includes("[redacted]"), `log lines are scrubbed of secret values, bearer tokens and URL passwords: ${line}`);

    const act = await req(port, "POST", "/api/action/test-connection", { token: T, origin: `http://127.0.0.1:${port}`, body: "{}" });
    ok(act.code === 200 && act.json.ok === true && act.json.detail === "answered" && ran === 1, "a tool runs once and reports what happened");
    const boom = await req(port, "POST", "/api/action/boom", { token: T, body: "{}" });
    ok(boom.code === 200 && boom.json.ok === false && /it broke/.test(boom.json.detail), "…a tool that throws reports the error, it does not take the console down");
    ok((await req(port, "POST", "/api/action/nope", { token: T, body: "{}" })).code === 404, "…an unknown tool is a 404");
    ok((await req(port, "POST", "/api/action/__proto__", { token: T, body: "{}" })).code === 404, "…and so is a prototype key");
    ok((await req(port, "POST", "/api/debug", { token: T, body: JSON.stringify({ on: true, pad: "x".repeat(2000) }) })).code === 400, "a body over 1 KB is refused");

    const d1 = await req(port, "POST", "/api/debug", { token: T, body: '{"on":true}' });
    ok(d1.json.debug.on === true && dbg.on(), "detailed delivery logging turns on");
    now += 31 * 60_000;
    ok(!dbg.on() && dbg.get().on === false, "…and off by itself after 30 minutes");

    // the terminal side reads the same file
    const out: string[] = [];
    const code = await con.cli(["status"], dir, (s: string) => out.push(s));
    ok(code === 0 && /CONNECTED/.test(out.join("\n")) && /FIM\s+enabled/.test(out.join("\n")), "`exsiem-console status` prints the same overview");
    const out2: string[] = [];
    await con.cli([], dir, (s: string) => out2.push(s));
    ok(out2.join("\n").includes(`http://127.0.0.1:${port}/#t=${T}`) && /ssh -L 8765:127\.0\.0\.1:/.test(out2.join("\n")), "`exsiem-console` prints the address with its key, and how to reach it over ssh");
    const out3: string[] = [];
    const missing = await con.cli(["status"], join(dir, "nowhere"), (s: string) => out3.push(s));
    ok(missing === 2 && /not running|turned off/.test(out3.join("\n")), `…and says why when there is no console: ${out3.join(" ").slice(0, 120)}`);

    // lockout after repeated wrong keys
    for (let i = 0; i < 20; i++) await req(port, "GET", "/api/overview", { token: "1".repeat(64) });
    ok((await req(port, "GET", "/api/overview", { token: T })).code === 429, "twenty wrong keys in a minute lock the API for a minute, even for the right key");

    c.stop();
    ok(!existsSync(join(dir, "console.json")), "stopping removes console.json");
    rmSync(dir, { recursive: true, force: true });
  }

  // ───────────────────────────── 2. the page's script
  console.log("\n2. the page");
  {
    let parsed = true;
    try { new vm.Script(con.PAGE_JS); } catch (e) { parsed = false; console.log(e); }
    ok(parsed, "the page's script parses");
    ok(!/innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function/.test(con.PAGE_JS), "it builds the page with textContent only (a log line or setting cannot inject markup)");
    const fetches = [...con.PAGE_JS.matchAll(/(?:api|fetch)\("(?:GET|POST)?"?,?\s*"([^"]+)"/g)].map((m: RegExpMatchArray) => m[1]);
    ok(fetches.length > 0 && fetches.every((u: string) => u.startsWith("/api/")), `…and calls only this console's /api/ (${[...new Set(fetches)].join(", ")})`);
    ok(/history\.replaceState/.test(con.PAGE_JS) && /sessionStorage/.test(con.PAGE_JS) && !/localStorage/.test(con.PAGE_JS), "the key is taken out of the address bar and kept for this tab only");
    ok(/addEventListener\("hashchange"[^\n]*t=\[0-9a-f\]\{64\}[^\n]*location\.reload\(\)/.test(con.PAGE_JS), "a new address pasted into an open tab (only the #fragment changes) is read: the page reloads");
    ok(/e\.status === 401 \|\| e\.status === 429\) \{\s*stopped = true; if \(timer\) clearInterval\(timer\)/.test(con.PAGE_JS) && /no longer valid: the agent has restarted/.test(con.PAGE_JS),
      "a refused key (the agent restarted) is explained and the page stops asking — retrying would count towards the lockout that shuts out the new key too");
    ok(/The agent is not answering: it is stopped, or restarting/.test(con.PAGE_JS), "with the agent stopped, the page says so in words, not 'Failed to fetch'");
    ok(/ExSIEMAgent\.exe --agent-console/.test(con.PAGE_HTML) && !/ExSIEMAgent\.exe --console/.test(con.PAGE_HTML), "the page names the Windows command that opens it (--console is the text installer)");
    ok(!/https?:\/\//.test(con.PAGE_HTML.replace(/http:\/\/www\.w3\.org[^"]*/g, "")), "the page loads nothing from the internet");
  }

  // ───────────────────────────── 3. a real agent
  console.log("\n3. a real agent process, against a stand-in ExSIEM");
  {
    const KEY = "exs_" + "a1".repeat(24);
    const got: Record<string, number> = {};
    const siem = http.createServer((rq, rs) => {
      const p = (rq.url || "").split("?")[0];
      got[p] = (got[p] || 0) + 1;
      rq.resume();
      rq.on("end", () => {
        rs.setHeader("Content-Type", "application/json");
        if (p === "/api/agents/register" || p === "/api/agents/heartbeat") return rs.end(JSON.stringify({ agentId: "agent-console-test" }));
        if (p === "/api/agents/config") return rs.end(JSON.stringify({ configUpdatedAt: "2026-12-31T00:00:00.000Z", config: { enableFim: true, fimIntervalSecs: 300 } }));
        if (p === "/api/agents/logs") return rs.end("{}");
        rs.statusCode = 404; rs.end("{}");
      });
    });
    await new Promise<void>((r) => siem.listen(0, "127.0.0.1", () => r()));
    const siemPort = (siem.address() as any).port;
    const work = mkdtempSync(join(tmpdir(), "exsiem-agent-console-"));
    writeFileSync(join(work, "agent-config.json"), JSON.stringify({ url: `http://127.0.0.1:${siemPort}`, apiKey: KEY, hostname: "console-gate", intervalSecs: 10, enableInventory: false, enableSca: false, enableRootcheck: false, queueMaxDiskMb: 0 }));
    const env = { ...process.env } as Record<string, string>;
    for (const k of Object.keys(env)) if (/^(EXSIEM_|ENABLE_|LOCAL_CONSOLE)/.test(k)) delete env[k];
    const agent = spawn(process.execPath, [join(ROOT, "agent/exsiem-agent.js")], { cwd: work, env, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    agent.stdout.on("data", (d) => { stdout += d; });
    agent.stderr.on("data", (d) => { stdout += d; });
    try {
      let st: any = null;
      for (let i = 0; i < 60 && !st; i++) { await sleep(500); try { st = JSON.parse(readFileSync(join(work, "console.json"), "utf8")); } catch {} }
      ok(!!st, "the agent wrote console.json in its working directory");
      if (!st) { console.log(stdout.slice(-3000)); throw new Error("no console"); }
      ok((statSync(join(work, "console.json")).mode & 0o777) === 0o600 && st.pid === agent.pid, "…private to root, naming the agent's own pid");
      ok(/Console {2}: 127\.0\.0\.1:\d+ — open it with: sudo exsiem-console/.test(stdout), "the startup banner says where the console is and how to open it");
      ok(/Budget: CPU target/.test(stdout) && /ProcExec : /.test(stdout), "…and is otherwise printed as before");
      // wait for the registration
      for (let i = 0; i < 40 && !got["/api/agents/register"]; i++) await sleep(250);
      const T = st.token, P = st.port;
      const ov = await req(P, "GET", "/api/overview", { token: T });
      ok(ov.code === 200 && ov.json.status.connected === true && ov.json.status.agentId === "agent-console-test", `the overview says connected, with the agent id (${ov.json?.status?.connectionDetail})`);
      const names = ov.json.modules.map((m: any) => m.name);
      ok(["Server", "FIM", "ProcExec", "Rootcheck", "Console"].every((n) => names.includes(n)), `…and lists every module the banner does (${names.length})`);
      ok(ov.json.modules.find((m: any) => m.name === "Rootcheck").state === "disabled", "…with its real state (rootcheck turned off in agent-config.json reads disabled)");

      const se = await req(P, "GET", "/api/settings", { token: T });
      const byKey = Object.fromEntries(se.json.settings.map((r: any) => [r.key, r]));
      ok(byKey.apiKey && byKey.apiKey.value === "(set)" && !se.text.includes(KEY), "the API key shows as (set) and its value is nowhere in the settings");
      ok(byKey.url.source === "agent-config.json" && byKey.enableRootcheck.source === "agent-config.json", "settings read from agent-config.json say so");
      ok(byKey.fimIntervalSecs.source === "ExSIEM" && byKey.fimIntervalSecs.value === 300, "a setting the central configuration set says ExSIEM");
      ok(byKey.enableDecoy && byKey.enableDecoy.source === "default", "an untouched setting says default");

      const lg = await req(P, "GET", "/api/logs?limit=1000", { token: T });
      const all = lg.json.lines.map((l: any) => l.text).join("\n");
      ok(/ExSIEM Endpoint Agent v/.test(all) && /Registered with ExSIEM/.test(all), "the log holds the startup banner and the registration");
      ok(!all.includes(KEY), "…and never the API key");

      const tc = await req(P, "POST", "/api/action/test-connection", { token: T, body: "{}" });
      ok(tc.json.ok === true && /answered the heartbeat in \d+ ms/.test(tc.json.detail), `"Contact ExSIEM now" works: ${tc.json.detail.slice(0, 100)}`);
      const pc = await req(P, "POST", "/api/action/pull-config", { token: T, body: "{}" });
      ok(pc.json.ok === true && /unchanged|applied/.test(pc.json.detail), `"Pull the central configuration" works: ${pc.json.detail}`);
      ok(!ov.json.actions.some((a: any) => a.id === "rootcheck") && ov.json.actions.some((a: any) => a.id === "flush"), "a tool for a module that is off is not offered");

      await req(P, "POST", "/api/debug", { token: T, body: '{"on":true}' });
      const fl = await req(P, "POST", "/api/action/flush", { token: T, body: "{}" });
      ok(fl.json.ok === true, `"Deliver the queue now" works: ${fl.json.detail}`);
      let dbgSeen = false;
      for (let i = 0; i < 40 && !dbgSeen; i++) { await sleep(500); const l = await req(P, "GET", "/api/logs?limit=1000", { token: T }); dbgSeen = l.json.lines.some((x: any) => /^\[debug\] (delivered|heartbeat answered)/.test(x.text)); }
      ok(dbgSeen, "with detailed delivery logging on, deliveries and heartbeats are logged");

      // the terminal command, as the installers run it
      const cli = spawnSync(process.execPath, [join(ROOT, "agent/exsiem-console.js"), "status"], { env: { ...env, EXSIEM_INSTALL_DIR: work }, encoding: "utf8", timeout: 60000 });
      ok(cli.status === 0 && /CONNECTED/.test(cli.stdout) && /Console\s+127\.0\.0\.1:/.test(cli.stdout), `\`exsiem-console status\` against the running agent: exit ${cli.status}`);
      // Asynchronously: the stand-in ExSIEM answers from this same process.
      const cliTest = await new Promise<{ status: number | null; stdout: string; stderr: string }>((resolve) => {
        const ch = spawn(process.execPath, [join(ROOT, "agent/exsiem-console.js"), "test"], { env: { ...env, EXSIEM_INSTALL_DIR: work } });
        let o = "", e = ""; ch.stdout.on("data", (d) => { o += d; }); ch.stderr.on("data", (d) => { e += d; });
        ch.on("close", (status) => resolve({ status, stdout: o, stderr: e }));
      });
      ok(cliTest.status === 0 && /^OK/.test(cliTest.stdout), `\`exsiem-console test\` contacts ExSIEM through the running agent: ${(cliTest.stdout + cliTest.stderr).trim().slice(0, 200)}`);

      agent.kill("SIGTERM");
      for (let i = 0; i < 40 && agent.exitCode === null; i++) await sleep(250);
      ok(!existsSync(join(work, "console.json")), "when the agent stops, console.json is removed");
    } finally {
      if (agent.exitCode === null) agent.kill("SIGKILL");
      siem.close();
      rmSync(work, { recursive: true, force: true });
    }
  }

  // ───────────────────────────── 4. shipped and documented
  console.log("\n4. shipped, offered and documented");
  {
    const { RUNTIME_JS, generateInstaller } = await import("../server/agentInstaller");
    ok(RUNTIME_JS.includes("exsiem-console.js"), "exsiem-console.js is in RUNTIME_JS (every installer and the exe carry it)");
    const agentText = readFileSync(join(ROOT, "agent/exsiem-agent.js"), "utf8");
    ok(agentText.slice(agentText.indexOf("SELFPROTECT_RUNTIME_FILES"), agentText.indexOf("const selfProtect")).includes('"exsiem-console.js"'), "…and in self-protection's file list (a tampered console module is noticed)");
    for (const os of ["linux", "macos"] as const) {
      const sh = generateInstaller(os, { agentName: "gate", apiKey: "k".repeat(40), baseUrl: "https://siem.example", serverTrust: { mode: "none" } as never }, []).body.toString("utf8");
      ok(/cat > \/usr\/local\/bin\/exsiem-console <<EOF\n#!\/bin\/sh\n[^\n]*\nexec "\$NODE_BIN" "\$INSTALL_DIR\/exsiem-console\.js" "\\\$@"\nEOF\nchmod 755 \/usr\/local\/bin\/exsiem-console/.test(sh), `the ${os} installer writes the exsiem-console command, passing its arguments through`);
      const t = join(tmpdir(), `exsiem-console-sh-${os}-${process.pid}.sh`);
      writeFileSync(t, sh);
      ok(spawnSync("bash", ["-n", t]).status === 0, `…and the ${os} script still parses`);
      rmSync(t, { force: true });
    }
    const deb = generateInstaller("debian", { agentName: "gate", apiKey: "k".repeat(40), baseUrl: "https://siem.example", serverTrust: { mode: "none" } as never }, [{ name: "exsiem-console.js", content: Buffer.from("x") }] as never).body;
    // ar archive → data.tar.gz → the tar's member names and modes.
    const members: Record<string, Buffer> = {};
    for (let off = 8; off + 60 <= deb.length;) {
      const name = deb.toString("latin1", off, off + 16).trim().replace(/\/$/, "");
      const size = parseInt(deb.toString("latin1", off + 48, off + 58).trim(), 10);
      members[name] = deb.subarray(off + 60, off + 60 + size);
      off += 60 + size + (size % 2);
    }
    const tar = gunzipSync(members["data.tar.gz"] ?? Buffer.alloc(0));
    let cmd: { mode: number; body: string } | null = null;
    for (let off = 0; off + 512 <= tar.length;) {
      const name = tar.toString("utf8", off, off + 100).replace(/\0.*$/s, "");
      if (!name) break;
      const size = parseInt(tar.toString("latin1", off + 124, off + 136).replace(/\0.*$/s, "").trim() || "0", 8);
      const mode = parseInt(tar.toString("latin1", off + 100, off + 108).replace(/\0.*$/s, "").trim() || "0", 8);
      if (name === "./usr/bin/exsiem-console") cmd = { mode, body: tar.toString("utf8", off + 512, off + 512 + size) };
      off += 512 + Math.ceil(size / 512) * 512;
    }
    ok(!!cmd && cmd.mode === 0o755 && /exec \/usr\/bin\/node \/opt\/exsiem-agent\/exsiem-console\.js "\$@"/.test(cmd.body), `the .deb ships /usr/bin/exsiem-console, mode 755 (dpkg removes it with the package): ${cmd ? cmd.body.split("\n").pop() || cmd.body.trim().split("\n").pop() : "not found"}`);
    const agentSrc = readFileSync(join(ROOT, "agent/exsiem-agent.js"), "utf8");
    // Linux: the cleanup script in exsiem-hostfiles.js (executed in
    // removing-the-linux-agent-removes-it.test.ts); macOS: in the agent itself.
    const hostfilesSrc = readFileSync(join(ROOT, "agent/exsiem-hostfiles.js"), "utf8");
    ok(/CONSOLE_PATH = "\/usr\/local\/bin\/exsiem-console"/.test(hostfilesSrc) && /rm -f \$\{shq\(consolePath\)\}/.test(hostfilesSrc) && /fs\.rmSync\("\/usr\/local\/bin\/exsiem-console"/.test(agentSrc), "the agent's own uninstall removes the command");
    ok(/"enableLocalConsole", "enableLocalConsole"|getBool\("ENABLE_LOCAL_CONSOLE", "enableLocalConsole", true\)/.test(agentSrc), "on by default, off with enableLocalConsole / ENABLE_LOCAL_CONSOLE=false");
    const remoteKeys = agentSrc.slice(agentSrc.indexOf("const REMOTE_CONFIG_KEYS = ["), agentSrc.indexOf("];", agentSrc.indexOf("const REMOTE_CONFIG_KEYS = [")));
    ok(!/enableLocalConsole|localConsolePort/.test(remoteKeys), "…and never set from the server (it is about this machine's own listeners)");
    const sea = readFileSync(join(ROOT, "agent/exsiem-agent-sea.js"), "utf8");
    ok(/has\("--agent-console"\)\) code = openAgentConsole\(\)/.test(sea) && /--agent-console/.test(sea.slice(sea.indexOf("const HELP"), sea.indexOf("const HELP") + 3000)), "ExSIEMAgent.exe --agent-console opens it, and its help says so");
    const ui = readFileSync(join(ROOT, "agent/exsiem-winui.js"), "utf8");
    ok(/\$miConsole\.Add_Click\(\{ Start-Elevated '--agent-console' \}\)/.test(ui), "the notification-area icon offers it (as Administrator)");
    const readme = readFileSync(join(ROOT, "README.md"), "utf8");
    const areadme = readFileSync(join(ROOT, "agent/README.md"), "utf8");
    ok(/sudo exsiem-console/.test(readme) && /--agent-console/.test(readme), "README tells people how to open it on Linux/macOS and Windows");
    ok(/## Agent console/.test(areadme) && /enableLocalConsole/.test(areadme) && /console\.json/.test(areadme), "agent/README.md has the section, the setting and the key file");
    ok(/ENABLE_LOCAL_CONSOLE/.test(areadme) && /LOCAL_CONSOLE_PORT/.test(areadme), "…and both environment variables");
    const ci = readFileSync(join(ROOT, ".github/workflows/ci.yml"), "utf8");
    ok(ci.includes("tests/the-agent-has-a-local-console.test.ts"), "this gate runs in CI");
  }

  console.log(`\n${failed === 0 ? "✓" : "✗"} the-agent-has-a-local-console: ${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });

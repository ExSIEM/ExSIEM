/**
 * Endpoint-agent core: the review fixes that had no gate.
 *
 * Each section names the defect it pins and how it was reproduced. Where the
 * OS feature cannot run here (Windows wevtutil, systemd), the exec layer is
 * intercepted and the commands, options and cursor/state handling are
 * asserted; where it can, the REAL agent is booted against a mock manager and
 * the outcome read from its banner and its exit status.
 *
 *   1. execFileSync imported — the watchdog and the console uninstall called it
 *      unimported for months (tests/agent-no-undef.test.ts is the real gate;
 *      here it is pinned so the two cannot drift apart).
 *   3. Windows Security-log poll: maxBuffer set, page bounded, a truncated batch
 *      still advances the cursor through the burst, a hard failure is reported
 *      once per streak instead of freezing the feed silently.
 *   4. A pushed/persisted logSources of {} / null / 42 no longer crash-loops the
 *      agent at boot: list keys are coerced at load and push time.
 *   5. The persisted runtime overlay is applied BEFORE collectors are built, so
 *      a restart runs the pushed config (proved by a boot whose banner shows the
 *      overlaid CPU budget).
 *   6. The FIM baseline is loaded before realtime watching is armed.
 *   7. SECURITY_ENABLE_KEYS is validated against the real config keys, and the
 *      tamper event it emits is agent-own (the pipeline cannot drop it).
 *   8. Every remaining interval goes through one clamp; the watchdog has a push
 *      handler.
 *  10. The AI-client collector can be enabled through config and is seen armed.
 *
 * Run:  npx tsx tests/agent-review-core-fixes.test.ts
 */
import { createServer, type IncomingMessage, type ServerResponse } from "http";
import { spawn } from "child_process";
import { createRequire } from "module";
import { mkdtempSync, writeFileSync, readFileSync } from "fs";
import { removeDirWhenFree, waitForExit } from "./_platform";
import { tmpdir } from "os";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const AGENT_PATH = join(ROOT, "agent", "exsiem-agent.js");
const agent = readFileSync(AGENT_PATH, "utf8");
const req = createRequire(import.meta.url);
const { isAgentOwnEvent } = req("../agent/exsiem-logpipe.js");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
function section(t: string) { console.log(`\n── ${t} ──`); }
/** A section that extracts helpers from the source must REPORT their absence (the pre-fix code), not crash the run. */
async function attempt(what: string, fn: () => Promise<void> | void) {
  try { await fn(); } catch (e) { ok(false, `${what}: ${(e as Error).message}`); }
}

/** Source of a top-level `function name(...) { … }` — up to its first column-0 `}`. */
function fnSrc(name: string): string {
  const start = agent.indexOf(`\nfunction ${name}(`);
  if (start === -1) throw new Error(`function ${name} not found in agent source`);
  const end = agent.indexOf("\n}\n", start);
  return agent.slice(start + 1, end + 2);
}
/** Build a callable from a self-contained helper, with the named identifiers injected. */
function callable(name: string, injected: Record<string, unknown>): (...a: unknown[]) => unknown {
  const src = fnSrc(name);
  const body = `${src}\nreturn ${name};`;
  const fn = new Function(...Object.keys(injected), body)(...Object.values(injected));
  return fn as (...a: unknown[]) => unknown;
}
const mainSrc = agent.slice(agent.indexOf("\nasync function main() {"));
const loadConfigSrc = fnSrc("loadConfig");
const remoteKeys = [...(agent.match(/REMOTE_CONFIG_KEYS\s*=\s*\[([\s\S]*?)\]/)?.[1] ?? "").matchAll(/"([A-Za-z0-9_]+)"/g)].map((m) => m[1]);

// ═════════════════════════════════════════════════════════════════════════════
section("1. execFileSync is imported where the watchdog and the uninstall use it");
{
  ok(/const \{ execSync, exec, execFileSync \} = require\("child_process"\);/.test(agent),
    "child_process destructures execFileSync — it was called at two sites and imported at none");
  ok((agent.match(/\bexecFileSync\(/g) || []).length >= 2,
    "…and both call sites (watchdogRun's probe, removeSelfFromEndpoint's run) still use it");
}

// ═════════════════════════════════════════════════════════════════════════════
section("3. Windows Security-log poll: bounded, buffered, and never silently frozen");
await attempt("section 3", async () => {
  const split = callable("splitWindowsEventBatch", {}) as (s: string) => { blocks: string[]; maxSystemTime: string | null };
  const evt = (id: number, t: string, user = "alice") =>
    `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>${id}</EventID><TimeCreated SystemTime='${t}'/><EventRecordID>1</EventRecordID></System><EventData><Data Name='TargetUserName'>${user}</Data></EventData></Event>`;
  const t1 = "2026-09-20T10:00:01.000000Z", t2 = "2026-09-20T10:00:02.000000Z", t3 = "2026-09-20T10:00:03.000000Z", t4 = "2026-09-20T10:00:04.000000Z";
  const full = evt(4625, t1) + evt(4625, t2) + evt(4624, t3);
  const truncated = full + evt(4625, t4).slice(0, 120); // cut mid-record by maxBuffer
  ok(split(full).blocks.length === 3 && split(full).maxSystemTime === t3, "a complete batch yields every block and the newest SystemTime");
  ok(split(truncated).blocks.length === 3 && split(truncated).maxSystemTime === t3,
    "a batch truncated mid-record keeps the complete (oldest) blocks and advances to THEIR newest time, not the partial one");
  ok(split("").blocks.length === 0 && split("").maxSystemTime === null && split(undefined as unknown as string).blocks.length === 0,
    "an empty / missing batch is no blocks and no cursor");

  // Drive the real closure with the exec layer, the scheduler and enqueue intercepted.
  type Call = { cmd: string; opts: Record<string, unknown>; cb: (err: (Error & { code?: string }) | null, stdout: string) => void };
  const calls: Call[] = [];
  const events: Array<Record<string, unknown>> = [];
  let poll: (() => Promise<void>) | null = null;
  const harness = new Function("exec", "enqueue", "setInterval", `
    let winEventInterval = null; let lastWinEventTime = null; let winEventPollFailing = false;
    const WIN_EVENT_PAGE = ${agent.match(/const WIN_EVENT_PAGE = (\d+);/)?.[1] ?? "0"};
    const WIN_EVENT_MAX_BUFFER = ${agent.match(/const WIN_EVENT_MAX_BUFFER = ([^;]+);/)?.[1] ?? "0"};
    ${fnSrc("splitWindowsEventBatch")}
    ${fnSrc("startWindowsEventWatcher")}
    ${fnSrc("processWindowsEvent")}
    startWindowsEventWatcher();
    return { cursor: () => lastWinEventTime };
  `)(
    (cmd: string, opts: Record<string, unknown>, cb: Call["cb"]) => { calls.push({ cmd, opts, cb }); },
    (e: Record<string, unknown>) => { events.push(e); },
    (fn: () => Promise<void>) => { poll = fn; return { unref() { /* fake */ } }; },
  ) as { cursor: () => string | null };
  const seeded = harness.cursor();
  ok(typeof seeded === "string" && calls.length === 0, "the first poll only seeds the cursor to now — no query, no history shipped");
  const runPoll = async () => { await (poll as unknown as () => Promise<void>)(); return calls[calls.length - 1]; };

  const c1 = await runPoll();
  ok(/\/c:\d+/.test(c1.cmd) && parseInt(c1.cmd.match(/\/c:(\d+)/)![1], 10) <= 5000, `the query is page-bounded (${c1.cmd.match(/\/c:\d+/)?.[0]})`);
  ok(/\/rd:false/.test(c1.cmd) && /\/f:xml/.test(c1.cmd), "…oldest-first and XML, so the page keeps the start of a burst and the cursor is UTC");
  ok(typeof c1.opts.maxBuffer === "number" && (c1.opts.maxBuffer as number) >= 8 * 1024 * 1024,
    `exec carries an explicit maxBuffer ≥ 8 MiB (${c1.opts.maxBuffer}) — a page of ~400+ records exceeded the 1 MiB default and killed the feed`);
  ok(c1.cmd.includes(`> '${seeded}'`), "the query filters strictly after the cursor");

  // A burst page truncated by the buffer: exec reports ERR_CHILD_PROCESS_STDIO_MAXBUFFER with the partial stdout.
  const maxbuf = Object.assign(new Error("stdout maxBuffer length exceeded"), { code: "ERR_CHILD_PROCESS_STDIO_MAXBUFFER" });
  c1.cb(maxbuf, truncated);
  const shipped = events.filter((e) => e.source === "windows-security");
  ok(shipped.length === 3, `the complete records of a truncated page are shipped (${shipped.length})`);
  ok(harness.cursor() === t3, "…and the cursor advances to the newest COMPLETE record, so the next poll resumes mid-burst instead of re-issuing the same growing query");
  ok(events.every((e) => e.category !== "agent-health"), "…without reporting a failure — the feed made progress");
  const c2 = await runPoll();
  ok(c2.cmd.includes(`> '${t3}'`), "the next query starts after the record the truncated page reached");

  // A hard failure: nothing usable at all. Cursor held, failure reported ONCE per streak.
  events.length = 0;
  c2.cb(Object.assign(new Error("Command failed: wevtutil"), { code: 1 as unknown as string }), "");
  ok(harness.cursor() === t3, "a hard failure holds the cursor (the window is re-read next poll)");
  const health = events.filter((e) => e.category === "agent-health");
  ok(health.length === 1 && health[0].source === "agent-health" && /Windows Security log poll failed/.test(String(health[0].message)),
    "…and is REPORTED as an agent-health event rather than returning silently");
  ok(isAgentOwnEvent(health[0]), "…which the edge log pipeline cannot drop (agent-own)");
  const c3 = await runPoll();
  c3.cb(Object.assign(new Error("Command failed: wevtutil"), { code: 1 as unknown as string }), "");
  ok(events.filter((e) => e.category === "agent-health").length === 1, "a second failure in the same streak does not repeat the report");
  const c4 = await runPoll();
  c4.cb(null, evt(4624, t4, "bob"));
  ok(harness.cursor() === t4 && events.some((e) => /recovered/.test(String(e.message))),
    "recovery advances the cursor and says the feed is back");
});

// ═════════════════════════════════════════════════════════════════════════════
section("4. list-valued settings are coerced at load and push time");
await attempt("section 4", () => {
  const listKeysSrc = agent.match(/const LIST_CONFIG_KEYS = ([^;]+);/)?.[1] ?? "";
  ok(/REMOTE_CONFIG_KEYS\.filter\(\(k\) => Array\.isArray\(config\[k\]\)\)/.test(listKeysSrc),
    "the list-key set is DERIVED from what loadConfig() produced (every pushable key that is an array), not spelled out again");
  // Exercise coerceListConfig against a config shaped like loadConfig()'s output.
  const config: Record<string, unknown> = { logSources: {}, fimPaths: null, scaPolicies: 42, winlogChannels: "x", osLogUnits: ["ok"], intervalSecs: 30 };
  const LIST_CONFIG_KEYS = ["logSources", "fimPaths", "scaPolicies", "winlogChannels", "osLogUnits"];
  const warnings: string[] = [];
  const coerce = callable("coerceListConfig", { config, LIST_CONFIG_KEYS, console: { warn: (m: string) => warnings.push(m) } }) as () => string[];
  const coerced = coerce();
  ok(JSON.stringify(coerced) === JSON.stringify(["logSources", "fimPaths", "scaPolicies", "winlogChannels"]),
    `{} / null / 42 / "x" are all coerced to [] (${coerced.join(", ")})`);
  ok(Array.isArray(config.logSources) && Array.isArray(config.fimPaths) && Array.isArray(config.scaPolicies) && Array.isArray(config.winlogChannels),
    "…so every reader sees an array");
  ok(JSON.stringify(config.osLogUnits) === JSON.stringify(["ok"]) && config.intervalSecs === 30, "a real list and a non-list key are untouched");
  ok(warnings.length === 1 && /logSources/.test(warnings[0]), "…and the agent says which settings it ignored");

  const overlaySrc = fnSrc("loadRuntimeConfigOverlay");
  ok(/coerceListConfig\(\);/.test(overlaySrc), "the persisted overlay is coerced after it is applied");
  const pullSrc = agent.slice(agent.indexOf("async function pullRemoteConfig()"), agent.indexOf("// ── Status logging"));
  ok(/config\[key\] = remote\[key\];\s*\}\s*\}\s*coerceListConfig\(\);/.test(pullSrc), "…and so is a live push, before it is persisted");
  ok(/for \(const logPath of safeStringList\(config\.logSources\)\)/.test(agent),
    "startCustomLogWatchers iterates safeStringList(config.logSources), the belt fimPaths already had");
});

// ═════════════════════════════════════════════════════════════════════════════
section("5. the runtime overlay is applied before any collector is constructed");
{
  const overlayCall = agent.indexOf("\nloadRuntimeConfigOverlay();\n");
  const firstCollector = agent.indexOf("const logSpool = createSpool(");
  ok(overlayCall !== -1 && overlayCall < firstCollector,
    "loadRuntimeConfigOverlay() runs at module level, before the first collector (logSpool) is built");
  ok(!/loadRuntimeConfigOverlay\(\);/.test(mainSrc), "…and no longer inside main(), which was after every construction-time capture");
  for (const capture of ["signatures: config.credSignatures", "channels: config.winlogChannels", "units: config.osLogUnits",
    "blocklist: config.dnsBlocklist", "cpuThreshold: config.cryptoCpuThreshold", "signatures: config.minerSignatures",
    "preventionMode: config.preventionMode", "cpuPercent: config.agentCpuPercent", "captureToolInput: config.aiClientCaptureToolInput === true"]) {
    const at = agent.indexOf(capture);
    ok(at !== -1 && at > overlayCall, `construction-time capture is after the overlay: ${capture}`);
  }
}

// ═════════════════════════════════════════════════════════════════════════════
section("6. the FIM baseline is loaded before realtime watching is armed");
{
  const load = mainSrc.indexOf("loadFimBaseline();");
  const arm = mainSrc.indexOf("syncFimWatch();");
  ok(load !== -1 && arm !== -1 && load < arm,
    "main(): loadFimBaseline() precedes syncFimWatch() — armed first, a startup-window change was processed against an empty baseline and then overwrote the on-disk one");
  ok((mainSrc.match(/loadFimBaseline\(\);/g) || []).length === 1, "…and the baseline is loaded exactly once");
  const flag = mainSrc.indexOf("const fimFirstScan = Object.keys(fimBaseline).length === 0;");
  ok(flag !== -1 && flag > load && flag < arm && /await scanFim\(fimFirstScan\);/.test(mainSrc),
    "the silent-first-scan decision is taken before a realtime event can add an entry and flip it loud");
}

// ═════════════════════════════════════════════════════════════════════════════
section("7. SECURITY_ENABLE_KEYS names real keys, and its tamper event is un-droppable");
{
  const controls = [...(agent.match(/const SECURITY_CONTROL_KEYS = \[([\s\S]*?)\];/)?.[1] ?? "").matchAll(/"([A-Za-z0-9_]+)"/g)].map((m) => m[1]);
  const configKeys = new Set([...loadConfigSrc.matchAll(/^\s{4}(enable[A-Za-z0-9]+):/gm)].map((m) => m[1]));
  ok(controls.length >= 15, `the security-control list is populated (${controls.length})`);
  const notRemote = controls.filter((k) => !remoteKeys.includes(k));
  const notConfig = controls.filter((k) => !configKeys.has(k));
  ok(notRemote.length === 0, `every security control is a REMOTE_CONFIG_KEYS entry${notRemote.length ? ` (not: ${notRemote.join(", ")})` : ""}`);
  ok(notConfig.length === 0, `every security control is a key loadConfig() defines${notConfig.length ? ` (not: ${notConfig.join(", ")})` : ""}`);
  for (const wrong of ["enableRootCheck", "enablePersistenceMonitor", "enableProcTree", "enableCryptoMine"]) {
    ok(!controls.includes(wrong), `the phantom name is gone: ${wrong}`);
  }
  for (const real of ["enableRootcheck", "enablePersistence", "enableProcessExec", "enableCryptominerMonitor", "enableWatchdog"]) {
    ok(controls.includes(real), `the real key is covered: ${real}`);
  }
  ok(/const SECURITY_ENABLE_KEYS = new Set\(\s*SECURITY_CONTROL_KEYS\.filter\(\(k\) => REMOTE_CONFIG_KEYS\.includes\(k\) && typeof config\[k\] === "boolean"\)/.test(agent),
    "the runtime set is filtered to pushable boolean keys, and a name that is neither is warned about at boot");

  const emitAt = agent.indexOf('event: "remote-disable"');
  const emitSrc = agent.slice(agent.lastIndexOf("enqueue({", emitAt), emitAt);
  const source = emitSrc.match(/source: "([^"]+)"/)?.[1];
  const category = emitSrc.match(/category: "([^"]+)"/)?.[1];
  ok(source === "agent-tamper" && category === "agent-tamper", `the remote-disable tamper event carries source/category agent-tamper (${source}/${category})`);
  ok(isAgentOwnEvent({ source, category, message: "x", metadata: {} }),
    "…which exsiem-logpipe.isAgentOwnEvent() recognises, so a pushed drop rule on the category cannot silence it");
  ok(!isAgentOwnEvent({ source: "exsiem-agent", category: "agent-tamper", message: "x", metadata: {} }),
    "(the shape it had — default source, category only — was NOT recognised: that is the bug)");
}

// ═════════════════════════════════════════════════════════════════════════════
section("8. one clamp for every remaining interval, and the watchdog is pushable");
await attempt("section 8", () => {
  const clampSecs = callable("clampSecs", {}) as (v: unknown, min: number, def: number) => number;
  const hostile = [NaN, 0, -5, "abc", null, undefined, {}, [], "0", "-1", 1e-9, true, "300s"];
  ok(hostile.every((v) => { const s = clampSecs(v, 60, 300); return Number.isFinite(s) && s >= 60; }),
    "every hostile shape yields a finite value ≥ the floor — a pushed '300s' / null / {} was NaN → a 1 ms tick storm of blocking execFileSync probes");
  ok(clampSecs("abc", 60, 300) === 300 && clampSecs(null, 10, 30) === 30, "non-numeric falls back to the default");
  ok(clampSecs(5, 60, 300) === 60 && clampSecs("3600", 60, 300) === 3600 && clampSecs(900, 300, 3600) === 900, "sub-floor is raised, legitimate values pass");
  for (const [name, key, min, def] of [["watchdogIntervalMs", "watchdogIntervalSecs", 60, 300], ["actionPollMs", "actionPollSecs", 10, 30], ["upgradeCheckMs", "upgradeCheckSecs", 300, 3600]] as const) {
    const helper = (v: unknown) => (callable(name, { config: { [key]: v }, clampSecs }) as () => number)();
    ok(helper("abc") === def * 1000 && helper({}) === def * 1000 && helper(null) === def * 1000 && helper(1) === min * 1000 && helper(String(def + 1)) === (def + 1) * 1000,
      `${name}: defaults ${def}s, floors ${min}s, parses strings`);
    ok(helper("300s") === Math.max(min, 300) * 1000, `${name}: a unit-suffixed "300s" parses as 300 (parseInt), never NaN`);
  }
  ok(!/config\.watchdogIntervalSecs \* 1000/.test(agent), "the watchdog no longer multiplies the raw value into setInterval");
  ok(!/Math\.max\(10, config\.actionPollSecs\)/.test(agent) && !/Math\.max\(300, config\.upgradeCheckSecs\)/.test(agent),
    "the Math.max(min, raw) forms are gone (Math.max(10, NaN) is NaN)");
  ok((agent.match(/setManagedInterval\("actions", actionsTick, actionPollMs\(\)\)/g) || []).length === 2, "both action-poll call sites use actionPollMs()");
  ok((agent.match(/setManagedInterval\("upgrade", upgradeCheckTick, upgradeCheckMs\(\)\)/g) || []).length === 2, "both upgrade-check call sites use upgradeCheckMs()");
  ok(/setManagedInterval\("watchdog", watchdogRun, watchdogIntervalMs\(\)\)/.test(fnSrc("syncWatchdog")), "syncWatchdog() arms the watchdog through watchdogIntervalMs()");
  ok(/\["enableWatchdog", "watchdogIntervalSecs"\]\.includes\(k\)\)\) \{\s*syncWatchdog\(\);/.test(agent),
    "a push touching enableWatchdog / watchdogIntervalSecs re-arms (or disarms) the watchdog — both were pushable with no handler");
  ok(/^\s*syncWatchdog\(\);/m.test(mainSrc), "startup arms it through the same path");
});

// ═════════════════════════════════════════════════════════════════════════════
section("10. the AI-client collector is defined in config and synced from its own branch");
{
  ok(/enableAiClientMonitor: getBool\("ENABLE_AI_CLIENT_MONITOR", "enableAiClientMonitor", false\)/.test(loadConfigSrc), "loadConfig defines enableAiClientMonitor (env + file), off by default");
  ok(/aiClientPollSecs: Math\.max\(30, parseInt\(get\("AI_CLIENT_POLL_SECS", "aiClientPollSecs", "120"\), 10\) \|\| 120\)/.test(loadConfigSrc), "…aiClientPollSecs, clamped");
  ok(/aiClientCaptureToolInput: getBool\("AI_CLIENT_CAPTURE_TOOL_INPUT", "aiClientCaptureToolInput", false\)/.test(loadConfigSrc), "…and aiClientCaptureToolInput, off by default");
  ok(/\["enableAiClientMonitor", "aiClientPollSecs"\]\.includes\(k\)\)\) \{\s*syncAiClient\(\);/.test(agent), "a push to its own keys re-syncs it");
  const pushSrc = agent.slice(agent.indexOf("async function pullRemoteConfig()"), agent.indexOf("// ── Status logging"));
  ok(!/syncUsbMon\(\);\s*syncAiClient\(\);/.test(pushSrc), "…and it no longer rides on the USB monitor's push branch");
}

// ═════════════════════════════════════════════════════════════════════════════
section("boot: a persisted overlay with a bad list and a pushed budget, and the AI client enabled");
{
  // A mock manager, so the boot is fast and deterministic; the assertions are
  // about the agent's own startup, which happens before and after these calls.
  const hits: string[] = [];
  const server = createServer((rq: IncomingMessage, rs: ServerResponse) => {
    const url = (rq.url ?? "").split("?")[0];
    hits.push(`${rq.method} ${url}`);
    rq.on("data", () => { /* drain */ });
    rq.on("end", () => {
      rs.writeHead(200, { "Content-Type": "application/json" });
      if (url === "/api/agents/register") return rs.end(JSON.stringify({ agentId: "review-core-1", status: "registered" }));
      if (url === "/api/agents/config") return rs.end(JSON.stringify({ config: {} }));
      if (url === "/api/agents/actions/pending") return rs.end(JSON.stringify({ actions: [] }));
      return rs.end("{}");
    });
  });
  const port = await new Promise<number>((r) => server.listen(0, "127.0.0.1", () => r((server.address() as { port: number }).port)));
  const dir = mkdtempSync(join(tmpdir(), "exsiem-review-core-"));
  // What a compromised or careless push persists: a non-list logSources (the
  // crash-loop shape) and a CPU budget the module-level collector must be built with.
  writeFileSync(join(dir, "agent-runtime-config.json"), JSON.stringify({ config: { logSources: {}, agentCpuPercent: 17 }, configUpdatedAt: "2026-01-01T00:00:00.000Z" }));
  let stdout = "", stderr = "";
  let exited: number | null = null;
  const child = spawn(process.execPath, [AGENT_PATH], {
    cwd: dir,
    env: {
      ...process.env,
      EXSIEM_URL: `http://127.0.0.1:${port}`,
      EXSIEM_API_KEY: "exs_testonlykey_notasecret",
      ENABLE_AI_CLIENT_MONITOR: "true",
      AI_CLIENT_POLL_SECS: "45",
      ENABLE_OS_LOG: "false",
      ENABLE_REMOTE_UPGRADE: "false",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { stdout += d.toString(); });
  child.stderr.on("data", (d) => { stderr += d.toString(); });
  child.on("exit", (code) => { if (exited === null) exited = code ?? -1; });
  // startCustomLogWatchers (the crash site) runs after the first config pull and
  // before the first metrics flush, so a POST of events proves it was survived.
  const deadline = Date.now() + 40_000;
  while (Date.now() < deadline) {
    if (exited !== null || hits.some((h) => h === "POST /api/agents/logs")) break;
    await new Promise((r) => setTimeout(r, 200));
  }
  // The verdict is the state BEFORE the kill: the kill's own exit event must
  // not read as the agent dying on its own.
  const exitedOnItsOwn = exited;
  if (child.exitCode === null) child.kill("SIGKILL");
  await waitForExit(child);
  await new Promise<void>((r) => server.close(() => r()));
  // Windows releases the directory's handles only after the process is gone;
  // rmSync straight after kill() was EBUSY on the Windows lane.
  await removeDirWhenFree(dir);

  ok(exitedOnItsOwn === null, `the agent is still running after startup (exit ${exitedOnItsOwn}); stderr: ${stderr.replace(/\s+/g, " ").slice(0, 200) || "(empty)"}`);
  ok(!/is not iterable/.test(stderr + stdout), "no 'is not iterable' — a persisted logSources of {} used to throw out of main() on every boot");
  ok(/Ignoring non-list value\(s\) for list setting\(s\): logSources/.test(stderr), "…the agent said (on stderr) which setting it ignored");
  ok(/Log files: none/.test(stdout), "…and the banner read it as an empty list");
  ok(hits.some((h) => h === "POST /api/agents/logs"), `…and it reached the manager past the crash site (${[...new Set(hits)].join(", ")})`);
  ok(/Budget: CPU target 17%/.test(stdout),
    "the CPU budget collector was BUILT with the overlaid value (17%) — with the overlay applied in main() it printed the file default (40%) on every restart");
  ok(/\[ai-client\] Started \(poll every 45s, metadata only\)/.test(stdout),
    "the AI-client collector, enabled through config, is seen ARMED with its configured poll");
  ok(/AIClient : enabled/.test(stdout), "…and the banner says so");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} agent-review-core-fixes: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log("   - " + f); process.exit(1); }
process.exit(0);

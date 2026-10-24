/** ExSIEM — release regression test. */
/**
 * An installed agent checks its host for vulnerabilities from the first day.
 *
 * Three things stood between an agent and a single vulnerability finding:
 *
 *   1. The asset inventory — the installed packages the server matches against
 *      OSV, NVD and MSRC — was OFF by default (agent default, capability
 *      catalogue, Configure dialog). Nothing was assessed until someone found
 *      the switch, and the dialog, reading an unset value as false, wrote false
 *      on the next Save of any other setting.
 *   2. Once on, the scan was armed with a bare setInterval: the first run came a
 *      whole period (24 h) after start, and every restart began that wait again.
 *      A laptop shut down each evening or a server rebooted for patching never
 *      reached a day of uptime and was never assessed. The compliance
 *      assessment had the same schedule.
 *   3. The agent's command runner kept execSync's 1 MiB output limit; a Mac's
 *      system_profiler -json is larger than that with a couple of thousand
 *      applications, the JSON was cut off and the inventory fell back to a list
 *      without versions — nothing on that Mac could be matched.
 *   And a Mac reported itself as "Darwin 23.2.0", which says nothing about which
 *   macOS it runs.
 *
 * Checks: the schedule's arithmetic and timers (agent/exsiem-schedule.js); the
 * agent's wiring, run as a real process for its startup banner; the fleet
 * default the server serves and counts (server/agentConfig.ts); the runner's
 * output limit, by running a command that prints 3 MiB; the macOS name; the
 * docs and CI.
 */
import { readFileSync, mkdtempSync, rmSync, writeFileSync, existsSync, copyFileSync } from "fs";
import { tmpdir } from "os";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { spawn } from "child_process";
import { createRequire } from "module";
import { resolveAgentConfig, AGENT_FLEET_DEFAULTS } from "../server/agentConfig";
import { RUNTIME_JS } from "../server/agentInstaller";
import { AGENT_CAPABILITIES } from "../shared/agentCapabilities";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const require = createRequire(import.meta.url);
const schedule = require("../agent/exsiem-schedule.js");
const inventory = require("../agent/exsiem-inventory.js");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const MIN = 60_000, HOUR = 3_600_000, DAY = 24 * HOUR;

// ───────────────────────── 1. when the first scan runs
console.log("\n1. the first scan runs minutes after start, not a day later");
{
  const now = Date.UTC(2026, 9, 24, 12, 0, 0);
  const { startupDelayMs } = schedule;
  const never = [0, 0.5, 0.999999].map((r) => startupDelayMs(undefined, DAY, now, () => r));
  ok(never.every((d: number) => d >= 1 * MIN && d <= 5 * MIN), `never run: a random 1–5 minutes (${never.map((d: number) => `${Math.round(d / 1000)}s`).join(", ")})`);
  ok(new Set(never).size === 3, "…spread by the random draw, so a fleet restarted together does not arrive together");
  const recent = startupDelayMs(now - HOUR, DAY, now, () => 0);
  ok(recent === 23 * HOUR, `ran an hour ago: waits until it is due, ${recent / HOUR} h (a restart does not repeat it)`);
  const overdue = startupDelayMs(now - 3 * DAY, DAY, now, () => 0);
  ok(overdue === 1 * MIN, `overdue by two days: runs at the earliest slot (${overdue / 1000}s)`);
  const future = startupDelayMs(now + 30 * DAY, DAY, now, () => 0);
  ok(future === 1 * MIN, "a recorded run in the future (the clock moved back) counts as never, not as a month's wait");
  const junk = startupDelayMs("yesterday", DAY, now, () => 0);
  ok(junk === 1 * MIN, "a damaged record counts as never");
  ok(startupDelayMs(now - 1000, 5 * MIN, now, () => 0) === 5 * MIN - 1000,
    "a short period is respected: ran a second ago with a 5-minute period → due in 4 min 59 s");
}

// ───────────────────────── 2. the timers and the record on disk
console.log("\n2. the schedule fires, records only completed runs, and survives a restart");
{
  const dir = mkdtempSync(join(tmpdir(), "exsiem-schedule-"));
  const statePath = join(dir, "agent-schedule-state.json");
  type T = { fn: () => void; ms: number; repeat: boolean; live: boolean };
  const pending: T[] = [];
  const timers = {
    setTimeout: (fn: () => void, ms: number) => { const t = { fn, ms, repeat: false, live: true }; pending.push(t); return t; },
    setInterval: (fn: () => void, ms: number) => { const t = { fn, ms, repeat: true, live: true }; pending.push(t); return t; },
    clearTimeout: (t: T) => { if (t) t.live = false; },
    clearInterval: (t: T) => { if (t) t.live = false; },
  };
  let clock = Date.UTC(2026, 9, 24, 12, 0, 0);
  const flush = () => new Promise((r) => setImmediate(r));
  const fire = (t: T) => { if (!t.repeat) t.live = false; t.fn(); };
  try {
    let runs = 0;
    let answer: boolean | undefined = true;
    const handle = schedule.scheduleCatchUp({ key: "inventory", periodMs: DAY, statePath, now: () => clock, rand: () => 0, timers, fn: async () => { runs++; return answer; } });
    ok(handle.delayMs === MIN && pending.length === 1 && !pending[0].repeat && pending[0].ms === MIN,
      `a fresh agent arms ONE timer, ${handle.delayMs / 1000}s out — not a ${DAY / HOUR} h interval`);
    clock += MIN; fire(pending[0]); await flush();
    ok(runs === 1, "the first scan runs when that timer fires");
    ok(pending.some((t) => t.repeat && t.ms === DAY && t.live), "…and then every period");
    const rec = JSON.parse(readFileSync(statePath, "utf8"));
    ok(rec.inventory === clock, "the completed run is recorded next to the agent (agent-schedule-state.json)");

    // A restart an hour later: the next run is due in 23 h, not now and not in 24.
    clock += HOUR;
    const restarted = schedule.scheduleCatchUp({ key: "inventory", periodMs: DAY, statePath, now: () => clock, rand: () => 0, timers, fn: async () => true });
    ok(restarted.delayMs === 23 * HOUR, `a restart an hour later waits the remaining ${restarted.delayMs / HOUR} h`);
    restarted.cancel();

    // A run that did not complete is not recorded.
    answer = false;
    const before = readFileSync(statePath, "utf8");
    fire(pending.filter((t) => t.repeat && t.live)[0]); await flush();
    ok(readFileSync(statePath, "utf8") === before, "a scan that resolved false (inventory not delivered) does not move the clock");
    answer = undefined;
    const throwing = schedule.scheduleCatchUp({ key: "sca", periodMs: DAY, statePath, now: () => clock, rand: () => 0, timers, fn: async () => { throw new Error("boom"); } });
    fire(pending[pending.length - 1]); await flush();
    ok(!("sca" in JSON.parse(readFileSync(statePath, "utf8"))), "…nor does one that threw");
    throwing.cancel();

    ok(pending.some((t) => t.live), "(before cancel, timers are armed)");
    handle.cancel();
    ok(pending.every((t) => !t.live), `cancel() clears every timer it armed (${pending.filter((t) => t.live).length} left)`);
    writeFileSync(statePath, "{not json");
    ok(JSON.stringify(schedule.readScheduleState(statePath)) === "{}", "a damaged state file reads as empty, never throws");
    ok(!existsSync(`${statePath}.tmp`), "the record is written through a temporary file and renamed");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// ───────────────────────── 3. the agent's wiring
console.log("\n3. the agent: inventory on by default, both daily scans on the catch-up schedule");
{
  const src = read("agent/exsiem-agent.js");
  ok(/enableInventory: getBool\("ENABLE_INVENTORY", "enableInventory", true\)/.test(src), "enableInventory defaults to true");
  ok(/setCatchUpSchedule\("inventory", inventoryTick, inventoryIntervalMs\(\)\)/.test(src) && !/setManagedInterval\("inventory"/.test(src),
    "the inventory is armed on the catch-up schedule at start and on a config change, never on a bare interval");
  ok(/setCatchUpSchedule\("sca", scaTick, scaIntervalMs\(\)\)/.test(src) && !/setManagedInterval\("sca"/.test(src),
    "…and so is the compliance assessment");
  ok(/cancelCatchUpSchedule\("inventory"\)/.test(src) && /for \(const schedule of catchUpSchedules\.values\(\)\) schedule\.cancel\(\)/.test(src),
    "switching it off, or shutting down, cancels the schedule");
  const scanInv = src.slice(src.indexOf("async function scanInventory()"), src.indexOf("// ── Rootkit & anomaly checks"));
  ok(/sendWithRetry\(`\$\{config\.url\}\/api\/agents\/inventory`[\s\S]*return true;[\s\S]*catch \(err\) \{[\s\S]*return false;/.test(scanInv),
    "scanInventory says whether the server received the inventory, so an undelivered one is not recorded as run");
  ok(/return delivered === true;/.test(src), "…and inventoryTick passes that on");
  ok(RUNTIME_JS.includes("exsiem-schedule.js") && /"exsiem-schedule\.js"/.test(src.slice(src.indexOf("const SELFPROTECT_RUNTIME_FILES"), src.indexOf("const SELFPROTECT_RUNTIME_FILES") + 800)),
    "the new module ships with every installer (RUNTIME_JS) and is under self-protection");

  // Run the real agent with no inventory setting at all: the banner states what it will do.
  const dir = mkdtempSync(join(tmpdir(), "exsiem-firstday-agent-"));
  for (const n of RUNTIME_JS) if (existsSync(join(ROOT, "agent", n))) copyFileSync(join(ROOT, "agent", n), join(dir, n));
  try {
    const env: Record<string, string> = { ...process.env as Record<string, string> };
    delete env.ENABLE_INVENTORY;
    const child = spawn(process.execPath, ["exsiem-agent.js"], {
      cwd: dir,
      env: {
        ...env, HTTP_PROXY: "", HTTPS_PROXY: "", http_proxy: "", https_proxy: "",
        EXSIEM_URL: "http://127.0.0.1:9", EXSIEM_API_KEY: "exs_testonlykey_notasecret",
        ENABLE_FIM: "false", ENABLE_SCA: "false", ENABLE_ROOTCHECK: "false", ENABLE_NETWORK_MONITOR: "false", ENABLE_REMOTE_UPGRADE: "false",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let out = "";
    child.stdout.on("data", (d) => { out += d.toString(); });
    child.stderr.on("data", (d) => { out += d.toString(); });
    const deadline = Date.now() + 20_000;
    while (!/Inventory:/.test(out) && Date.now() < deadline) await new Promise((r) => setTimeout(r, 200));
    try { child.kill("SIGKILL"); } catch { /* gone */ }
    await new Promise((r) => child.once("exit", r));
    const line = (out.match(/Inventory:[^\n]*/) ?? ["(no banner)"])[0];
    ok(/Inventory:\s*enabled/.test(out), `a real agent started with no inventory setting says "${line.trim()}"`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// ───────────────────────── 4. the server: the default it serves and counts
console.log("\n4. the server serves the default and counts it");
{
  ok(AGENT_FLEET_DEFAULTS.enableInventory === true, "AGENT_FLEET_DEFAULTS.enableInventory is true");
  ok(resolveAgentConfig(null, null).enableInventory === true,
    "an agent with no group and no config resolves to inventory ON — what GET /api/agents/config sends it, so an older agent that defaulted it off locally hears the new default");
  ok(resolveAgentConfig({ enableInventory: false }, {}).enableInventory === false, "a group that switches it off wins over the default");
  ok(resolveAgentConfig({ enableInventory: false }, { enableInventory: true }).enableInventory === true, "…and the agent's own setting wins over its group");
  ok(resolveAgentConfig(null, { enableInventory: false }).enableInventory === false, "an agent switched off stays off");
  ok(JSON.stringify(resolveAgentConfig({ fimPaths: ["/a"] }, { fimPaths: ["/b"] }).fimPaths) === JSON.stringify(["/b"]), "the merge is otherwise unchanged (arrays replaced, agent wins)");
  const routes = read("server/routes.ts");
  ok(/resolveAgentConfig\(a\.groupId \? groupConfigs\.get\(a\.groupId\) : null, a\.config\)\.enableInventory === true/.test(routes)
    && /const resolved = resolveAgentConfig\(groupConfig, agent\.config as any\);/.test(routes),
    "the Agent Hub's count and the config document both go through resolveAgentConfig, so both see the default");
  const cap = AGENT_CAPABILITIES.find((c: any) => c.configKey === "enableInventory");
  ok(cap?.defaultOn === true, "the capability catalogue lists asset inventory as on by default");
  const page = read("client/src/pages/agents.tsx");
  ok(/enableInventory: cfg\.enableInventory \?\? true,/.test(page),
    "the Configure dialog reads an unset value as ON, so saving another setting no longer switches inventory off");
}

// ───────────────────────── 5. the command runner's output limit
console.log("\n5. a large inventory is read whole");
{
  const big = inventory.safeExec(`"${process.execPath}" -e "process.stdout.write('x'.repeat(3*1024*1024))"`, 20_000);
  ok(big.length === 3 * 1024 * 1024, `a command printing 3 MiB comes back whole (${big.length} bytes; execSync's default limit is 1 MiB)`);
  ok(/maxBuffer: EXEC_MAX_BUFFER/.test(read("agent/exsiem-inventory.js")), "…because every collector's runner sets maxBuffer");
}

// ───────────────────────── 6. macOS by name
console.log("\n6. a Mac reports which macOS it runs");
{
  ok(inventory.describeMacOs("macOS", "14.2.1", "23C71", "23.2.0") === "macOS 14.2.1 (23C71) Darwin 23.2.0", "sw_vers's answers become \"macOS 14.2.1 (23C71) Darwin 23.2.0\"");
  ok(inventory.describeMacOs("Mac OS X", "10.15.7", "19H2026", "19.6.0") === "macOS 10.15.7 (19H2026) Darwin 19.6.0", "…an older \"Mac OS X\" is written macOS too");
  ok(inventory.describeMacOs("", "", "", "23.2.0") === null, "no version from sw_vers → null, and the agent keeps \"Darwin …\" rather than inventing one");
  const inv = read("agent/exsiem-inventory.js");
  ok(/os\.platform\(\) === "darwin"[\s\S]{0,600}sw_vers -productVersion/.test(inv), "osDescription asks sw_vers on darwin");
  const scanner = read("server/vulnScanner.ts");
  ok(/\\b\(darwin\|macos\|mac os\|osx\)\\b/.test(scanner), "the server's software scan still recognises the new string as a Mac (it looks for \"macos\")");
}

// ───────────────────────── 7. docs and CI
console.log("\n7. docs and CI");
{
  const readme = read("README.md");
  ok(/Every agent checks its own host for vulnerabilities from the first day/.test(readme) && /\*\*on by default\*\*/.test(readme), "README says inventory is on by default and when the first scan runs");
  const agentReadme = read("agent/README.md");
  ok(/\| `ENABLE_INVENTORY` \| No \| `true` \|/.test(agentReadme) && /agent-schedule-state\.json/.test(agentReadme), "agent/README.md: the default is true, and the schedule file is named");
  ok(/run: npx tsx tests\/agents-scan-for-vulnerabilities-from-the-first-day\.test\.ts/.test(read(".github/workflows/ci.yml")), "ci.yml runs this gate");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) {
  for (const f of fails) console.log(`  - ${f}`);
  process.exit(1);
}

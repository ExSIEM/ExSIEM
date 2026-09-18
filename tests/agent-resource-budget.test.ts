/**
 * The agent does not get to keep the host's CPU.
 *
 * Only the disk spool was capped. A file-integrity walk over a large tree —
 * hashing every watched file — an inventory enumerating every installed
 * package, and a configuration assessment all ran flat out, as fast as the loop
 * could go. On a build server or a database host that is a core pinned for a
 * minute, and the first thing an operator does about an agent that costs them a
 * core is uninstall it.
 *
 * agent/exsiem-budget.js paces those scans and stands them down when memory is
 * already over budget. Proven here with a frozen clock and an injected CPU
 * meter, so no real time passes and the arithmetic is exact:
 *   1. pacing is measured on CPU time, not wall clock, so an I/O-bound loop is
 *      never slowed;
 *   2. a hot loop is slowed to the target duty cycle, and one sleep can never
 *      be long enough to look like a hang;
 *   3. a budget of 100 is off, and the check runs every N items so pacing does
 *      not cost more than the work;
 *   4. over the memory cap a heavy scan is SKIPPED rather than run and killed
 *      halfway, because a half-finished FIM walk reads as a set of deletions;
 *   5. niceness only ever LOWERS priority, and a platform that refuses is not
 *      fatal;
 *   6. the wiring: FIM paces and is memory-guarded, inventory and the
 *      assessment are guarded, the numbers are pushable but scheduling priority
 *      is not.
 *
 * Run:  npx tsx tests/agent-resource-budget.test.ts
 */
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { AGENT_CAPABILITIES } from "../shared/agentCapabilities";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const requireCjs = createRequire(import.meta.url);
const { createBudget, applyNiceness, MAX_SLEEP_MS } = requireCjs("../agent/exsiem-budget.js");

let passed = 0; let failed = 0; const failures: string[] = [];
function ok(cond: any, msg: string): void { if (cond) passed++; else { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); } }
function eq(actual: any, expected: any, msg: string): void {
  ok(actual === expected, `${msg} (got ${JSON.stringify(actual)}, expected ${JSON.stringify(expected)})`);
}
function section(name: string): void { console.log(`\n── ${name} ──`); }

/** A budget on a frozen clock: `cpu(ms)` burns CPU, `tick(ms)` passes wall time. */
function harness(opts: Record<string, any> = {}) {
  let wallMs = 0; let cpuUs = 0; let slept = 0;
  const b = createBudget({
    now: () => wallMs,
    cpuUsage: () => ({ user: cpuUs, system: 0 }),
    memoryUsage: () => ({ rss: opts.rss ?? 0 }),
    sleep: async (ms: number) => { slept += ms; wallMs += ms; },
    log: opts.log ?? (() => {}),
    ...opts,
  });
  return {
    b,
    burn: (ms: number) => { cpuUs += ms * 1000; wallMs += ms; },
    idle: (ms: number) => { wallMs += ms; },
    slept: () => slept,
  };
}

async function main() {
  section("1. pacing is measured on CPU time, so an I/O-bound loop is never throttled");
  {
    const h = harness({ cpuPercent: 40, checkEveryItems: 5 });
    h.b.begin();
    // 100ms of wall clock, 5ms of CPU: a loop waiting on the disk.
    for (let i = 0; i < 20; i++) { h.idle(5); await h.b.pace(); }
    h.burn(5);
    eq(h.slept(), 0, "a loop that spends its time waiting is never slowed");
    ok(h.b.stats().dutyCycle < 40, `…and its duty cycle is under the target (${h.b.stats().dutyCycle}%)`);
  }

  section("2. a hot loop is slowed to the target, in bounded steps");
  {
    const h = harness({ cpuPercent: 50, checkEveryItems: 2 });
    h.b.begin();
    h.burn(90); h.idle(10);              // 90ms CPU in 100ms wall = 90%
    await h.b.pace(); await h.b.pace();  // the second call measures
    ok(h.slept() > 0, `an over-budget loop sleeps (${h.slept()}ms)`);
    const duty = h.b.stats().dutyCycle;
    ok(duty <= 51, `…until the duty cycle is back at the target (${duty}%)`);

    const hot = harness({ cpuPercent: 10, checkEveryItems: 1 });
    hot.b.begin();
    hot.burn(5000);                      // five seconds of CPU at a 10% budget
    await hot.b.pace();
    ok(hot.slept() <= MAX_SLEEP_MS, `one sleep is capped at ${MAX_SLEEP_MS}ms, so a very hot batch cannot look like a hang (slept ${hot.slept()}ms)`);
  }

  section("3. a budget of 100 is off, and the check is cheap");
  {
    const off = harness({ cpuPercent: 100, checkEveryItems: 1 });
    off.b.begin(); off.burn(500);
    await off.b.pace();
    eq(off.slept(), 0, "cpuPercent 100 disables pacing entirely");

    const h = harness({ cpuPercent: 1, checkEveryItems: 50 });
    h.b.begin(); h.burn(100);
    for (let i = 0; i < 49; i++) await h.b.pace();
    eq(h.slept(), 0, "…and below the check interval nothing is measured, so pacing costs less than the work");
    await h.b.pace();
    ok(h.slept() > 0, "…the 50th call measures and acts");
    eq(h.b.stats().paceCalls, 50, "every call is counted for the health surface");

    const clamped = createBudget({ cpuPercent: 0 });
    eq(clamped.cpuPercent(), 1, "a nonsensical 0% clamps to 1 rather than stopping every scan forever");
    eq(createBudget({ cpuPercent: 9999 }).cpuPercent(), 100, "…and an absurd value clamps to off");
    eq(createBudget({ cpuPercent: "abc" }).cpuPercent(), 40, "…and a non-number falls back to the default");
  }

  section("4. over the memory cap the scan stands down instead of dying halfway");
  {
    const logged: string[] = [];
    const over = harness({ memMb: 100, rss: 300 * 1048576, log: (m: string) => logged.push(m) });
    eq(over.b.withinMemory("File-integrity scan"), false, "a scan is refused when RSS is over the cap");
    ok(logged.some((m) => /File-integrity scan skipped/.test(m)), "…and says which scan");
    ok(logged.some((m) => /reads as a set of deletions/.test(m)),
      "…and why standing down beats being killed mid-walk");
    ok(logged.some((m) => /AGENT_MAX_MEMORY_MB/.test(m)), "…naming the setting that changes it");
    eq(over.b.stats().scansSkipped, 1, "the skip is counted");

    const under = harness({ memMb: 100, rss: 50 * 1048576 });
    eq(under.b.withinMemory(), true, "under the cap it runs");
    const uncapped = harness({ memMb: 0, rss: 8_000 * 1048576 });
    eq(uncapped.b.withinMemory(), true, "a cap of 0 means no cap");
    const broken = createBudget({ memMb: 100, memoryUsage: () => { throw new Error("no /proc"); } });
    eq(broken.withinMemory(), true, "a host that cannot report memory is allowed to scan rather than blocked");

    // The warning is rate-limited: a scan every 60s must not print every time.
    const spam: string[] = [];
    let t = 0;
    const rl = createBudget({ memMb: 1, memoryUsage: () => ({ rss: 999 * 1048576 }), now: () => t, log: (m: string) => spam.push(m) });
    rl.withinMemory(); rl.withinMemory(); t += 5_000; rl.withinMemory();
    eq(spam.length, 1, "the over-budget message is logged once a minute, not once a scan");
    t += 61_000; rl.withinMemory();
    eq(spam.length, 2, "…and again after the minute");
    eq(rl.stats().scansSkipped, 4, "…while every skip is still counted");
  }

  section("5. niceness only lowers, and a refusal is not fatal");
  {
    const calls: number[] = [];
    const os = { setPriority: (_pid: number, n: number) => calls.push(n), getPriority: () => calls[calls.length - 1] ?? 0 };
    eq(applyNiceness(10, { os }), 10, "a positive niceness is applied");
    eq(applyNiceness(99, { os }), 19, "…clamped to the maximum the platform defines");
    eq(applyNiceness(0, { os }), null, "0 leaves scheduling alone");
    eq(applyNiceness(-5, { os }), null, "a negative value is refused — RAISING priority needs privilege and is not the agent's business");
    eq(applyNiceness("x", { os }), null, "…as is a non-number");
    eq(calls.length, 2, "…and neither reached the platform");
    const logged: string[] = [];
    const refuses = { setPriority: () => { throw new Error("EPERM"); }, getPriority: () => 0 };
    eq(applyNiceness(10, { os: refuses, log: (m: string) => logged.push(m) }), null, "a platform that refuses returns null");
    ok(logged.some((m) => /continuing at the default priority/.test(m)), "…and says the agent carries on");
  }

  section("6. wiring: the hot loops use it, the numbers are pushable, scheduling is not");
  {
    const agent = readFileSync(join(ROOT, "agent/exsiem-agent.js"), "utf8");
    ok(/const \{ createBudget, applyNiceness \} = require\("\.\/exsiem-budget"\);/.test(agent), "the agent requires the module");
    const fim = agent.slice(agent.indexOf("async function scanFim("), agent.indexOf("async function scanFim(") + 2500);
    ok(/budget\.withinMemory\("File-integrity scan"\)/.test(fim), "the FIM walk stands down when memory is over budget");
    ok(/budget\.begin\(\);/.test(fim), "…starts a fresh measurement window");
    ok(/await budget\.pace\(\);/.test(fim), "…and paces the per-file loop, which is the agent's hottest");
    ok(/budget\.withinMemory\("Inventory scan"\)/.test(agent), "the inventory scan is guarded");
    ok(/budget\.withinMemory\("Configuration assessment"\)/.test(agent), "…and the configuration assessment");
    ok(/applyNiceness\(config\.agentNiceness/.test(agent), "niceness is applied at boot");
    ok(/function rebuildBudget\(\)/.test(agent) && /rebuildBudget\(\);/.test(agent), "a pushed number takes effect without a restart");

    const remote = agent.slice(agent.indexOf("const REMOTE_CONFIG_KEYS = ["), agent.indexOf("const SECURITY_ENABLE_KEYS"));
    ok(/"agentCpuPercent"/.test(remote) && /"agentMaxMemoryMb"/.test(remote), "the two numbers are centrally pushable");
    ok(!/"agentNiceness"/.test(remote),
      "scheduling priority is NOT pushable — a server that could deprioritise the agent could also delay its own alerts");
    const schema = readFileSync(join(ROOT, "shared/schema.ts"), "utf8");
    const update = schema.slice(schema.indexOf("export const updateAgentConfigSchema"), schema.indexOf("export const updateAgentConfigSchema") + 8000);
    ok(/agentCpuPercent: z\.number\(\)\.int\(\)\.min\(1\)\.max\(100\)/.test(update), "…and bounded server-side");
    ok(!/^\s*agentNiceness:/m.test(update), "…while the strict schema declares no niceness key at all, so a push carrying one is refused");

    const { RUNTIME_JS } = await import("../server/agentInstaller");
    ok(RUNTIME_JS.includes("exsiem-budget.js"), "the installers ship it");
    ok(/"exsiem-budget\.js",/.test(agent), "self-protection covers it");
    const cap = AGENT_CAPABILITIES.find((c) => c.id === "budget");
    ok(!!cap && cap.configKey === "agentCpuPercent", "the capability catalog describes it");

    const conf = readFileSync(join(ROOT, "docs/CONFIGURATION.md"), "utf8");
    ok(/AGENT_CPU_PERCENT/.test(conf) && /AGENT_MAX_MEMORY_MB/.test(conf) && /AGENT_NICENESS/.test(conf), "the reference documents all three");
    ok(/\| `AGENT_CPU_PERCENT` \| `40` \|/.test(conf), "…with the default the code uses");
    const readme = readFileSync(join(ROOT, "README.md"), "utf8");
    ok(/CPU/.test(readme) && /budget/i.test(readme), "README mentions the budget");
    const ci = readFileSync(join(ROOT, ".github/workflows/ci.yml"), "utf8");
    ok(/npx tsx tests\/agent-resource-budget\.test\.ts/.test(ci), "CI runs this gate");
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Agent resource budget: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
  console.log("\n✅ the scans pace themselves and stand down rather than take the host");
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });

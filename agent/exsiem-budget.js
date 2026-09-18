/**
 * ExSIEM agent resource budget: the endpoint keeps its CPU.
 *
 * Only the disk spool was capped. Everything else the agent does at scale — a
 * file-integrity walk over 50,000 files hashing each one, an inventory
 * enumerating every installed package, a configuration assessment running a
 * hundred checks — ran flat out, as fast as the loop could go. On a build
 * server or a busy database host that is a core pinned for a minute, and the
 * first thing an operator does about an agent that costs them a core is
 * uninstall it.
 *
 * Two mechanisms, both cooperative and both honest about what they cost:
 *
 *   1. PACING. A scan calls `await budget.pace()` between work items. The
 *      budget measures the CPU time this process actually consumed (not wall
 *      clock, so an I/O-bound loop is never throttled) and, when the duty cycle
 *      is above target, sleeps long enough to bring it back. The scan takes
 *      longer and the host keeps working. A budget of 100 is off.
 *
 *   2. MEMORY SHEDDING. Before a heavy scan starts, `withinMemory()` compares
 *      RSS against a cap. Over it, the scan is SKIPPED and says so, rather than
 *      being run and killed by the OOM killer halfway through — which is worse,
 *      because a half-finished FIM walk looks like a set of deletions.
 *
 * What this is not: a hard limit. Node cannot bound its own CPU share, and a
 * heap cap can only be set at process start. This is what the agent can
 * actually enforce from inside itself, and the numbers it reports are measured
 * rather than assumed.
 *
 * Pure and fully injectable (clock, cpuUsage, memoryUsage, sleep) so the gate
 * drives it deterministically with no real time passing.
 *
 * #StumpIndustriesLLC;)
 */
"use strict";

const DEFAULT_CPU_PERCENT = 40;
const DEFAULT_CHECK_EVERY = 25;
const MAX_SLEEP_MS = 250;

/**
 * @param {{
 *   cpuPercent?: number,        // target duty cycle, 1..100 (100 = no pacing)
 *   memMb?: number,             // RSS cap for heavy scans; 0 = no cap
 *   checkEveryItems?: number,   // how often pace() actually measures
 *   now?: () => number,
 *   cpuUsage?: () => {user: number, system: number},   // microseconds, like process.cpuUsage()
 *   memoryUsage?: () => {rss: number},
 *   sleep?: (ms: number) => Promise<void>,
 *   log?: (m: string) => void,
 * }} options
 */
function createBudget(options = {}) {
  const rawCpu = parseInt(options.cpuPercent, 10);
  const cpuPercent = Math.max(1, Math.min(100, Number.isFinite(rawCpu) ? rawCpu : DEFAULT_CPU_PERCENT));
  const memBytes = Math.max(0, (parseInt(options.memMb, 10) || 0)) * 1024 * 1024;
  const checkEvery = Math.max(1, Math.min(10_000, parseInt(options.checkEveryItems, 10) || DEFAULT_CHECK_EVERY));
  const now = typeof options.now === "function" ? options.now : () => Date.now();
  const cpuUsage = typeof options.cpuUsage === "function" ? options.cpuUsage : () => process.cpuUsage();
  const memoryUsage = typeof options.memoryUsage === "function" ? options.memoryUsage : () => process.memoryUsage();
  const sleep = typeof options.sleep === "function" ? options.sleep : (ms) => new Promise((r) => setTimeout(r, ms));
  const log = options.log || ((m) => console.warn("[budget] " + m));

  let items = 0;
  let windowStartMs = now();
  let windowStartCpuUs = cpuTotalUs();
  let sleptMs = 0;
  let paceCalls = 0;
  let scansSkipped = 0;
  // -Infinity, not 0: with a frozen or very early clock, `now() - 0 > 60_000`
  // is false, so the FIRST over-budget message would never be printed.
  let lastMemWarnMs = -Infinity;

  function cpuTotalUs() {
    try { const u = cpuUsage(); return (u.user || 0) + (u.system || 0); }
    catch { return 0; }
  }

  /** Reset the measurement window — called at the start of each scan. */
  function begin() {
    windowStartMs = now();
    windowStartCpuUs = cpuTotalUs();
    items = 0;
  }

  /**
   * Account for `n` units of work and, when the duty cycle is over budget,
   * sleep long enough to bring it back. Measured on CPU time, so a loop that
   * spends its life in I/O is never slowed down.
   */
  async function pace(n = 1) {
    paceCalls++;
    items += Math.max(1, n);
    if (cpuPercent >= 100) return 0;
    if (items < checkEvery) return 0;
    items = 0;

    const elapsedMs = Math.max(1, now() - windowStartMs);
    const cpuMs = Math.max(0, (cpuTotalUs() - windowStartCpuUs) / 1000);
    const duty = (cpuMs / elapsedMs) * 100;
    if (duty <= cpuPercent) return 0;

    // To hold `cpuPercent`, the work done so far needs a total window of
    // cpuMs / (cpuPercent/100). Sleep the difference, capped so one very hot
    // batch cannot stall a scan for a visible pause.
    const targetWindowMs = cpuMs / (cpuPercent / 100);
    const waitMs = Math.min(MAX_SLEEP_MS, Math.round(targetWindowMs - elapsedMs));
    if (waitMs <= 0) return 0;
    sleptMs += waitMs;
    await sleep(waitMs);
    return waitMs;
  }

  /**
   * Is there room to run a heavy scan? Over the cap, the scan is skipped and
   * the reason is logged at most once a minute.
   */
  function withinMemory(what = "scan") {
    if (memBytes <= 0) return true;
    let rss = 0;
    try { rss = memoryUsage().rss || 0; } catch { return true; }
    if (rss <= memBytes) return true;
    scansSkipped++;
    const t = now();
    if (t - lastMemWarnMs > 60_000) {
      lastMemWarnMs = t;
      log(`${what} skipped: RSS ${(rss / 1048576).toFixed(0)}MB is over the ${(memBytes / 1048576).toFixed(0)}MB budget (AGENT_MAX_MEMORY_MB). Raising the budget or narrowing what is watched is the fix; running anyway risks the scan being killed mid-walk, which reads as a set of deletions.`);
    }
    return false;
  }

  function stats() {
    const elapsedMs = Math.max(1, now() - windowStartMs);
    const cpuMs = Math.max(0, (cpuTotalUs() - windowStartCpuUs) / 1000);
    return {
      cpuPercentTarget: cpuPercent,
      memMbCap: Math.round(memBytes / 1048576),
      dutyCycle: Number(((cpuMs / elapsedMs) * 100).toFixed(1)),
      sleptMs,
      paceCalls,
      scansSkipped,
    };
  }

  return { begin, pace, withinMemory, stats, cpuPercent: () => cpuPercent, memMb: () => Math.round(memBytes / 1048576) };
}

/**
 * Lower this process's scheduling priority, so a scan yields to whatever the
 * host is actually for. Lowering never needs privilege; RAISING does, which is
 * why a positive value is the only thing accepted. Returns the priority that
 * is now in effect, or null when the platform refused.
 */
function applyNiceness(niceness, deps = {}) {
  const os = deps.os || require("os");
  const log = deps.log || ((m) => console.warn("[budget] " + m));
  const n = parseInt(niceness, 10);
  if (!Number.isFinite(n) || n <= 0) return null;   // 0 or unset = leave scheduling alone
  const clamped = Math.min(19, n);
  try {
    os.setPriority(0, clamped);
    return os.getPriority(0);
  } catch (e) {
    // Windows maps niceness onto priority classes and can refuse; a container
    // may have no permission. Never fatal — it is an optimisation.
    log(`could not lower process priority to ${clamped} (${e && e.message}) — continuing at the default priority`);
    return null;
  }
}

module.exports = { createBudget, applyNiceness, DEFAULT_CPU_PERCENT, DEFAULT_CHECK_EVERY, MAX_SLEEP_MS };

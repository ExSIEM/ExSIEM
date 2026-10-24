/**
 * When the agent's once-a-day scans run: the asset inventory (installed
 * packages, which the server matches against vulnerability data) and the
 * compliance assessment.
 *
 * They used to be armed with a bare setInterval, so the FIRST run came one
 * whole period after the agent started — 24 hours by default — and every
 * restart began that wait again. A laptop shut down each evening, a server
 * patched and rebooted weekly, an agent that updated itself: none reached a
 * day of uptime, so their packages were never sent and nothing was ever
 * checked for vulnerabilities, while the console showed the capability on.
 *
 * Now the time of each scan's last completed run is kept next to the agent
 * (agent-schedule-state.json, beside agent-fim-baseline.json and the spool),
 * and on start a scan that is due runs soon: after a random one to five
 * minutes, so registration and config come first and a fleet restarted
 * together does not reach the server in the same second. A scan that ran
 * recently waits until it is due, so a restart does not repeat it.
 *
 * Only a COMPLETED run moves the clock: an inventory the server never
 * received is retried at the next start and the next period, not counted.
 *
 * Gate: tests/agents-scan-for-vulnerabilities-from-the-first-day.test.ts.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const fs = require("fs");

const FIRST_RUN_MIN_DELAY_MS = 60 * 1000;
const FIRST_RUN_MAX_DELAY_MS = 5 * 60 * 1000;
/** A recorded run this far in the future means the clock moved back; treat it as never. */
const FUTURE_TOLERANCE_MS = 10 * 60 * 1000;

/**
 * How long after start the first run waits. Pure.
 *   never run / unreadable / in the future → a random 1–5 minutes;
 *   ran before → when it is due again, but never sooner than 1–5 minutes and
 *   never later than one period.
 */
function startupDelayMs(lastRunAt, periodMs, now, rand = Math.random) {
  const r = Math.min(Math.max(Number(rand()) || 0, 0), 0.999999);
  const jitter = FIRST_RUN_MIN_DELAY_MS + Math.floor(r * (FIRST_RUN_MAX_DELAY_MS - FIRST_RUN_MIN_DELAY_MS));
  const period = Number(periodMs) > 0 ? Number(periodMs) : 24 * 60 * 60 * 1000;
  const last = Number(lastRunAt);
  if (!Number.isFinite(last) || last <= 0 || last > now + FUTURE_TOLERANCE_MS) return jitter;
  const due = last + period - now;
  return Math.max(jitter, Math.min(due, period));
}

/** The recorded runs; an absent or damaged file is an empty record, never an error. */
function readScheduleState(file) {
  try {
    const parsed = JSON.parse(fs.readFileSync(file, "utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

/** Record a completed run. Written to a temporary file and renamed, so a crash mid-write leaves the old record. */
function recordScheduledRun(file, key, at) {
  const state = readScheduleState(file);
  state[key] = at;
  const tmp = `${file}.tmp`;
  try {
    fs.writeFileSync(tmp, JSON.stringify(state), { encoding: "utf8", mode: 0o600 });
    fs.renameSync(tmp, file);
  } catch {
    // A read-only or full disk costs one extra scan at the next start, nothing more.
  }
}

/**
 * Arm a once-a-period scan that catches up after a restart.
 *   fn        resolves false when the run did not complete (anything else counts as done)
 *   statePath where completed runs are recorded
 * Returns { delayMs, cancel() }.
 */
function scheduleCatchUp({ key, periodMs, fn, statePath, now = Date.now, rand = Math.random, timers = { setTimeout, setInterval, clearTimeout, clearInterval } }) {
  let timeout = null;
  let interval = null;
  let cancelled = false;
  const run = async () => {
    if (cancelled) return;
    let completed;
    try {
      completed = (await fn()) !== false;
    } catch {
      completed = false;
    }
    if (completed && !cancelled) recordScheduledRun(statePath, key, now());
  };
  const delayMs = startupDelayMs(readScheduleState(statePath)[key], periodMs, now(), rand);
  timeout = timers.setTimeout(() => {
    timeout = null;
    if (cancelled) return;
    void run();
    interval = timers.setInterval(() => { void run(); }, periodMs);
  }, delayMs);
  return {
    delayMs,
    cancel() {
      cancelled = true;
      if (timeout) timers.clearTimeout(timeout);
      if (interval) timers.clearInterval(interval);
      timeout = null;
      interval = null;
    },
  };
}

module.exports = {
  startupDelayMs,
  readScheduleState,
  recordScheduledRun,
  scheduleCatchUp,
  FIRST_RUN_MIN_DELAY_MS,
  FIRST_RUN_MAX_DELAY_MS,
};

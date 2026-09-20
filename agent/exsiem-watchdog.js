/**
 * ExSIEM Endpoint Agent — service watchdog (tamper RESISTANCE).
 *
 * exsiem-selfprotect.js makes tampering tamper-EVIDENT: it notices a killed
 * agent, an edited config, a swapped module, and reports them. What it cannot do
 * is put anything back. So the cheapest way to blind an endpoint stayed open —
 * `schtasks /delete /tn "ExSIEM Agent" /f`, or `systemctl disable --now`. The
 * agent keeps running until the next reboot, reports nothing unusual about it,
 * and then simply never comes back.
 *
 * This closes that: the agent checks that the thing which starts it still exists,
 * and where it can, PUTS IT BACK.
 *
 * HONEST SCOPE, because the difference matters. This raises the cost of a casual
 * or scripted removal — the overwhelmingly common case, including an
 * administrator "cleaning up" and malware running a one-liner. It does NOT make
 * the agent unkillable: anything running as SYSTEM or root on a box it owns can
 * stop the process first and then remove the service, and nothing running as an
 * ordinary process can prevent that. What it guarantees is that a removal which
 * leaves the agent alive is undone and reported.
 *
 * Re-registration NEVER rebuilds a service definition from a copy kept here — a
 * second copy of the unit file or task XML is how the watchdog and the installer
 * come to disagree. On Windows it re-runs the INSTALLER'S OWN registration
 * (`ExSIEMAgent.exe --register-task`); under systemd/launchd it can re-enable a
 * unit that still exists but was disabled, and when the unit file itself is gone
 * it reports that and says what to run, because inventing one would be worse.
 *
 * Every external effect is injected, so this is unit-testable with no live
 * service manager. Zero dependencies.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const TASK_NAME = "ExSIEM Agent";

/**
 * Is the thing that starts this agent still registered?
 *
 * Returns { present, canRepair, detail }. `canRepair` says whether repair() has
 * a real chance — an unknown state is never reported as broken, because a
 * watchdog that "repairs" a healthy service on a bad probe is worse than none.
 */
// `systemctl is-enabled` answers on STDOUT and, for anything but an enabled
// unit, exits NON-ZERO: "disabled", "masked" and "not-found" are all exit 1
// with the state on stdout. An injected exec built on execFileSync therefore
// THROWS for exactly the states this module exists to catch, and the error
// carries the answer in e.stdout. Reading it there is what turns
// `systemctl disable exsiem-agent` — the case named in the header — from
// "could not determine service state" into a repair and a tamper event.
function stdoutOfError(e) {
  const out = e && e.stdout;
  if (typeof out === "string") return out;
  if (out && typeof out.toString === "function" && Buffer.isBuffer(out)) return out.toString("utf8");
  return "";
}

// The words systemctl is-enabled can print (systemctl(1)). Anything else is an
// UNKNOWN — never "removed", because a watchdog that repairs on a word it does
// not recognise is the failure mode the header warns about.
const SYSTEMD_PRESENT = new Set(["enabled", "enabled-runtime", "static", "indirect", "generated", "transient", "alias", "linked", "linked-runtime"]);
const SYSTEMD_GONE = new Set(["not-found", "masked", "masked-runtime"]);

function systemdState(rawOut) {
  const state = String(rawOut || "").trim().split(/\s+/)[0] || "";
  if (!state) return { present: true, canRepair: false, detail: "systemd did not answer — state unknown, taking no action" };
  if (SYSTEMD_PRESENT.has(state)) return { present: true, canRepair: true, detail: `systemd unit ${state}` };
  if (state === "disabled") return { present: false, canRepair: true, detail: "systemd unit is DISABLED" };
  // "not-found" / "masked" — the unit is gone or deliberately blocked.
  if (SYSTEMD_GONE.has(state)) return { present: false, canRepair: false, detail: `systemd unit is ${state}` };
  return { present: true, canRepair: false, detail: `systemd answered '${state}' — state unknown, taking no action` };
}

function checkService(o) {
  const { platform, exec, isSea } = o;
  try {
    if (platform === "win32") {
      const out = exec("schtasks.exe", ["/Query", "/TN", TASK_NAME]);
      const present = typeof out === "string" && out.toLowerCase().includes("exsiem");
      return { present, canRepair: !!isSea, detail: present ? "scheduled task present" : "scheduled task is MISSING" };
    }
    if (platform === "darwin") {
      const out = exec("launchctl", ["list"]);
      const present = typeof out === "string" && out.includes("com.exsiem.agent");
      return { present, canRepair: true, detail: present ? "launchd daemon loaded" : "launchd daemon is NOT loaded" };
    }
    // systemd. "enabled" and "disabled" are both ANSWERS — the unit exists. A
    // failure to answer at all is an unknown, not a missing unit.
    let out;
    try {
      out = exec("systemctl", ["is-enabled", "exsiem-agent"]);
    } catch (e) {
      // Non-zero exit WITH the state on stdout is the normal way systemctl says
      // "disabled" / "masked" / "not-found". Only a probe that said nothing is
      // a genuinely unknown state.
      out = stdoutOfError(e);
      if (!String(out).trim()) throw e;
    }
    return systemdState(out);
  } catch (e) {
    // A throwing probe is an unknown. On Windows schtasks /Query exits non-zero
    // when the task is absent, which IS the answer — distinguish the two by the
    // message rather than assuming the worst.
    const msg = String((e && e.message) || e);
    if (platform === "win32" && /cannot find|does not exist|ERROR:/i.test(msg)) {
      return { present: false, canRepair: !!o.isSea, detail: "scheduled task is MISSING" };
    }
    return { present: true, canRepair: false, detail: `could not determine service state: ${msg}` };
  }
}

/**
 * Put it back. Returns { repaired, detail }.
 *
 * Re-runs the installer's own registration rather than reproducing it.
 */
function repairService(o) {
  const { platform, exec, execPath, isSea } = o;
  try {
    if (platform === "win32") {
      if (!isSea) {
        return { repaired: false, detail: "this agent was installed by script; re-run the installer to restore the task" };
      }
      exec(execPath, ["--register-task"]);
      return { repaired: true, detail: "scheduled task re-registered by the agent" };
    }
    if (platform === "darwin") {
      exec("launchctl", ["load", "-w", "/Library/LaunchDaemons/com.exsiem.agent.plist"]);
      return { repaired: true, detail: "launchd daemon reloaded" };
    }
    exec("systemctl", ["enable", "--now", "exsiem-agent"]);
    return { repaired: true, detail: "systemd unit re-enabled" };
  } catch (e) {
    return { repaired: false, detail: `repair failed: ${String((e && e.message) || e)}` };
  }
}

/**
 * One watchdog pass. Silent when healthy — an alert every five minutes saying
 * nothing happened is how real ones get filtered out.
 */
function watchdogTick(o) {
  if (typeof o.suspended === "function" && o.suspended()) return { skipped: "suspended" };
  const state = checkService(o);
  if (state.present) return { ok: true, detail: state.detail };

  const repair = state.canRepair ? repairService(o) : { repaired: false, detail: state.detail };
  const emit = typeof o.emit === "function" ? o.emit : () => {};
  emit({
    message:
      `Agent service was REMOVED from this endpoint (${state.detail}). ` +
      (repair.repaired
        ? "The agent restored it — the endpoint stays monitored."
        : `The agent could NOT restore it: ${repair.detail}. This endpoint stops reporting when the agent next stops.`),
    level: "error",
    source: "agent-tamper",
    category: "agent-tamper",
    metadata: { event: "service-removed", repaired: repair.repaired, detail: state.detail, repairDetail: repair.detail },
  });
  return { ok: false, repaired: repair.repaired, detail: repair.detail };
}

module.exports = { checkService, repairService, watchdogTick, systemdState, TASK_NAME };

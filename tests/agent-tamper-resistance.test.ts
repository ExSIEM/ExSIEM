/**
 * Tamper RESISTANCE, as distinct from tamper evidence.
 *
 * exsiem-selfprotect.js already notices a killed agent, an edited config and a
 * swapped module, and reports them. What it cannot do is put anything back — so
 * the cheapest way to blind an endpoint stayed wide open:
 *
 *     schtasks /delete /tn "ExSIEM Agent" /f
 *     systemctl disable --now exsiem-agent
 *
 * One line, and the agent keeps running until the next reboot. Nothing looks
 * wrong. Then the endpoint simply never comes back, weeks later, and the reason
 * is long gone from anyone's memory.
 *
 * Two things close it, and this file pins the behaviour of both:
 *   • a watchdog that checks the service still exists and restores it;
 *   • an uninstall token, so removing the agent locally stops being a one-liner.
 *
 * Neither claims to make the agent unkillable, and the assertions below are
 * written so that a change which quietly overclaims fails here.
 *
 * Run:
 *   npx tsx tests/agent-tamper-resistance.test.ts
 */
import { createRequire } from "module";
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { AGENT_CAPABILITIES } from "../shared/agentCapabilities";
import { RUNTIME_JS } from "../server/agentInstaller";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const req = createRequire(import.meta.url);
const wd = req("../agent/exsiem-watchdog.js");

// ───────────────────────── 1. what the probe concludes, and what it refuses to
console.log("\n1. the probe distinguishes 'removed' from 'I could not tell'");
{
  const win = (fn: () => string) => wd.checkService({ platform: "win32", isSea: true, exec: fn });
  ok(win(() => "TaskName: \\ExSIEM Agent   Status: Running").present, "a listed Windows task reads as present");
  ok(!win(() => { const e: any = new Error("ERROR: The system cannot find the file specified."); throw e; }).present,
    "schtasks exiting non-zero because the task is absent reads as MISSING — that IS the answer, not a probe failure");
  const unknown = win(() => { throw new Error("RPC server unavailable"); });
  ok(unknown.present === true && unknown.canRepair === false,
    "a probe that fails for any OTHER reason is an UNKNOWN and takes no action — a watchdog that 'repairs' a healthy service on a bad probe is worse than none");

  const lin = (out: string) => wd.checkService({ platform: "linux", exec: () => out });
  ok(lin("enabled\n").present, "systemd 'enabled' is present");
  ok(lin("static\n").present, "…so is 'static' — the unit exists, it simply has no enablement symlink");
  ok(!lin("disabled\n").present && lin("disabled\n").canRepair, "'disabled' is removal, and is repairable");
  ok(!lin("not-found\n").present && !lin("not-found\n").canRepair,
    "'not-found' is removal that CANNOT be repaired from here — the unit file is gone and inventing one would be worse than saying so");
  ok(lin("").present === true && lin("").canRepair === false,
    "silence from systemd is an unknown, not a missing unit");

  // `systemctl is-enabled` exits NON-ZERO for disabled / masked / not-found, with
  // the state on stdout — so an exec built on execFileSync THROWS for exactly the
  // states the watchdog exists to catch. The error carries the answer in
  // e.stdout; the probe must read it there, not file it as "unknown".
  const thrown = (stdout: string) => wd.checkService({
    platform: "linux",
    exec: () => { throw Object.assign(new Error("Command failed: systemctl is-enabled exsiem-agent"), { status: 1, stdout, stderr: "" }); },
  });
  ok(!thrown("disabled\n").present && thrown("disabled\n").canRepair && /DISABLED/.test(thrown("disabled\n").detail),
    "'disabled' delivered as a non-zero exit (the real systemctl behaviour, and the attacker's `systemctl disable`) is removal, and repairable");
  ok(!thrown("masked\n").present && !thrown("masked\n").canRepair, "'masked' on a non-zero exit is removal that cannot be repaired from here");
  ok(!thrown("not-found\n").present && !thrown("not-found\n").canRepair, "'not-found' on a non-zero exit likewise");
  ok(thrown("").present === true && thrown("").canRepair === false && /could not determine/.test(thrown("").detail),
    "a non-zero exit that said NOTHING is still an unknown — taking no action");
  const bufOut = wd.checkService({ platform: "linux", exec: () => { throw Object.assign(new Error("x"), { stdout: Buffer.from("disabled\n") }); } });
  ok(!bufOut.present && bufOut.canRepair, "…and a Buffer stdout (no encoding option) is read the same way");
  ok(lin("wibble\n").present === true && lin("wibble\n").canRepair === false,
    "a word systemctl never prints is an unknown, not a removal — a watchdog that repairs on a word it does not recognise is the failure the header warns about");
  ok(lin("indirect\n").present && lin("alias\n").present && lin("generated\n").present,
    "the other states systemctl(1) documents for an existing unit read as present");
}

// ───────────────────────── 2. repair re-runs the installer, never a copy of it
console.log("\n2. repair re-runs the installer's own registration");
{
  const calls: string[][] = [];
  const exec = (c: string, a: string[]) => { calls.push([c, ...a]); return ""; };
  const r = wd.repairService({ platform: "win32", isSea: true, execPath: "C:\\PF\\ExSIEMAgent.exe", exec });
  ok(r.repaired, "a Windows executable install can restore its own task");
  ok(calls.some((c) => c[0] === "C:\\PF\\ExSIEMAgent.exe" && c[1] === "--register-task"),
    `…by invoking ITSELF with --register-task (${JSON.stringify(calls)}) — a second copy of the task definition here is how the watchdog and the installer come to disagree`);

  const sea = readFileSync(join(ROOT, "agent", "exsiem-agent-sea.js"), "utf8");
  ok(/has\("--register-task"\)/.test(sea), "the executable really has that mode");
  ok(/const state = registerTask\(dir\);/.test(sea),
    "…and it calls the SAME registerTask() the install uses");

  const script = wd.repairService({ platform: "win32", isSea: false, execPath: "node", exec: () => "" });
  ok(!script.repaired && /re-run the installer/.test(script.detail),
    "a script-installed Windows agent says what to do instead of pretending it fixed something");

  calls.length = 0;
  ok(wd.repairService({ platform: "linux", exec }).repaired, "systemd is re-enabled");
  ok(calls.some((c) => c.join(" ") === "systemctl enable --now exsiem-agent"), "…with enable --now");
}

// ───────────────────────── 3. the tick: silent when healthy, loud when not
console.log("\n3. it is silent when healthy and explicit when it is not");
{
  const events: any[] = [];
  const healthy = wd.watchdogTick({
    platform: "linux", exec: () => "enabled\n", emit: (e: any) => events.push(e),
  });
  ok(healthy.ok && events.length === 0,
    "a healthy service emits NOTHING — an alert every five minutes saying nothing happened is how real ones get filtered out");

  events.length = 0;
  const broken = wd.watchdogTick({
    platform: "linux", exec: (c: string, a: string[]) => (a[0] === "is-enabled" ? "disabled\n" : ""),
    emit: (e: any) => events.push(e),
  });
  ok(broken.repaired, "a disabled unit is repaired");

  // The same removal as systemctl really reports it: exit 1, "disabled" on
  // stdout, so the injected execFileSync throws. Before the probe read
  // e.stdout this was {canRepair:false, "could not determine service state"} —
  // no repair, no tamper event, for the one case the module header names.
  {
    const evs: any[] = [];
    const calls: string[][] = [];
    const tick = wd.watchdogTick({
      platform: "linux",
      exec: (c: string, a: string[]) => {
        calls.push([c, ...a]);
        if (a[0] === "is-enabled") throw Object.assign(new Error("Command failed: systemctl is-enabled exsiem-agent"), { status: 1, stdout: "disabled\n", stderr: "" });
        return "";
      },
      emit: (e: any) => evs.push(e),
    });
    ok(tick.ok === false && tick.repaired === true, "`systemctl disable exsiem-agent` (non-zero exit, state on stdout) is repaired");
    ok(calls.some((c) => c.join(" ") === "systemctl enable --now exsiem-agent"), "…by re-enabling the unit");
    ok(evs.length === 1 && evs[0].category === "agent-tamper" && evs[0].source === "agent-tamper" && /DISABLED/.test(evs[0].message),
      "…and reported as a tamper event naming the state");
  }
  ok(events.length === 1 && events[0].level === "error" && events[0].category === "agent-tamper",
    "…and reported as a high-severity tamper event even though it was fixed — the removal still happened");
  ok(/REMOVED/.test(events[0].message) && /restored it/.test(events[0].message),
    `…saying both halves: what was done to it and what the agent did about it`);

  events.length = 0;
  const unfixable = wd.watchdogTick({
    platform: "linux", exec: () => "not-found\n", emit: (e: any) => events.push(e),
  });
  ok(!unfixable.repaired && events.length === 1 && /could NOT restore/.test(events[0].message),
    "an unrepairable removal says so plainly rather than reporting a fix that did not happen");
  ok(/stops reporting/.test(events[0].message),
    "…and states the consequence, which is the part an operator acts on");

  // An authorised removal must not be fought.
  events.length = 0;
  const suspended = wd.watchdogTick({
    platform: "linux", exec: () => "not-found\n", suspended: () => true, emit: (e: any) => events.push(e),
  });
  ok(suspended.skipped === "suspended" && events.length === 0,
    "while suspended it does nothing — a watchdog that fought an authorised uninstall or a mid-flight upgrade would be a bug");
}

// ───────────────────────── 4. removing the agent locally is no longer one line
console.log("\n4. a protected agent refuses a local uninstall without the token");
{
  const sea = readFileSync(join(ROOT, "agent", "exsiem-agent-sea.js"), "utf8");
  ok(/function uninstallAuthorised\(argv\)/.test(sea), "there is an authorisation check on --uninstall");
  const fn = sea.slice(sea.indexOf("function uninstallAuthorised"), sea.indexOf("function uninstall()"));
  ok(/if \(!expected\) return \{ ok: true \};/.test(fn),
    "an agent with no token set is unaffected — this is opt-in, and a silent new blocker on every existing install would be worse than the gap");
  ok(/timingSafeEqual/.test(fn), "the comparison is constant-time");
  ok(/EXSIEM_UNINSTALL_TOKEN/.test(fn) && /--token/.test(fn), "the token may come from the flag or the environment");
  ok(/no local token/.test(fn),
    "…and the refusal points at the console path, which needs no local secret — otherwise a protected agent could never be removed by its owner");

  const main = sea.slice(sea.indexOf("async function main()"));
  ok(main.indexOf("uninstallAuthorised") < main.indexOf("uninstall();"),
    "the check runs BEFORE the uninstall, not after it");

  // The server-authenticated removal must NOT require the local token.
  const agentJs = readFileSync(join(ROOT, "agent", "exsiem-agent.js"), "utf8");
  // BOUND THE SLICE. Reading to end-of-file swept in the capability report,
  // which legitimately mentions uninstallToken — the assertion then failed on
  // correct code. An assertion scoped wider than the thing it is about is the
  // failure mode this repository has recorded more than once.
  const tickStart = agentJs.indexOf("async function actionsTick()");
  const tickEnd = agentJs.indexOf("\n// ──", tickStart);
  const tick = agentJs.slice(tickStart, tickEnd > tickStart ? tickEnd : undefined);
  ok(tickEnd > tickStart, "the actionsTick body could be bounded");
  ok(!/uninstallToken/.test(tick),
    "the console's Uninstall & remove does not consult the local token — that path is already authenticated, and requiring a local secret would mean an operator could not remove their own agent");
}

// ───────────────────────── 5. it ships, and it is honest about itself
console.log("\n5. it reaches endpoints, and does not overclaim");
{
  ok(RUNTIME_JS.includes("exsiem-watchdog.js"),
    "exsiem-watchdog.js is in the shipping manifest — without it every script-installed agent dies with MODULE_NOT_FOUND");
  const cap = AGENT_CAPABILITIES.find((c) => c.id === "watchdog");
  ok(cap && cap.defaultOn, "the capability ships on by default");
  ok(cap?.configKey === "enableWatchdog", "and names the switch that controls it");

  // Normalise whitespace first: the sentence wraps across lines in the header
  // comment, and a single-line regex would report an honest module as silent.
  const src = readFileSync(join(ROOT, "agent", "exsiem-watchdog.js"), "utf8").replace(/\s*\n\s*\*?\s*/g, " ");
  ok(/does NOT make the agent unkillable/i.test(src),
    "the module states its own limits — a tamper feature that implies more protection than it gives is worse than none, because someone will rely on it");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} agent-tamper-resistance: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log("   - " + f); process.exit(1); }

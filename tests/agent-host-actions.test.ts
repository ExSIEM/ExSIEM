/**
 * restart_agent, restart_host, remove_persistence.
 *
 * Three small actions with one large trap between them: they are the first
 * commands on this channel that CHANGE THE MACHINE outside the agent's own
 * directory, and the persistence monitor had been reporting autoruns for months
 * with nothing an analyst could press. "Persistence added autorun: run-key
 * HKLM\…\Run — evil.exe" and then, from the console, nothing.
 *
 * The obvious implementation is the dangerous one: let the console name a path
 * or a registry key and have the agent delete it. That console can then delete
 * /etc/crontab, or Winlogon's Userinit — the value that decides whether anyone
 * can log in to a Windows host — on every machine it manages, in one call, with
 * a perfectly good audit trail. So the rule this file exists to hold is:
 *
 *   THE CONSOLE NAMES WHAT, NEVER WHERE.
 *
 * The action carries the exact {surface, id} the agent itself minted; the agent
 * re-enumerates and acts only on an entry it can still see with both matching.
 * Boot-critical surfaces are refused outright, disabling is preferred to
 * deleting, and everything that IS deleted is backed up first.
 *
 * Run:
 *   npx tsx tests/agent-host-actions.test.ts
 */
process.env.SESSION_SECRET ||= "agent-host-actions-gate-0123456789abcdef";

import { createRequire } from "module";
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { AGENT_ACTION_TYPES } from "../shared/schema";
import { validateAction } from "../server/activeResponse";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const requireCjs = createRequire(import.meta.url);
const routes = readRouteSource();
const agentJs = readFileSync(join(ROOT, "agent", "exsiem-agent.js"), "utf8");
const installer = readFileSync(join(ROOT, "server", "agentInstaller.ts"), "utf8");
const pr = requireCjs(join(ROOT, "agent", "exsiem-persist-remove.js"));
const persist = requireCjs(join(ROOT, "agent", "exsiem-persist.js"));

// ───────────────────────── 1. the commands exist, with the right shape
console.log("\n1. three commands, and what each will accept");
{
  for (const t of ["restart_agent", "restart_host", "remove_persistence"]) {
    ok((AGENT_ACTION_TYPES as readonly string[]).includes(t), `${t} is an action type`);
  }

  ok(validateAction("restart_agent", {}).ok, "restart_agent takes no parameters");
  ok(!validateAction("restart_agent", { service: "sshd" }).ok,
    "and rejects any — 'restart yourself' has nothing to choose");

  ok(validateAction("restart_host", {}).ok, "restart_host works with no parameters");
  ok(validateAction("restart_host", { delaySecs: 300 }).ok, "and accepts a delay");
  ok(!validateAction("restart_host", { delaySecs: 7200 }).ok, "a delay beyond an hour is refused");
  ok(!validateAction("restart_host", { delaySecs: -1 }).ok, "so is a negative one");
  ok(!validateAction("restart_host", { command: "shutdown -h now" }).ok,
    "and it takes NO command — a console that could power hosts OFF could leave a site dark");
  ok(!validateAction("restart_host", { mode: "shutdown" }).ok, "there is no shutdown mode either");

  // THE rule.
  const rp = validateAction("remove_persistence", { surface: "run-key", id: "run-key|HKLM\\Foo|Updater" });
  ok(rp.ok, "remove_persistence takes {surface, id}");
  ok(!validateAction("remove_persistence", { path: "/etc/crontab" }).ok,
    "THE RULE: it does NOT take a path — that console could delete /etc/crontab on every host it manages");
  // NOTE the id here is a VALID one. An earlier version of this assertion used
  // "x", which fails the id's own min-length rule, so the case passed for the
  // wrong reason and would have stayed green with a `path` field added to the
  // schema — proved by reintroducing exactly that.
  ok(!validateAction("remove_persistence", { surface: "run-key", id: "run-key|HKLM\\Foo|Updater", path: "/etc/crontab" }).ok,
    "and a path cannot be smuggled in alongside a VALID identifier");
  ok(!validateAction("remove_persistence", { surface: "run-key", id: "run-key|HKLM\\Foo|Updater", command: "rm -rf /" }).ok,
    "nor anything else — the schema is strict, so a new field is a rejection, not a silent pass-through");
  ok(!validateAction("remove_persistence", { surface: "run-key" }).ok, "both fields are required");
  ok(!validateAction("remove_persistence", { surface: "../../etc", id: "x" }).ok,
    "a surface is a surface NAME, not something that could traverse");
  ok(!validateAction("remove_persistence", { surface: "run-key", id: "a\0b" }).ok, "a NUL byte in the id is refused");
}

// ───────────────────────── 2. the surfaces this will not touch
console.log("\n2. the surfaces it refuses, and why");
{
  const REFUSED = pr.REFUSED_SURFACES;
  ok(REFUSED.winlogon,
    "winlogon is REFUSED — deleting Shell/Userinit does not remove malware, it makes the host impossible to log in to");
  ok(REFUSED.service, "a Windows service is REFUSED — one typo from a boot-critical one, in bulk, from a console");
  ok(REFUSED["shell-profile"] && REFUSED["rc-local"],
    "whole-file records are REFUSED — there is no single entry to take out of a file with legitimate content in it");
  for (const [k, why] of Object.entries(REFUSED)) {
    ok(typeof why === "string" && why.length > 40, `${k}'s refusal says WHY, so an operator knows what to do instead`);
    ok(!pr.REMOVABLE_SURFACES[k], `${k} is refused and not simultaneously removable`);
  }

  // Every surface the MONITOR can emit must be classified one way or the other,
  // or an operator gets "unknown persistence surface" for something the product
  // itself told them about thirty seconds earlier.
  const emitted = new Set(
    Array.from(readFileSync(join(ROOT, "agent", "exsiem-persist.js"), "utf8")
      .matchAll(/makeRecord\(\s*"([a-z][a-z0-9-]*)"/g)).map((m) => m[1]),
  );
  ok(emitted.size >= 10, `the monitor emits ${emitted.size} surfaces (sanity check on the scan)`);
  for (const surface of emitted) {
    ok(pr.REMOVABLE_SURFACES[surface] || pr.REFUSED_SURFACES[surface],
      `${surface} is classified — every surface the monitor reports has an answer, removable or refused with a reason`);
  }
}

// ───────────────────────── 3. the match is exact, or nothing happens
console.log("\n3. an identifier that does not match exactly changes nothing");
{
  const records = [
    { surface: "run-key", id: "run-key|HKLM\\Foo\\Run|Updater", path: "HKLM\\Foo\\Run", command: "C:\\evil.exe", techniqueId: "T1547.001" },
    { surface: "cron", id: "cron|/etc/cron.d/x|2", path: "/etc/cron.d/x", command: "* * * * * root /tmp/evil", techniqueId: "T1053.003" },
  ];

  ok(pr.planRemoval(records, "run-key", "run-key|HKLM\\Foo\\Run|Updater").ok, "an exact match plans a removal");
  ok(!pr.planRemoval(records, "run-key", "run-key|HKLM\\Foo\\Run|updater").ok,
    "a case-different id does NOT match — the id is a value the agent minted, so an inexact match means the host changed");
  ok(!pr.planRemoval(records, "run-key", "run-key|HKLM\\Foo\\Run").ok, "nor does a PREFIX of it");
  ok(!pr.planRemoval(records, "cron", "run-key|HKLM\\Foo\\Run|Updater").ok, "nor the right id under the wrong surface");
  ok(/not present|no .* autorun/.test(pr.planRemoval(records, "run-key", "nope").reason ?? ""),
    "an unmatched id is reported as not present, not guessed at");
  ok(!pr.planRemoval([], "run-key", "run-key|HKLM\\Foo\\Run|Updater").ok,
    "and a host the monitor has never enumerated removes nothing at all");

  // Duplicate ids would make "remove that one" a coin flip on a privileged change.
  const dupes = [records[0], { ...records[0], command: "C:\\other.exe" }];
  const p = pr.planRemoval(dupes, "run-key", records[0].id);
  ok(!p.ok && /refusing to guess/.test(p.reason), "two entries sharing an id refuse rather than pick one");

  const refused = pr.planRemoval([{ surface: "winlogon", id: "winlogon|Userinit", path: "HKLM\\...", command: "userinit.exe" }], "winlogon", "winlogon|Userinit");
  ok(!refused.ok && refused.refused, "a refused surface is refused even when the record is present and matches");
}

// ───────────────────────── 4. what it actually does, per surface
console.log("\n4. disable where disabling exists; back up where it does not");
{
  const calls: string[] = [];
  const written = new Map<string, string>();
  const fakeFs = {
    readFileSync: (p: string) => written.get(p) ?? "",
    writeFileSync: (p: string, b: string) => { written.set(p, b); },
    mkdirSync: () => {},
  };
  const exec = (file: string, args: string[]) => { calls.push([file, ...args].join(" ")); return { stdout: "", code: 0 }; };
  const run = (records: any[], params: any, extra: any = {}) =>
    pr.removePersistence(params, { fs: fakeFs, installDir: "/opt/exsiem-agent", exec, enumerate: () => records, ...extra });

  // systemd → disabled, NOT deleted.
  const unit = [{ surface: "systemd-service", id: "systemd-service|evil.service", path: "/etc/systemd/system/evil.service", command: "/tmp/evil", techniqueId: "T1543.002" }];
  const r1 = run(unit, { surface: "systemd-service", id: "systemd-service|evil.service" });
  ok(r1.status === "completed", "a systemd autorun is handled");
  ok(calls.some((c) => c === "systemctl disable --now evil.service"), "with systemctl disable --now");
  ok(!calls.some((c) => /\brm\b|systemctl mask|unlink/.test(c)),
    "and the unit FILE is not deleted — whoever investigates still needs it");
  ok(/left in place/.test(r1.result.message), "the result says the definition was left in place");
  ok(/systemctl enable/.test(r1.result.reversible ?? ""), "and names the undo");
  calls.length = 0;
  const timer = [{ surface: "systemd-timer", id: "systemd-timer|evil.timer", path: "/etc/systemd/system/evil.timer", command: "OnCalendar=hourly Unit=evil.service", techniqueId: "T1053.006" }];
  ok(run(timer, { surface: "systemd-timer", id: "systemd-timer|evil.timer" }).status === "completed" && calls.includes("systemctl disable --now evil.timer"),
    "a timer an attacker dropped under /etc/systemd/system is disabled too");

  // THE OTHER HALF OF THE RULE. The monitor enumerates /lib/systemd/system and
  // /usr/lib/systemd/system as well, so every unit the distribution ships had
  // an id the console could send back — and `systemctl disable --now
  // sshd.service` from a console is sshd stopped on every host at once. The
  // Windows `service` surface is refused wholesale for exactly this reason;
  // systemd gets the same posture: vendor directories are refused, and so is a
  // name the host boots, logs in, reaches the network or reports with.
  ok(Array.isArray(pr.VENDOR_UNIT_DIRS) && pr.VENDOR_UNIT_DIRS.includes("/lib/systemd/") && pr.VENDOR_UNIT_DIRS.includes("/usr/lib/systemd/"), "the vendor unit directories are named");
  const refusedUnits: Array<[string, string]> = [
    ["sshd.service", "/etc/systemd/system/sshd.service"],
    ["ssh.service", "/etc/systemd/system/ssh.service"],
    ["sshd@1.2.3.4:22-5.6.7.8:1234.service", "/etc/systemd/system/sshd@.service"],
    ["systemd-networkd.service", "/etc/systemd/system/systemd-networkd.service"],
    ["systemd-journald.service", "/etc/systemd/system/systemd-journald.service"],
    ["systemd-udevd.service", "/etc/systemd/system/systemd-udevd.service"],
    ["dbus.service", "/etc/systemd/system/dbus.service"],
    ["dbus-broker.service", "/etc/systemd/system/dbus-broker.service"],
    ["NetworkManager.service", "/etc/systemd/system/NetworkManager.service"],
    ["networking.service", "/etc/systemd/system/networking.service"],
    ["cron.service", "/etc/systemd/system/cron.service"],
    ["crond.service", "/etc/systemd/system/crond.service"],
    ["exsiem-agent.service", "/etc/systemd/system/exsiem-agent.service"],
    ["rsyslog.service", "/etc/systemd/system/rsyslog.service"],
    ["getty@tty1.service", "/etc/systemd/system/getty@tty1.service"],
    ["polkit.service", "/etc/systemd/system/polkit.service"],
    ["auditd.service", "/etc/systemd/system/auditd.service"],
    ["firewalld.service", "/etc/systemd/system/firewalld.service"],
    ["apt-daily.timer", "/lib/systemd/system/apt-daily.timer"],
    ["cups.service", "/usr/lib/systemd/system/cups.service"],
    ["harmless-name.service", "/usr/lib/systemd/system/harmless-name.service"],
  ];
  for (const [unit, unitPath] of refusedUnits) {
    calls.length = 0;
    const surface = unit.endsWith(".timer") ? "systemd-timer" : "systemd-service";
    const id = `${surface}|${unit}`;
    const r = run([{ surface, id, path: unitPath, command: "/usr/sbin/whatever", techniqueId: "T1543.002" }], { surface, id });
    ok(r.status === "failed" && r.result.refused === true && /refusing to disable/.test(r.result.message) && r.result.message.length > 80,
      `${unit} at ${unitPath} is REFUSED, explicitly, with the reason — ${r.result.message.slice(0, 60)}…`);
    ok(calls.length === 0, `…and no systemctl ran for ${unit}`);
  }
  // A unit file under /etc/systemd/system that is a symlink to a vendor unit
  // is a vendor unit: the real path is what is checked.
  {
    calls.length = 0;
    const linkFs = { ...fakeFs, realpathSync: (p: string) => (p === "/etc/systemd/system/evil.service" ? "/usr/lib/systemd/system/harmless-name.service" : p) };
    const r = pr.removePersistence({ surface: "systemd-service", id: "systemd-service|evil.service" },
      { fs: linkFs, installDir: "/opt/exsiem-agent", exec, enumerate: () => [{ surface: "systemd-service", id: "systemd-service|evil.service", path: "/etc/systemd/system/evil.service", command: "/x" }] });
    ok(r.status === "failed" && r.result.refused === true && /vendor directory/.test(r.result.message) && calls.length === 0,
      "a symlink under /etc/systemd/system to a vendor unit file is refused as the vendor unit it is");
  }
  ok(typeof pr.unitRefusalReason === "function"
    && pr.unitRefusalReason("evil.service", "/etc/systemd/system/evil.service") === null
    && pr.unitRefusalReason("update-helper.timer", "/etc/systemd/system/update-helper.timer") === null,
    "an unremarkable name under /etc/systemd/system is still removable — the refusal is a list, not a blanket");

  // scheduled task → disabled, not deleted.
  calls.length = 0;
  const task = [{ surface: "scheduled-task", id: "scheduled-task|EvilTask", path: "EvilTask", command: "C:\\evil.exe", techniqueId: "T1053.005" }];
  const r2 = run(task, { surface: "scheduled-task", id: "scheduled-task|EvilTask" });
  ok(r2.status === "completed" && calls.some((c) => /\/DISABLE/.test(c)), "a scheduled task is DISABLED");
  ok(!calls.some((c) => /\/delete|\/Delete/i.test(c)), "never deleted");

  // registry value → backed up, THEN deleted.
  calls.length = 0; written.clear();
  const runkey = [{ surface: "run-key", id: "run-key|HKLM\\Foo\\Run|Updater", path: "HKLM\\Foo\\Run", command: "C:\\evil.exe", techniqueId: "T1547.001" }];
  const r3 = run(runkey, { surface: "run-key", id: "run-key|HKLM\\Foo\\Run|Updater" });
  ok(r3.status === "completed", "a Run-key value is removed");
  ok(written.size === 1, "one backup was written");
  const backup = Array.from(written.values())[0];
  ok(backup.includes("C:\\\\evil.exe") || backup.includes("C:\\evil.exe"),
    "and the backup carries the command that was removed, so it can be put back");
  ok(r3.result.backupPath && written.has(r3.result.backupPath), "the result names the backup that exists");
  ok(calls.some((c) => /^reg delete/.test(c)), "the value is then deleted");

  // A crontab LINE. The records here are minted by the MONITOR'S OWN collector
  // over an injected fs, not typed in — because what the collector puts in
  // `command` is `${schedule} ${command}` with whitespace collapsed and, for a
  // system crontab, WITHOUT the user column. "*\t*\t*\t*\t*\troot\t/tmp/evil"
  // becomes "* * * * * /tmp/evil". A remover that searched the raw file for
  // that string never matched /etc/crontab or /etc/cron.d/* at all: it
  // reported "no longer in the file" while the autorun stayed, and wrote a
  // whole-file backup on every failed attempt.
  const mintCron = (files: Record<string, string>) => {
    const dirs: Record<string, string[]> = {};
    for (const p of Object.keys(files)) { const d = p.slice(0, p.lastIndexOf("/")); (dirs[d] ||= []).push(p.slice(d.length + 1)); }
    const mon = persist.createPersist({
      platform: "linux", homeRoot: "/nonexistent", exec: () => "",
      readFileSync: (p: string) => (p in files ? files[p] : null),
      readdirSync: (p: string) => dirs[p] || [],
      existsSync: (p: string) => p in files || p in dirs,
    });
    return mon.enumerate().filter((r: any) => r.surface === "cron");
  };
  const backupsWritten = () => Array.from(written.keys()).filter((k) => k.startsWith("/opt/exsiem-agent/quarantine/persistence/")).length;

  calls.length = 0; written.clear();
  const cronD = "# header\nSHELL=/bin/sh\n*\t*\t*\t*\t*\troot\t/tmp/evil  --flag\n0 3 * * * root /usr/bin/legit\n";
  written.set("/etc/cron.d/x", cronD);
  const cron = mintCron({ "/etc/cron.d/x": cronD });
  ok(cron.length === 2 && cron[0].command === "* * * * * /tmp/evil --flag" && !/root/.test(cron[0].command) && /^cron\|\/etc\/cron\.d\/x\|[0-9a-f]{16}$/.test(cron[0].id),
    `the collector's record has NO user column and collapsed whitespace: ${JSON.stringify(cron[0]?.command)}`);
  const r4 = run(cron, { surface: "cron", id: cron[0].id });
  ok(r4.status === "completed", `THE DEFECT: a tab-separated /etc/cron.d line is removed from the record the collector minted — ${r4.result.message}`);
  const after = written.get("/etc/cron.d/x")!;
  ok(!after.includes("/tmp/evil"), "the malicious line is gone");
  ok(after.includes("/usr/bin/legit") && after.includes("# header") && after.includes("SHELL=/bin/sh"),
    "and the OTHER lines survive — this edits a file with legitimate content in it");
  ok(r4.result.backupPath && written.has(r4.result.backupPath), "the whole file was backed up before the edit");
  ok((written.get(r4.result.backupPath) ?? "").includes("/tmp/evil"), "with the original content in it");

  // /etc/crontab itself, with an @reboot nickname schedule and a run-parts line to keep.
  written.clear();
  const etcCrontab = "PATH=/usr/bin:/bin\n17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly\n@reboot root /tmp/evil\n";
  written.set("/etc/crontab", etcCrontab);
  const etc = mintCron({ "/etc/crontab": etcCrontab });
  const rebootRec = etc.find((r: any) => /@reboot/.test(r.command));
  ok(rebootRec && rebootRec.command === "@reboot /tmp/evil", `an @reboot record is '@reboot <command>': ${JSON.stringify(rebootRec?.command)}`);
  const r4b = run(etc, { surface: "cron", id: rebootRec.id });
  ok(r4b.status === "completed" && !written.get("/etc/crontab")!.includes("/tmp/evil") && written.get("/etc/crontab")!.includes("run-parts --report"),
    `the @reboot line is removed from /etc/crontab and the run-parts line kept — ${r4b.result.message}`);

  // A per-user spool crontab has no user column; the record is matched with
  // the same per-file decision the collector made.
  written.clear();
  const spool = "MAILTO=jane\n*/5 * * * *   /tmp/evil\n";
  written.set("/var/spool/cron/crontabs/jane", spool);
  const sp = mintCron({ "/var/spool/cron/crontabs/jane": spool });
  ok(sp.length === 1 && sp[0].command === "*/5 * * * * /tmp/evil" && sp[0].user === "jane", "a spool record: the file name is the user");
  const r4c = run(sp, { surface: "cron", id: sp[0].id });
  ok(r4c.status === "completed" && written.get("/var/spool/cron/crontabs/jane") === "MAILTO=jane\n",
    `the spool line is removed — ${r4c.result.message}`);
  // …and a spool line whose COMMAND merely starts with a user name is not the
  // same entry: "root /tmp/evil" run as jane is not "/tmp/evil" run as root.
  written.clear();
  written.set("/var/spool/cron/crontabs/jane", "* * * * * root /tmp/evil\n");
  const r4d = run([{ surface: "cron", id: "cron|/var/spool/cron/crontabs/jane|0", path: "/var/spool/cron/crontabs/jane", command: "* * * * * /tmp/evil" }],
    { surface: "cron", id: "cron|/var/spool/cron/crontabs/jane|0" });
  ok(r4d.status === "failed" && written.get("/var/spool/cron/crontabs/jane") === "* * * * * root /tmp/evil\n",
    "a spool line is parsed WITHOUT a user column, so a different command is not matched by resemblance");

  // A line that has since changed: refuse, do not remove a neighbour — and
  // write NO backup, because nothing is about to change.
  written.clear();
  written.set("/etc/cron.d/y", "0 3 * * * root /usr/bin/legit\n");
  const gone = [{ surface: "cron", id: "cron|/etc/cron.d/y|0", path: "/etc/cron.d/y", command: "* * * * * /tmp/evil" }];
  const r5 = run(gone, { surface: "cron", id: "cron|/etc/cron.d/y|0" });
  ok(r5.status === "failed" && /no longer/.test(r5.result.message),
    "a line that is no longer there is reported, never approximated by removing the line at that index");
  ok(written.get("/etc/cron.d/y") === "0 3 * * * root /usr/bin/legit\n", "and the file is untouched");
  ok(backupsWritten() === 0, "THE DEFECT: no backup is written for an attempt that changed nothing (it used to write one per failed attempt)");

  // Two matching lines: refuse, and again no backup.
  written.clear();
  written.set("/etc/cron.d/z", "* * * * * root /tmp/evil\n*  *  *  *  *  root  /tmp/evil\n");
  const dup = [{ surface: "cron", id: "cron|/etc/cron.d/z|0", path: "/etc/cron.d/z", command: "* * * * * /tmp/evil" }];
  const r6 = run(dup, { surface: "cron", id: "cron|/etc/cron.d/z|0" });
  ok(r6.status === "failed" && /refusing to guess/.test(r6.result.message), "two lines that parse to the same entry refuse rather than pick one");
  ok(backupsWritten() === 0, "…with no backup written");

  // A file-backed autorun goes through the existing, reversible quarantine.
  calls.length = 0;
  let quarantined = "";
  const startup = [{ surface: "startup-folder", id: "startup-folder|C:\\Users\\j\\Start\\e.lnk", path: "C:\\Users\\j\\Start\\e.lnk", command: "C:\\evil.exe" }];
  const r7 = run(startup, { surface: "startup-folder", id: startup[0].id }, {
    quarantine: (p: string) => { quarantined = p; return { ok: true, quarantinePath: "/opt/exsiem-agent/quarantine/abc.quarantined", sha256: "abc" }; },
  });
  ok(r7.status === "completed" && quarantined === startup[0].path, "a file-backed autorun is quarantined, not unlinked");
  ok(r7.result.reversible === "restore_file", "so the existing restore_file is the undo — recovery must always exist");

  // A refused surface reaches nothing.
  calls.length = 0; written.clear();
  const wl = [{ surface: "winlogon", id: "winlogon|Userinit", path: "HKLM\\...\\Winlogon", command: "userinit.exe,evil.exe" }];
  const r8 = run(wl, { surface: "winlogon", id: "winlogon|Userinit" });
  ok(r8.status === "failed" && r8.result.refused, "winlogon is refused at execution time too, not only by the schema");
  ok(calls.length === 0 && written.size === 0, "and NOTHING was executed or written on the way to refusing");

  // An enumeration that throws must not fall through into deleting anything.
  const r9 = pr.removePersistence({ surface: "cron", id: "x" }, {
    fs: fakeFs, installDir: "/opt/x", exec, enumerate: () => { throw new Error("no perms"); },
  });
  ok(r9.status === "failed" && /nothing was removed/.test(r9.result.message),
    "if the agent cannot enumerate its own autoruns it removes NOTHING and says so");
}

// ───────────────────────── 4b. WMI subscriptions: the binding goes, the halves stay
console.log("\n4b. a WMI subscription is disarmed by removing its binding; an unbound consumer is refused");
{
  const calls: string[][] = [];
  const written = new Map<string, string>();
  const fakeFs = {
    readFileSync: (p: string) => written.get(p) ?? "",
    writeFileSync: (p: string, b: string) => { written.set(p, b); },
    mkdirSync: () => {},
  };
  let exitCode = 0;
  const exec = (file: string, args: string[]) => { calls.push([file, ...args]); return { stdout: "", code: exitCode }; };
  const run = (records: any[], params: any) =>
    pr.removePersistence(params, { fs: fakeFs, installDir: "/opt/exsiem-agent", exec, enumerate: () => records });
  const sub = (filter: string, consumer: string) => [{
    surface: "wmi-subscription", id: `wmi-subscription|${filter}|${consumer}`, path: "root\\subscription",
    command: `CommandLineEventConsumer ${consumer}: powershell -enc … ; filter ${filter}: SELECT * FROM __InstanceModificationEvent`, techniqueId: "T1546.003",
  }];

  ok(pr.REMOVABLE_SURFACES["wmi-subscription"] === "remove-cim-binding", "a bound subscription is removable, by its binding");
  ok(typeof pr.REFUSED_SURFACES["wmi-consumer"] === "string" && /binding/.test(pr.REFUSED_SURFACES["wmi-consumer"]),
    "an unbound consumer is refused, and the reason points at the binding");

  const r1 = run(sub("EvilFilter", "EvilConsumer"), { surface: "wmi-subscription", id: "wmi-subscription|EvilFilter|EvilConsumer" });
  ok(r1.status === "completed", `removing a bound subscription completes (${r1.result?.message})`);
  const last = calls[calls.length - 1] ?? [];
  ok(last[0] === "powershell.exe" && last.slice(1, 4).join(" ") === "-NoProfile -NonInteractive -Command",
    "…through powershell.exe with argv, no profile, non-interactive");
  const script = last[4] ?? "";
  ok(/Remove-CimInstance/.test(script) && /__FilterToConsumerBinding/.test(script) && /root\/subscription/.test(script),
    "…removing a __FilterToConsumerBinding in root/subscription");
  ok(/\$f='EvilFilter'/.test(script) && /\$c='EvilConsumer'/.test(script) && /-eq \$f/.test(script) && /-eq \$c/.test(script),
    "…and only the binding whose filter AND consumer names match the record");
  ok(!/wmic/i.test(script) && !/__EventFilter\b/.test(script.replace(/ClassName __FilterToConsumerBinding/, "")),
    "…never wmic, and the filter and consumer objects themselves are not touched");
  ok([...written.keys()].some((k) => /wmi-subscription-EvilFilter-EvilConsumer/.test(k)),
    "…after the record is written to the quarantine directory as the undo trail");
  ok(/inert without a binding/.test(r1.result?.message ?? "") && /New-CimInstance/.test(r1.result?.reversible ?? ""),
    "…and the answer says the halves remain and how to re-arm them deliberately");

  exitCode = 3;
  const r2 = run(sub("EvilFilter", "EvilConsumer"), { surface: "wmi-subscription", id: "wmi-subscription|EvilFilter|EvilConsumer" });
  ok(r2.status === "failed" && /nothing was changed/.test(r2.result.message), "a binding that vanished between scan and action is a failure that changed nothing");
  exitCode = 1;
  const r3 = run(sub("EvilFilter", "EvilConsumer"), { surface: "wmi-subscription", id: "wmi-subscription|EvilFilter|EvilConsumer" });
  ok(r3.status === "failed" && /Remove-CimInstance failed/.test(r3.result.message), "a PowerShell failure is reported as one");
  exitCode = 0;

  const before = calls.length;
  const r4 = run(sub("Evil'Filter", "X"), { surface: "wmi-subscription", id: "wmi-subscription|Evil'Filter|X" });
  ok(r4.status === "failed" && /does not pass to PowerShell/.test(r4.result.message) && calls.length === before,
    "a name outside the whitelist is refused before anything runs — the quote never reaches a command line");
  ok(pr.wmiRemoveBindingScript("a'b", "c").includes("$f='a''b'"), "the script doubles a single quote if one ever did get through");

  const r5 = run([{ surface: "wmi-consumer", id: "wmi-consumer|CommandLineEventConsumer|Staged", path: "root\\subscription", command: "x", techniqueId: "T1546.003" }],
    { surface: "wmi-consumer", id: "wmi-consumer|CommandLineEventConsumer|Staged" });
  ok(r5.status === "failed" && r5.result.refused === true, "an unbound consumer is refused with its reason, not deleted");
}

// ───────────────────────── 5. restart_host
console.log("\n5. restarting the host is a reboot, never a shutdown");
{
  for (const platform of ["linux", "win32", "darwin"]) {
    const calls: string[] = [];
    const exec = (f: string, a: string[]) => { calls.push([f, ...a].join(" ")); return { stdout: "", code: 0 }; };
    const r = pr.restartHost({ delaySecs: 120 }, { platform, exec });
    ok(r.status === "completed", `${platform}: a restart is scheduled`);
    const cmd = calls.join(" ");
    ok(/\/r\b|-r\b/.test(cmd), `${platform}: it asks for a REBOOT`);
    ok(!/\/s\b|-h\b|halt|poweroff|\/p\b/.test(cmd),
      `${platform}: and never a shutdown/halt — a console that powers hosts off leaves a site dark`);
    ok(r.result.delaySecs === 120, `${platform}: the delay is carried through`);
  }

  const w: string[] = [];
  pr.restartHost({}, { platform: "win32", exec: (f: string, a: string[]) => { w.push([f, ...a].join(" ")); return { stdout: "", code: 0 }; } });
  ok(/\/t 60\b/.test(w.join(" ")), "the default is a minute's warning, not an instant reboot on someone's desk");
  ok(/\/f\b/.test(w.join(" ")),
    "Windows forces apps closed at the end of the timer — without /f one dialog box holds the reboot forever while the console is told it happened");

  const clamped = pr.restartHost({ delaySecs: 99999 }, { platform: "linux", exec: () => ({ stdout: "", code: 0 }) });
  ok(clamped.result.delaySecs === 3600, "an absurd delay is clamped rather than passed to the OS");

  const bad = pr.restartHost({}, { platform: "linux", exec: () => ({ stdout: "not permitted", code: 1 }) });
  ok(bad.status === "failed" && /not permitted/.test(bad.result.message),
    "a reboot the OS refused is reported as failed — never as 'restarting' when nothing will");
}

// ───────────────────────── 6. the agent's wiring
console.log("\n6. how the agent handles them");
{
  // restart_agent must REPORT BEFORE IT GOES. The same ordering rule uninstall
  // follows, for the same reason: a process that restarts first cannot report,
  // and the console cannot tell "restarted as asked" from "went offline".
  const tick = agentJs.slice(agentJs.indexOf("async function actionsTick()"));
  const decl = tick.indexOf("restartRequested = true");
  const act = tick.indexOf("if (restartRequested) {");
  const report = tick.indexOf("/result`");
  ok(decl > 0 && act > 0 && report > 0, "the restart is flagged, reported, and acted on");
  ok(decl < report && report < act,
    "the flag is set before the report, and the restart block sits after it");

  // The assertion above only compares three MARKERS, and every one of them stays
  // put if a second restartAgent() call is added earlier in the loop — proved by
  // adding exactly that and watching this section stay green. The property that
  // actually matters is that NO call to restartAgent() is reachable before the
  // result POST, so assert on every call site, not on a marker near one.
  const restartCalls = Array.from(tick.matchAll(/restartAgent\(\)/g)).map((m) => m.index ?? -1);
  ok(restartCalls.length > 0, "actionsTick restarts the agent somewhere");
  ok(restartCalls.every((i) => i > report),
    "THE ORDERING: EVERY restartAgent() call in the loop is after the result POST — a process that restarts first cannot report, and the console cannot tell 'restarted as asked' from 'went offline'");

  const block = tick.slice(act, act + 1200);
  ok(/flushQueue/.test(block), "and the event queue is flushed first, so nothing queued is lost to the restart");
  ok(/restartAgent\(\)/.test(block),
    "it reuses restartAgent(), which exits 75 (EX_TEMPFAIL) under a supervisor — a clean exit 0 leaves systemd and the Windows task stopped");
  ok(/clearManagedIntervals/.test(block), "every other loop is stopped so nothing fires into a dying process");

  // restart_agent must not need the containment switch armed.
  const perm = tick.slice(tick.indexOf("const permitted"), tick.indexOf("const permitted") + 400);
  ok(/isRestartSelf/.test(perm) && /enableRemoteUpgrade/.test(perm),
    "restart_agent rides enableRemoteUpgrade — nobody should have to arm containment to un-wedge an agent");
  ok(/isHostAction/.test(tick), "restart_host and remove_persistence are dispatched as host actions");

  const hostFn = agentJs.slice(agentJs.indexOf("function runHostAction"), agentJs.indexOf("async function actionsTick()"));
  ok(/persist\.enumerate\(\)/.test(hostFn),
    "remove_persistence gets its records from the monitor's OWN enumerate() — there is no second, looser source of truth");
  ok(!/params\.path|p\.path/.test(hostFn), "and runHostAction never reads a path out of the action's parameters");
  ok(/quarantineFile/.test(hostFn), "file-backed autoruns go through the same quarantine restore_file already undoes");

  // The module has to actually ship.
  ok(/"exsiem-persist-remove\.js"/.test(installer),
    "exsiem-persist-remove.js is in RUNTIME_JS — a module the installers do not ship is a feature that does not exist");
}

// ───────────────────────── 7. server-side blast radius
console.log("\n7. rate caps");
{
  const m = /const DESTRUCTIVE_ACTIONS = \[([^\]]*)\]/.exec(routes);
  const destructive = (m?.[1] ?? "").split(",").map((x) => x.trim().replace(/^["']|["']$/g, "")).filter(Boolean);
  ok(destructive.includes("restart_host"),
    "restart_host is rate-capped — a console that can reboot a thousand hosts in a loop is a denial-of-service tool with an audit trail");
  ok(destructive.includes("remove_persistence"),
    "so is remove_persistence — it is a privileged change to how a host boots, in bulk");
  ok(!destructive.includes("restart_agent"),
    "restart_agent is NOT capped: an agent that comes back in ten seconds is the cheapest fix in the product, and a lot of them are wedged at once during exactly the incident where you need it");
  ok(destructive.includes("uninstall_agent") && !destructive.includes("upgrade_agent"),
    "the existing split is unchanged");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} agent host actions: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:\n" + fails.map((f) => "  - " + f).join("\n")); process.exit(1); }

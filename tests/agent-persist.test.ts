/**
 * Agent Persistence / Autoruns Change-Monitor Tests (MITRE Persistence, TA0003).
 *
 * Exercises agent/exsiem-persist.js with fully injected fs/exec/clock
 * collaborators — no live OS needed:
 *  - pure parsers: parseCrontab (system + per-user + @nickname + env-skip),
 *    parseSystemdUnit (service ExecStart + timer OnCalendar/Unit), parseRegValues,
 *    parseSchtasksCsv / parseCsvLine, parsePlistProgram, techniqueFamily, baseName
 *  - diffAutoruns added / changed (command differs for same id) / removed
 *  - baseline-then-diff lifecycle: the first poll seeds silently (no events, a
 *    count log), later polls emit added(warning)/changed(warning)/removed(info)
 *  - per-platform enumeration with injected fakes: Linux crontab/cron.d/run-parts
 *    + systemd service/timer + rc.local + shell profiles; Windows Run keys +
 *    scheduled tasks; macOS LaunchAgents/Daemons plists
 *  - each emitted event carries the correct MITRE technique id + name + mitre{}
 *  - the offending autorun command is fed through pre-detection (added/changed
 *    only; removed is not fed)
 *  - the emit path is rate-limited with a drop-count summary
 *  - garbage / throwing fs + exec never propagate out of poll()/enumerate()
 *
 * Same standalone style as tests/agent-credguard.test.ts.
 */

import { createRequire } from "module";

const requireCjs = createRequire(import.meta.url);
const {
  createPersist,
  TECHNIQUES,
  parseCrontab,
  parseSystemdUnit,
  parseSystemdEnvironment,
  parseWmiSubscriptions,
  WMI_SUBSCRIPTION_PS,
  parseRegValues,
  parseSchtasksCsv,
  parseCsvLine,
  parsePlistProgram,
  diffAutoruns,
  techniqueFamily,
  baseName,
  makeRecord,
} = requireCjs("../agent/exsiem-persist.js");
const { createPreDetect } = requireCjs("../agent/exsiem-predetect.js");

// ── Test framework ────────────────────────────────────────────────────────────
let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function assertEq(a: any, e: any, name: string) {
  const ok = JSON.stringify(a) === JSON.stringify(e);
  if (!ok) process.stdout.write(`     got: ${JSON.stringify(a)}  expected: ${JSON.stringify(e)}\n`);
  assert(ok, name);
}
function section(n: string) { console.log(`\n── ${n} ──`); }

// ── Harness: an injectable virtual fs + exec ──────────────────────────────────
interface Sys {
  platform?: string;
  files?: Record<string, string>;
  dirs?: Record<string, string[]>;
  exec?: Record<string, string>;   // command-substring -> output
  evalProcess?: (rec: any) => any[];
  maxEventsPerSec?: number;
  homeRoot?: string;
  startAt?: number;
}
interface Harness {
  p: any;
  events: any[];
  logs: string[];
  fed: any[];
  clock: { t: number };
  files: Record<string, string>;
  dirs: Record<string, string[]>;
}
function makePersist(sys: Sys = {}): Harness {
  const events: any[] = [];
  const logs: string[] = [];
  const fed: any[] = [];
  const clock = { t: sys.startAt ?? 1_800_000_000_000 };
  const files = sys.files || {};
  const dirs = sys.dirs || {};
  const execMap = sys.exec || {};
  const p = createPersist({
    platform: sys.platform || "linux",
    now: () => clock.t,
    maxEventsPerSec: sys.maxEventsPerSec,
    homeRoot: sys.homeRoot || "/home",
    log: (m: string) => logs.push(m),
    emit: (ev: any) => events.push(ev),
    evalProcess: (rec: any) => { fed.push(rec); return sys.evalProcess ? sys.evalProcess(rec) : []; },
    exec: (cmd: string) => {
      for (const key of Object.keys(execMap)) if (cmd.includes(key)) return execMap[key];
      return "";
    },
    readFileSync: (path: string) => {
      if (Object.prototype.hasOwnProperty.call(files, path)) return files[path];
      throw new Error("ENOENT " + path);
    },
    readdirSync: (path: string) => {
      if (Object.prototype.hasOwnProperty.call(dirs, path)) return dirs[path];
      throw new Error("ENOTDIR " + path);
    },
    existsSync: (path: string) =>
      Object.prototype.hasOwnProperty.call(files, path) ||
      Object.prototype.hasOwnProperty.call(dirs, path),
  });
  return { p, events, logs, fed, clock, files, dirs };
}

const changes = (h: Harness) => h.events.filter((e) => e.metadata && e.metadata.changeType);
const byType = (h: Harness, t: string) => changes(h).filter((e) => e.metadata.changeType === t);
const dropSummaries = (h: Harness) => h.events.filter((e) => e.metadata && e.metadata.droppedCount != null);
const detections = (h: Harness) => h.events.filter((e) => e.source === "pre-detection");

// ── Pure parsers: crontab ─────────────────────────────────────────────────────
section("Pure parsers: crontab");
{
  const sys = [
    "# m h dom mon dow user command",
    "SHELL=/bin/sh",
    "17 * * * * root cd / && run-parts /etc/cron.hourly",
    "*/5 * * * * eve /tmp/backdoor.sh --stealth",
    "@reboot root /opt/boot.sh",
  ].join("\n");
  const e = parseCrontab(sys, { hasUser: true });
  assertEq(e.length, 3, "crontab(system): 3 jobs (comment + env skipped)");
  assertEq(e[0].user, "root", "crontab(system): user field parsed");
  assertEq(e[1].user, "eve", "crontab(system): second job user");
  assertEq(e[1].command, "/tmp/backdoor.sh --stealth", "crontab(system): command captured");
  assertEq(e[2].schedule, "@reboot", "crontab(system): @reboot nickname schedule");
  assertEq(e[2].command, "/opt/boot.sh", "crontab(system): @reboot command (user stripped)");

  const user = [
    "MAILTO=root",
    "0 3 * * * /usr/bin/backup.sh",
    "@daily /home/eve/evil",
  ].join("\n");
  const u = parseCrontab(user, { hasUser: false });
  assertEq(u.length, 2, "crontab(user): 2 jobs (env skipped)");
  assertEq(u[0].command, "/usr/bin/backup.sh", "crontab(user): no user field — full command");
  assertEq(u[0].user, null, "crontab(user): user null (spool file names the user)");
  assertEq(u[1].schedule, "@daily", "crontab(user): @daily nickname");
  assertEq(u[1].command, "/home/eve/evil", "crontab(user): @daily command");

  assertEq(parseCrontab("", { hasUser: true }).length, 0, "crontab: empty -> []");
  assertEq(parseCrontab("* * * * *", { hasUser: false }).length, 0, "crontab: too few fields -> skipped");
}

// ── Pure parsers: systemd ─────────────────────────────────────────────────────
section("Pure parsers: systemd unit");
{
  const svc = "[Unit]\nDescription=x\n[Service]\nType=simple\nExecStartPre=/bin/true\nExecStart=/tmp/evil -d --quiet\n";
  assertEq(parseSystemdUnit(svc, { timer: false }), "/bin/true ; /tmp/evil -d --quiet", "systemd(service): ExecStartPre+ExecStart joined");
  const noExec = "[Unit]\nDescription=target\n[Install]\nWantedBy=multi-user.target\n";
  assertEq(parseSystemdUnit(noExec, { timer: false }), "", "systemd(service): no ExecStart -> empty");
  const timer = "[Timer]\nOnCalendar=*-*-* 02:00:00\nUnit=evil.service\n[Install]\nWantedBy=timers.target\n";
  const t = parseSystemdUnit(timer, { timer: true });
  assert(t.includes("OnCalendar=*-*-* 02:00:00") && t.includes("Unit=evil.service"), "systemd(timer): OnCalendar + Unit captured");
  assertEq(parseSystemdUnit("", { timer: false }), "", "systemd: empty -> empty");
}

// ── Pure parsers: reg / csv / plist ───────────────────────────────────────────
section("Pure parsers: reg / schtasks csv / plist");
{
  const reg = [
    "",
    "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "    OneDrive    REG_SZ    C:\\Users\\me\\OneDrive.exe /background",
    "    Evil    REG_SZ    C:\\Temp\\evil.exe",
    "    (Default)    REG_SZ    ",
    "",
  ].join("\n");
  const rows = parseRegValues(reg);
  assertEq(rows.length, 2, "reg: 2 values (header + (Default) skipped)");
  assertEq(rows[0].name, "OneDrive", "reg: value name");
  assertEq(rows[1].command, "C:\\Temp\\evil.exe", "reg: value data");

  assertEq(parseCsvLine('"a","b,c","d""e"'), ["a", "b,c", 'd"e'], "csv: quoted fields + comma + escaped quote");
  const csv = [
    '"TaskName","Next Run Time","Status","Logon Mode","Last Run Time","Last Result","Author","Task To Run","Start In"',
    '"\\EvilTask","N/A","Ready","Interactive","N/A","0","attacker","C:\\Temp\\evil.exe -run","N/A"',
    '"\\Microsoft\\Windows\\UpdateOrch","N/A","Ready","S","N/A","0","SYSTEM","%windir%\\system32\\usoclient.exe","N/A"',
  ].join("\n");
  const tasks = parseSchtasksCsv(csv);
  assertEq(tasks.length, 2, "schtasks: 2 tasks (header skipped)");
  assertEq(tasks[0].name, "\\EvilTask", "schtasks: task name");
  assertEq(tasks[0].command, "C:\\Temp\\evil.exe -run", "schtasks: Task To Run column resolved from header");

  const plist = [
    "<plist><dict>",
    "<key>Label</key><string>com.evil.agent</string>",
    "<key>ProgramArguments</key><array>",
    "<string>/tmp/evil</string><string>--daemon</string>",
    "</array></dict></plist>",
  ].join("\n");
  assertEq(parsePlistProgram(plist), "/tmp/evil --daemon", "plist: ProgramArguments joined");
  assertEq(parsePlistProgram("<plist><dict><key>Program</key><string>/usr/bin/x</string></dict></plist>"), "/usr/bin/x", "plist: bare Program string");
  assertEq(parsePlistProgram("bplist00\u0000garbage"), "", "plist: binary/garbage -> empty");
}

// ── techniqueFamily / baseName / makeRecord ──────────────────────────────────
section("Helpers: techniqueFamily / baseName / makeRecord");
{
  assertEq(techniqueFamily("T1053.003"), "T1053", "techniqueFamily: sub -> family");
  assertEq(techniqueFamily("T1037"), "T1037", "techniqueFamily: family unchanged");
  assertEq(baseName("/etc/systemd/system/evil.service"), "evil.service", "baseName: posix");
  assertEq(baseName("C:\\Temp\\evil.exe"), "evil.exe", "baseName: windows");
  const r = makeRecord("cron", "cron|/etc/crontab|0", "/etc/crontab", "* * * * * /x  ", "root", "T1053.003");
  assertEq(r.techniqueName, TECHNIQUES["T1053.003"], "makeRecord: technique name resolved");
  assertEq(r.command, "* * * * * /x", "makeRecord: command whitespace-collapsed");
}

// ── diffAutoruns ──────────────────────────────────────────────────────────────
section("diffAutoruns: added / changed / removed");
{
  const a = makeRecord("cron", "c1", "/etc/crontab", "* * * * * /a", "root", "T1053.003");
  const b = makeRecord("cron", "c2", "/etc/crontab", "* * * * * /b", "root", "T1053.003");
  const bMod = makeRecord("cron", "c2", "/etc/crontab", "* * * * * /b --evil", "root", "T1053.003");
  const c = makeRecord("systemd-service", "s1", "/etc/systemd/system/x.service", "/usr/bin/x", null, "T1543.002");

  const d = diffAutoruns([a, b], [a, bMod, c]);
  assertEq(d.added.map((x: any) => x.id), ["s1"], "diff: added = the new id");
  assertEq(d.added[0].changeType, "added", "diff: added changeType tag");
  assertEq(d.changed.map((x: any) => x.id), ["c2"], "diff: changed = the id whose command differs");
  assertEq(d.changed[0].changeType, "changed", "diff: changed changeType tag");
  assertEq(d.changed[0].previousCommand, "* * * * * /b", "diff: changed carries previousCommand");
  assertEq(d.removed.length, 0, "diff: nothing removed here");

  const d2 = diffAutoruns([a, b], [a]);
  assertEq(d2.removed.map((x: any) => x.id), ["c2"], "diff: removed = id gone from current");
  assertEq(d2.removed[0].changeType, "removed", "diff: removed changeType tag");

  const d3 = diffAutoruns([a, b], [a, b]);
  assert(d3.added.length === 0 && d3.changed.length === 0 && d3.removed.length === 0, "diff: identical lists -> no changes");

  const d4 = diffAutoruns(null as any, undefined as any);
  assert(d4.added.length === 0 && d4.removed.length === 0, "diff: null/undefined inputs -> empty (no throw)");
}

// ── Linux enumeration ─────────────────────────────────────────────────────────
section("Linux enumeration: cron / systemd / rc.local / profiles");
{
  const h = makePersist({
    platform: "linux",
    homeRoot: "/home",
    dirs: {
      "/etc/cron.d": ["mytask"],
      "/etc/cron.hourly": ["logrotate", "README"],
      "/etc/cron.daily": [],
      "/etc/systemd/system": ["evil.service", "backup.timer", "graphical.target"],
      "/lib/systemd/system": [],
      "/etc/profile.d": ["lang.sh"],
      "/home": ["eve"],
    },
    files: {
      "/etc/crontab": "17 * * * * root run-parts /etc/cron.hourly\n* * * * * eve /tmp/backdoor.sh\n",
      "/etc/cron.d/mytask": "*/5 * * * * root /opt/task.sh\n",
      "/etc/systemd/system/evil.service": "[Service]\nExecStart=/tmp/evil -d\n",
      "/etc/systemd/system/backup.timer": "[Timer]\nOnCalendar=daily\nUnit=backup.service\n",
      "/etc/systemd/system/graphical.target": "[Unit]\nDescription=graphical\n",
      "/etc/rc.local": "#!/bin/sh\n/opt/start.sh\nexit 0\n",
      "/etc/profile": "export PATH=/usr/bin\n",
      "/etc/bash.bashrc": "alias ll='ls -l'\n",
      "/etc/profile.d/lang.sh": "export LANG=C\n",
      "/home/eve/.bashrc": "export PATH=$PATH:/tmp\n",
    },
  });
  const recs = h.p.enumerate();
  const bySurface = (s: string) => recs.filter((r: any) => r.surface === s);

  assert(bySurface("cron").length === 3, "linux: 3 cron jobs (2 crontab + 1 cron.d)");
  assert(bySurface("cron-script").length === 1, "linux: 1 run-parts script (README filtered)");
  const svc = bySurface("systemd-service");
  assertEq(svc.length, 1, "linux: 1 systemd service (.target has no ExecStart -> skipped)");
  assertEq(svc[0].command, "/tmp/evil -d", "linux: service ExecStart captured");
  assertEq(svc[0].techniqueId, "T1543.002", "linux: service -> T1543.002");
  const tmr = bySurface("systemd-timer");
  assertEq(tmr.length, 1, "linux: 1 systemd timer");
  assertEq(tmr[0].techniqueId, "T1053.006", "linux: timer -> T1053.006");
  const rc = bySurface("rc-local");
  assertEq(rc.length, 1, "linux: rc.local present");
  assertEq(rc[0].command, "/opt/start.sh", "linux: rc.local body (shebang+exit stripped)");
  assertEq(rc[0].techniqueId, "T1037.004", "linux: rc.local -> T1037.004");
  const prof = bySurface("shell-profile");
  assert(prof.length === 4, "linux: 4 shell profiles (/etc/profile, bash.bashrc, profile.d, ~eve/.bashrc)");
  assert(prof.every((r: any) => r.techniqueId === "T1546.004"), "linux: profiles -> T1546.004");
  const eveRc = prof.find((r: any) => r.path === "/home/eve/.bashrc");
  assertEq(eveRc.user, "eve", "linux: per-user .bashrc attributed to its owner");
}

// ── Baseline → diff lifecycle (Linux) ─────────────────────────────────────────
section("Baseline then diff lifecycle");
{
  const h = makePersist({
    platform: "linux",
    dirs: { "/home": [] },
    files: { "/etc/crontab": "0 3 * * * root /usr/bin/backup.sh\n" },
  });
  h.p.start();
  assertEq(h.p.isPollDriven(), true, "lifecycle: isPollDriven true");
  assertEq(h.p.getSource(), "persist-poll", "lifecycle: start() source persist-poll");

  h.p.poll(); // baseline
  assertEq(changes(h).length, 0, "lifecycle: first poll emits nothing (baseline)");
  assert(h.logs.some((l) => /baseline established/.test(l)), "lifecycle: baseline count logged");
  assertEq(h.p.baselineSize(), 1, "lifecycle: baseline holds 1 entry");

  // Add a malicious cron line -> ADDED.
  h.files["/etc/crontab"] = "0 3 * * * root /usr/bin/backup.sh\n* * * * * root /tmp/evil.sh\n";
  h.p.poll();
  const added = byType(h, "added");
  assertEq(added.length, 1, "lifecycle: added autorun emits one event");
  assertEq(added[0].level, "warning", "lifecycle: added is level warning");
  assertEq(added[0].source, "persistence", "lifecycle: event source persistence");
  assertEq(added[0].category, "persistence", "lifecycle: event category persistence");
  assertEq(added[0].metadata.techniqueId, "T1053.003", "lifecycle: added carries technique id");
  assertEq(added[0].metadata.mitre.techniqueName, TECHNIQUES["T1053.003"], "lifecycle: added carries mitre{} name");
  assert(typeof added[0].timestamp === "string", "lifecycle: event carries a timestamp");

  // Change an existing job's command -> CHANGED (same id, different command).
  h.files["/etc/crontab"] = "0 3 * * * root /usr/bin/backup.sh --wipe\n* * * * * root /tmp/evil.sh\n";
  h.p.poll();
  const changed = byType(h, "changed");
  assertEq(changed.length, 1, "lifecycle: changed command emits one event");
  assertEq(changed[0].level, "warning", "lifecycle: changed is level warning");
  assert(changed[0].metadata.previousCommand != null, "lifecycle: changed carries previousCommand");

  // Remove the malicious line -> REMOVED (info).
  h.files["/etc/crontab"] = "0 3 * * * root /usr/bin/backup.sh --wipe\n";
  h.p.poll();
  const removed = byType(h, "removed");
  assertEq(removed.length, 1, "lifecycle: removed autorun emits one event");
  assertEq(removed[0].level, "info", "lifecycle: removed is level info");
}

// ── Pre-detection feed ────────────────────────────────────────────────────────
section("Autorun -> pre-detection feed");
{
  const pre = createPreDetect({ now: () => 1 });
  pre.load({ rules: [{ id: "persist-tmp", name: "autostart from /tmp", severity: "high", target: "process", mitre: "T1547",
    match: { any: [{ field: "cmd", contains: "/tmp/", nocase: true }] } }] });
  const h = makePersist({
    platform: "linux",
    dirs: { "/home": [] },
    files: { "/etc/crontab": "0 3 * * * root /usr/bin/backup.sh\n" },
    evalProcess: (rec: any) => pre.evalProcess(rec),
  });
  h.p.poll(); // baseline
  h.files["/etc/crontab"] = "0 3 * * * root /usr/bin/backup.sh\n* * * * * root /tmp/evil.sh\n";
  h.p.poll();
  assert(h.fed.some((r) => /\/tmp\/evil\.sh/.test(r.cmd)), "predetect-feed: added autorun command is fed");
  assertEq(detections(h).length, 1, "predetect-feed: matching rule verdict emitted");

  // Removed entries are NOT fed to pre-detection (no live command).
  const before = h.fed.length;
  h.files["/etc/crontab"] = "0 3 * * * root /usr/bin/backup.sh\n";
  h.p.poll();
  assertEq(byType(h, "removed").length, 1, "predetect-feed: removal detected");
  assertEq(h.fed.length, before, "predetect-feed: removed autorun NOT fed to pre-detection");
}

// ── Windows enumeration ───────────────────────────────────────────────────────
section("Windows enumeration: Run keys + scheduled tasks");
{
  const h = makePersist({
    platform: "win32",
    dirs: {},
    exec: {
      'CurrentVersion\\Run"': [
        "",
        "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "    Evil    REG_SZ    C:\\Temp\\evil.exe",
        "",
      ].join("\n"),
      "schtasks /query": [
        '"TaskName","Status","Task To Run"',
        '"\\EvilTask","Ready","C:\\Temp\\evil.exe -run"',
      ].join("\n"),
    },
  });
  const recs = h.p.enumerate();
  const run = recs.filter((r: any) => r.surface === "run-key");
  assert(run.length >= 1, "windows: Run key value enumerated");
  assertEq(run[0].techniqueId, "T1547.001", "windows: run-key -> T1547.001");
  assertEq(run[0].command, "C:\\Temp\\evil.exe", "windows: run-key data captured");
  const task = recs.filter((r: any) => r.surface === "scheduled-task");
  assertEq(task.length, 1, "windows: scheduled task enumerated");
  assertEq(task[0].techniqueId, "T1053.005", "windows: scheduled-task -> T1053.005");
  assertEq(task[0].command, "C:\\Temp\\evil.exe -run", "windows: task action captured");
}

// ── Windows: the poll does not block the event loop ──────────────────────────
// poll() ran every reg/schtasks/service/WMI query with execSync — ~20 s a cycle
// on the Windows runner, during which the agent could not send (21.7 s loop
// stalls, ~5 events/s delivered). pollAsync() runs the same collectors against
// commands executed asynchronously and must give the same result.
section("Windows: pollAsync gives poll()'s result without blocking");
{
  const out: Record<string, string> = {
    'CurrentVersion\\Run"': ["", "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "    Good    REG_SZ    C:\\Apps\\good.exe", ""].join("\n"),
    "schtasks /query": ['"TaskName","Status","Task To Run"', '"\\Backup","Ready","C:\\Apps\\backup.exe"'].join("\n"),
  };
  const lookup = (cmd: string) => { for (const k of Object.keys(out)) if (cmd.includes(k)) return out[k]; return ""; };
  const events: any[] = [];
  const asked: string[] = [];
  let inFlight = 0, maxInFlight = 0;
  const p = createPersist({
    platform: "win32", now: () => Date.now(), log: () => {}, emit: (ev: any) => events.push(ev), evalProcess: () => [],
    readFileSync: () => { throw new Error("ENOENT"); }, readdirSync: () => { throw new Error("ENOTDIR"); }, existsSync: () => false,
    execAsync: (cmd: string) => new Promise((r) => { asked.push(cmd); inFlight++; maxInFlight = Math.max(maxInFlight, inFlight); setTimeout(() => { inFlight--; r(lookup(cmd)); }, 30); }),
  });
  const twin = makePersist({ platform: "win32", dirs: {}, exec: out });   // same outputs, synchronous poll()
  let ticks = 0;
  const timer = setInterval(() => { ticks++; }, 5);
  await p.pollAsync();
  clearInterval(timer);
  assertEq(p.baselineSize(), twin.p.enumerate().length, "async: the baseline holds exactly what the synchronous enumeration finds");
  assert(p.baselineSize() >= 2, `async: run key and task are both in it (${p.baselineSize()})`);
  assert(ticks >= 3, `async: the event loop kept turning while the commands ran (${ticks} ticks)`);
  assert(asked.length > 0 && new Set(asked).size === asked.length, `async: each command ran once per cycle (${asked.length})`);
  twin.p.poll();                                   // the synchronous twin's baseline
  out['CurrentVersion\\Run"'] += "    Evil    REG_SZ    C:\\Temp\\evil.exe\n";
  await Promise.all([p.pollAsync(), p.pollAsync()]);
  twin.p.poll();
  const added = events.filter((e) => e.metadata?.changeType === "added");
  const twinAdded = byType(twin, "added");
  assert(added.length >= 1 && added.every((e) => /evil\.exe/.test(e.metadata.command)), `async: the new Run value is reported (${added.map((e) => `${e.metadata.id}`).join(", ")})`);
  assertEq(added.map((e) => e.metadata.id).sort().join("|"), twinAdded.map((e: any) => e.metadata.id).sort().join("|"), "async: exactly the changes the synchronous poll() reports, once each — the overlapping second call did nothing");
  assert(maxInFlight === 1, `async: commands run one at a time and cycles never overlap (${maxInFlight})`);
}

// ── macOS enumeration ─────────────────────────────────────────────────────────
section("macOS enumeration: LaunchAgents / LaunchDaemons");
{
  const plist = "<plist><dict><key>ProgramArguments</key><array><string>/tmp/evil</string><string>-d</string></array></dict></plist>";
  const h = makePersist({
    platform: "darwin",
    dirs: {
      "/Library/LaunchDaemons": ["com.evil.plist", "Info.txt"],
      "/Users": [],
    },
    files: { "/Library/LaunchDaemons/com.evil.plist": plist },
  });
  const recs = h.p.enumerate();
  const launch = recs.filter((r: any) => r.surface === "launch-item");
  assertEq(launch.length, 1, "macos: 1 plist (non-.plist filtered)");
  assertEq(launch[0].techniqueId, "T1543.001", "macos: launch-item -> T1543.001");
  assertEq(launch[0].command, "/tmp/evil -d", "macos: ProgramArguments captured");
  assertEq(launch[0].user, "root", "macos: LaunchDaemon owner root");
}

// ── Rate limiting ─────────────────────────────────────────────────────────────
section("Rate limiting");
{
  // Baseline empty; then 6 new cron jobs appear at once with a cap of 2/sec.
  const h = makePersist({ platform: "linux", maxEventsPerSec: 2, dirs: { "/home": [] }, files: { "/etc/crontab": "" } });
  h.p.poll(); // baseline (empty crontab)
  const lines: string[] = [];
  for (let i = 0; i < 6; i++) lines.push(`* * * * * root /tmp/evil${i}.sh`);
  h.files["/etc/crontab"] = lines.join("\n") + "\n";
  h.p.poll();
  assertEq(byType(h, "added").length, 2, "rate-limit: at most 2 change events/sec");
  assert(dropSummaries(h).length >= 1, "rate-limit: a drop-count summary is emitted");
}

// ── Pure parsers: systemd Environment=/EnvironmentFile= ───────────────────────
section("Pure parsers: systemd Environment= / EnvironmentFile=");
{
  const unit = [
    "[Service]",
    "# a comment",
    'Environment="LD_PRELOAD=/tmp/x.so" FOO=1',
    "Environment=BAR=two words",         // unquoted, one assignment with a space
    "EnvironmentFile=-/etc/default/app", // optional (leading '-')",
    "EnvironmentFile=/etc/app.env",
    "ExecStart=/usr/bin/app",
  ].join("\n");
  const e = parseSystemdEnvironment(unit);
  assertEq(e.env.find((x: any) => x.key === "LD_PRELOAD")?.value, "/tmp/x.so", "Environment=: quoted KEY=VALUE parsed");
  assertEq(e.env.find((x: any) => x.key === "FOO")?.value, "1", "Environment=: a second assignment on the same line parsed");
  assertEq(e.env.find((x: any) => x.key === "BAR")?.value, "two", "Environment=: an unquoted value stops at whitespace");
  assertEq(e.envFiles, [{ path: "/etc/default/app", optional: true }, { path: "/etc/app.env", optional: false }],
    "EnvironmentFile=: the optional '-' prefix is stripped and recorded");
  assertEq(parseSystemdEnvironment("").env.length, 0, "empty unit -> no env");
  assertEq(parseSystemdEnvironment(null as any).envFiles.length, 0, "null -> no env files, no throw");
}

// ── Pure parsers: WMI subscription CIM/JSON ───────────────────────────────────
section("Pure parsers: WMI __EventFilter / __EventConsumer / __FilterToConsumerBinding");
{
  // The JSON WMI_SUBSCRIPTION_PS prints: filters, CommandLine + ActiveScript
  // consumers, and bindings that reference them by name.
  const json = JSON.stringify({
    filters: [
      { Name: "Timer", Query: "SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_LocalTime'", QueryLanguage: "WQL" },
      { Name: "SCM Event Log Filter", Query: "select * from MSFT_SCMEventLogEvent", QueryLanguage: "WQL" },
    ],
    commandLine: [
      { Name: "Updater", CommandLineTemplate: "powershell -w hidden -enc SQBFAFgA", ExecutablePath: "" },
      { Name: "Staged", CommandLineTemplate: "cmd /c calc.exe", ExecutablePath: "C:\\Windows\\System32\\cmd.exe" },
    ],
    activeScript: [
      { Name: "ASEC", ScriptingEngine: "VBScript", ScriptText: "CreateObject(\"WScript.Shell\").Run \"evil\"", ScriptFileName: "" },
    ],
    bindings: [
      { Filter: "Timer", FilterRef: "__EventFilter (Name = \"Timer\")", Consumer: "Updater", ConsumerRef: "CommandLineEventConsumer (Name = \"Updater\")", ConsumerClass: "CommandLineEventConsumer" },
      { Filter: "ASEC-Filter", FilterRef: "", Consumer: "ASEC", ConsumerRef: "ActiveScriptEventConsumer (Name = \"ASEC\")", ConsumerClass: "ActiveScriptEventConsumer" },
      { Filter: "SCM Event Log Filter", FilterRef: "", Consumer: "SCM Event Log Consumer", ConsumerRef: "NTEventLogEventConsumer (Name = \"SCM Event Log Consumer\")", ConsumerClass: "NTEventLogEventConsumer" },
    ],
  });
  const w = parseWmiSubscriptions(json);
  assert(!!w, "a JSON object parses");
  assertEq(w.filters.get("Timer")?.query.startsWith("SELECT * FROM __InstanceModificationEvent"), true, "an __EventFilter query is parsed by name");
  assertEq(w.consumers.get("Updater"), { class: "CommandLineEventConsumer", command: "powershell -w hidden -enc SQBFAFgA" }, "a CommandLineEventConsumer's template is its command");
  assertEq(w.consumers.get("ASEC")?.class, "ActiveScriptEventConsumer", "an ActiveScriptEventConsumer is captured");
  assert(/VBScript: CreateObject/.test(w.consumers.get("ASEC")?.command), "…with its engine and script text");
  assertEq(w.bindings.map((b: any) => [b.filter, b.consumer]), [["Timer", "Updater"], ["ASEC-Filter", "ASEC"], ["SCM Event Log Filter", "SCM Event Log Consumer"]],
    "every __FilterToConsumerBinding is parsed, resolving names from the reference when the .Name field is empty");

  // Tolerances.
  assertEq(parseWmiSubscriptions("gibberish before {\"filters\":[],\"commandLine\":[],\"activeScript\":[],\"bindings\":[]}")?.bindings.length, 0,
    "console chatter before the first { is skipped");
  const single = parseWmiSubscriptions(JSON.stringify({ filters: { Name: "F", Query: "q" }, commandLine: { Name: "C", CommandLineTemplate: "c" }, activeScript: [], bindings: { Filter: "F", Consumer: "C", ConsumerClass: "CommandLineEventConsumer" } }));
  assertEq([single?.filters.size, single?.consumers.size, single?.bindings.length], [1, 1, 1], "ConvertTo-Json collapsing a one-element array to an object is tolerated");
  assertEq(parseWmiSubscriptions("no json here"), null, "no JSON object -> null (the command failed), not an empty result");
  assertEq(parseWmiSubscriptions(null as any), null, "null -> null, no throw");
  assert(/Get-CimInstance/.test(WMI_SUBSCRIPTION_PS) && /root\/subscription/.test(WMI_SUBSCRIPTION_PS) && !/\bwmic\b/.test(WMI_SUBSCRIPTION_PS),
    "the enumeration command uses Get-CimInstance over root/subscription, never the deprecated wmic");
}

// ── Windows enumeration: WMI event-subscription persistence ───────────────────
section("Windows enumeration: WMI event subscriptions (bindings + unbound consumers)");
{
  const wmiJson = JSON.stringify({
    filters: [{ Name: "Timer", Query: "SELECT * FROM __InstanceModificationEvent WITHIN 60", QueryLanguage: "WQL" }],
    commandLine: [
      { Name: "Updater", CommandLineTemplate: "powershell -w hidden -enc SQBFAFgA", ExecutablePath: "" },
      { Name: "Lurker", CommandLineTemplate: "cmd /c payload.bat", ExecutablePath: "" },   // present, but never bound
    ],
    activeScript: [],
    bindings: [
      { Filter: "Timer", Consumer: "Updater", ConsumerClass: "CommandLineEventConsumer" },
    ],
  });
  const h = makePersist({
    platform: "win32",
    dirs: {},
    exec: { "root/subscription": wmiJson },
  });
  const recs = h.p.enumerate();
  const subs = recs.filter((r: any) => r.surface === "wmi-subscription");
  assertEq(subs.length, 1, "a bound filter→consumer pair is one wmi-subscription record");
  assertEq(subs[0].techniqueId, "T1546.003", "…mapped to T1546.003");
  assertEq(subs[0].techniqueName, TECHNIQUES["T1546.003"], "…with the technique name resolved");
  assertEq(subs[0].id, "wmi-subscription|Timer|Updater", "…keyed on the filter and consumer so a re-run diffs stably");
  assert(/CommandLineEventConsumer Updater: powershell -w hidden -enc SQBFAFgA/.test(subs[0].command), "…the command carries the consumer action");
  assert(/filter Timer: SELECT \* FROM __InstanceModificationEvent/.test(subs[0].command), "…and the filter query (when, then what)");
  assertEq(subs[0].user, "SYSTEM", "…owned by SYSTEM (permanent subscriptions run as SYSTEM)");

  const unbound = recs.filter((r: any) => r.surface === "wmi-consumer");
  assertEq(unbound.length, 1, "a consumer staged without a binding is reported on its own");
  assertEq(unbound[0].id, "wmi-consumer|CommandLineEventConsumer|Lurker", "…keyed on its class and name");
  assert(/unbound/.test(unbound[0].command), "…and flagged as unbound (staged, runs nothing yet)");
  assertEq(unbound[0].techniqueId, "T1546.003", "…also T1546.003");

  // A host with no subscriptions but a working command: nothing, no crash.
  const empty = makePersist({ platform: "win32", dirs: {}, exec: { "root/subscription": JSON.stringify({ filters: [], commandLine: [], activeScript: [], bindings: [] }) } });
  assertEq(empty.p.enumerate().filter((r: any) => /^wmi-/.test(r.surface)).length, 0, "no subscriptions -> no records");

  // A host where the command failed (no JSON): skipped, not "no subscriptions".
  const broken = makePersist({ platform: "win32", dirs: {}, exec: {} });
  let threw = false;
  try { broken.p.enumerate(); } catch { threw = true; }
  assert(!threw, "a failed WMI command never throws out of enumerate()");
}

// ── Resilience ────────────────────────────────────────────────────────────────
section("Resilience — garbage / throwing fs+exec isolated");
{
  // Every fs op throws; poll() must not throw and must produce no changes.
  const h = makePersist({ platform: "linux" }); // no files/dirs => all reads throw
  let threw = false;
  try {
    h.p.start();
    h.p.poll(); // baseline (empty enumeration)
    h.p.poll(); // diff (still empty)
    h.p.enumerate();
    h.p.stop();
  } catch { threw = true; }
  assert(!threw, "resilience: throwing fs never propagates out of poll()/enumerate()");
  assertEq(changes(h).length, 0, "resilience: no spurious change events");

  // Garbage inputs to the pure parsers never throw.
  let threw2 = false;
  try {
    parseCrontab(null as any, {});
    parseSystemdUnit(undefined as any, { timer: true });
    parseSystemdEnvironment(null as any);
    parseWmiSubscriptions(undefined as any);
    parseRegValues(null as any);
    parseSchtasksCsv(undefined as any);
    parsePlistProgram(null as any);
    diffAutoruns("x" as any, 5 as any);
  } catch { threw2 = true; }
  assert(!threw2, "resilience: pure parsers tolerate null/garbage");
}

// ── Summary ───────────────────────────────────────────────────────────────────
console.log(`\n${"═".repeat(60)}`);
console.log(`Persistence tests: ${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log("\nFailures:");
  for (const f of failures) console.log(`  ❌ ${f}`);
  process.exit(1);
}
console.log("All persistence tests passed ✅");

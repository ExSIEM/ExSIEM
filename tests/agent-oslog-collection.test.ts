/**
 * A host with no syslog files still ships its operating-system logs.
 *
 * The agent tailed FILES. On a host with rsyslog that is enough. On Fedora,
 * RHEL and most minimal cloud images there are no such files: the agent warned
 * "Custom log path not found" once at boot and then collected no OS logs for
 * the life of the install — sshd accepting and refusing logins, sudo granting
 * root, systemd restarting units, none of it reached the SIEM. macOS collected
 * nothing general at all.
 *
 * agent/exsiem-oslog.js reads the OS's own store from a saved position.
 * Proven here on any platform, with no journald, no macOS and no network:
 *   1. journald is read with its OWN cursor (--after-cursor), which is exact,
 *      and a host with no stored cursor starts at "now" rather than replaying;
 *   2. two queries, not one: journalctl ANDs -u with -p, so a priority query
 *      plus a unit query is the only way to keep a notice-level sshd line while
 *      still filtering the rest — and their overlap is de-duplicated;
 *   3. macOS is windowed by time with a deliberate overlap, and the overlap
 *      does not ship anything twice;
 *   4. unit names are whitelisted before they reach a command line;
 *   5. the position is persisted and resumed, the rate ceiling does not lose
 *      the cursor, an absent tool disables the collector quietly, and a
 *      throwing exec never escapes the poll;
 *   6. the wiring: require, config, pushable keys, rebuild, installer,
 *      self-protection, capability catalog, docs, CI;
 *   7. on macOS itself (the macos lane of platform-gates.yml): log(1) accepts
 *      the command the collector builds, and the collector reads the real
 *      unified log with its real exec.
 *
 * Run:  npx tsx tests/agent-oslog-collection.test.ts
 */
import { execSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { AGENT_CAPABILITIES } from "../shared/agentCapabilities";
import { onlyOn } from "./_platform";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const requireCjs = createRequire(import.meta.url);
const oslog = requireCjs("../agent/exsiem-oslog.js");
const {
  createOsLog, sanitizeUnits, validCursor, buildJournalCommand, buildUnitCommand,
  buildMacCommand, parseNdjson, normalizeJournal, normalizeMac, DEFAULT_UNITS, PRIORITY_LEVELS, DEFAULT_MAC_PREDICATE,
  macLocalTime, sanitizeMacPredicate,
} = oslog;

let passed = 0; let failed = 0; const failures: string[] = [];
function ok(cond: any, msg: string): void { if (cond) passed++; else { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); } }
function eq(actual: any, expected: any, msg: string): void {
  ok(actual === expected, `${msg} (got ${JSON.stringify(actual)}, expected ${JSON.stringify(expected)})`);
}
function section(name: string): void { console.log(`\n── ${name} ──`); }

// journalctl -o json emits one JSON object per line.
const j = (over: Record<string, any> = {}) => JSON.stringify({
  __CURSOR: "s=abc;i=100;b=def", __REALTIME_TIMESTAMP: "1789000000000000",
  PRIORITY: "4", MESSAGE: "Failed password for root from 10.0.0.9 port 2222 ssh2",
  _SYSTEMD_UNIT: "sshd.service", SYSLOG_IDENTIFIER: "sshd", _PID: "1234", _UID: "0",
  _HOSTNAME: "web-01", _TRANSPORT: "journal", ...over,
});
const mac = (over: Record<string, any> = {}) => JSON.stringify({
  timestamp: "2026-09-18 07:00:00.000000+0000", messageType: "Default",
  eventMessage: "Accepted publickey for admin from 10.0.0.5", processID: 501,
  processImagePath: "/usr/sbin/sshd", subsystem: "com.apple.sshd", category: "auth", ...over,
});

async function main() {
  section("1. journald is read from its own cursor, and a fresh host starts at now");
  {
    const first = buildJournalCommand({ cursor: null, priority: 4, maxEvents: 500 });
    ok(/--since "now"/.test(first), "with no stored cursor the first read is anchored at now — a fresh agent does not replay the journal");
    ok(!/--after-cursor/.test(first), "…and asks for no cursor it does not have");
    ok(/-o json/.test(first), "JSON, so the fields survive as fields");
    ok(/-p 4/.test(first), "…filtered by priority");
    ok(/-n 500/.test(first), "…and capped");
    const next = buildJournalCommand({ cursor: "s=abc;i=100;b=def", priority: 4, maxEvents: 10 });
    ok(/--after-cursor="s=abc;i=100;b=def"/.test(next), "afterwards it resumes exactly after the last entry — no overlap, no gap");
    ok(!/--since/.test(next), "…and stops anchoring at now");
    eq(validCursor("s=abc;i=1;b=2"), true, "a real cursor is accepted");
    eq(validCursor("s=abc; rm -rf /"), false, "a cursor with a space and a command is refused");
    eq(validCursor('s=a"b'), false, "…as is one with a quote");
    eq(validCursor("x".repeat(600)), false, "…and an absurdly long one");
  }

  section("1b. the macOS window is closed, bounded and free of shell metacharacters");
  {
    const cmd = buildMacCommand({ sinceMs: Date.parse("2026-09-18T07:00:00Z"), predicate: 'process == "sshd"', maxEvents: 200 });
    ok(/log show --style ndjson/.test(cmd), "the unified log is read as NDJSON, so the fields survive");
    // `log show` reads a bare --start in LOCAL time; the builder must format
    // the window with local getters, whatever zone this machine is in.
    const sinceMs = Date.parse("2026-09-18T07:00:00Z");
    ok(cmd.includes(`--start "${macLocalTime(sinceMs)}"`), "…from a closed start time taken from the last entry seen, in local time");
    ok(macLocalTime(sinceMs) === new Date(sinceMs).toISOString().replace("T", " ").replace(/\.\d+Z$/, "") || new Date().getTimezoneOffset() !== 0,
      "…which equals the UTC clock only when this machine runs on UTC");
    ok(/tail -n 200/.test(cmd), "…bounded to the per-poll cap");
    const pred = cmd.split("--predicate '")[1]?.split("' --info")[0] ?? "";
    ok(pred === 'process == "sshd"', `…and the predicate keeps its double quotes — NSPredicate string literals need them (got ${JSON.stringify(pred)})`);
    ok(!pred.includes("'"), "…while a single quote, the one character that could end the shell's quoting, is removed");
    ok(sanitizeMacPredicate("process == 'x' OR eventType == \"logEvent\"\n AND messageType == \"Error\"") === 'process == x OR eventType == "logEvent"  AND messageType == "Error"',
      "…and newlines cannot smuggle a second command line into the predicate");
    ok(sanitizeMacPredicate(DEFAULT_MAC_PREDICATE) === DEFAULT_MAC_PREDICATE,
      "the default predicate reaches log show exactly as written — every process and subsystem name still quoted");
    ok(/--info/.test(cmd), "…including informational entries, where the authentication lines live");
  }

  section("2. two queries, because journalctl ANDs -u with -p");
  {
    const unitCmd = buildUnitCommand({ cursor: null, units: ["sshd.service", "sudo.service"], maxEvents: 100 });
    ok(/-u sshd\.service/.test(unitCmd) && /-u sudo\.service/.test(unitCmd), "the unit query names each unit");
    ok(!/-p /.test(unitCmd),
      "…and carries NO priority filter: -u and -p are ANDed, so filtering here would drop the notice-level 'Accepted publickey' line the unit list exists to keep");
    ok(DEFAULT_UNITS.includes("sshd.service") && DEFAULT_UNITS.includes("sudo.service") && DEFAULT_UNITS.includes("systemd-logind.service"),
      "the default units are the authentication and privilege ones");
  }

  section("3. unit names are whitelisted before they reach a command line");
  {
    eq(sanitizeUnits(["sshd.service"]).length, 1, "a real unit name passes");
    eq(sanitizeUnits(["getty@tty1.service"]).length, 1, "…including a templated one");
    for (const bad of ["sshd.service; rm -rf /", "$(id)", "`whoami`", "a b", "sshd|cat", "", "-x", "x".repeat(200)]) {
      eq(sanitizeUnits([bad]).length, 0, `refuses ${JSON.stringify(bad.slice(0, 24))}`);
    }
    eq(sanitizeUnits(["sshd.service", "sshd.service"]).length, 1, "duplicates collapse");
    eq(sanitizeUnits(Array.from({ length: 80 }, (_, i) => `u${i}.service`)).length, 40, "the list is capped");
    eq(sanitizeUnits(null).length, 0, "a non-array yields nothing");
  }

  section("4. records normalize with their fields intact");
  {
    const rec = normalizeJournal(JSON.parse(j()));
    eq(rec.unit, "sshd.service", "the unit");
    eq(rec.identifier, "sshd", "the syslog identifier");
    eq(rec.pid, 1234, "the pid");
    eq(rec.uid, 0, "the uid");
    eq(rec.priority, 4, "the priority");
    eq(rec.level, "warning", "priority 4 → warning");
    eq(normalizeJournal(JSON.parse(j({ PRIORITY: "3" }))).level, "error", "priority 3 → error");
    eq(normalizeJournal(JSON.parse(j({ PRIORITY: "2" }))).level, "critical", "priority 2 → critical");
    eq(normalizeJournal(JSON.parse(j({ PRIORITY: "6" }))).level, "info", "priority 6 → info");
    eq(PRIORITY_LEVELS.length, 8, "every syslog priority has a level");
    ok(/Failed password/.test(rec.message), "the message survives");
    eq(rec.timestamp, new Date(1789000000000).toISOString(), "the journal's own timestamp is used, not the collection time");
    eq(rec.cursor, "s=abc;i=100;b=def", "the cursor is carried for the position update");
    // journald sometimes emits MESSAGE as a byte array (non-UTF8 payloads).
    const bytes = normalizeJournal({ MESSAGE: [104, 105], PRIORITY: "6", __CURSOR: "s=1" });
    eq(bytes.message, "hi", "a byte-array MESSAGE is decoded rather than dropped");
    eq(normalizeJournal(null), null, "junk in, null out");

    const m = normalizeMac(JSON.parse(mac()));
    eq(m.identifier, "sshd", "macOS: the process name comes off its image path");
    eq(m.unit, "com.apple.sshd", "…the subsystem lands in unit");
    eq(m.pid, 501, "…the pid");
    eq(m.level, "info", "…a Default message is informational");
    eq(normalizeMac(JSON.parse(mac({ messageType: "Error" }))).level, "error", "…an Error message is an error");
    eq(normalizeMac({ eventMessage: "" }), null, "…and an empty message is not an event");

    eq(parseNdjson(`${j()}\n${j({ __CURSOR: "s=x" })}\n{trunc`, 10).length, 2, "NDJSON parsing ignores a truncated final line");
    eq(parseNdjson("", 10).length, 0, "…and empty output");
    eq(parseNdjson("not json\n", 10).length, 0, "…and junk");
  }

  section("5. the collector: resume, de-duplicate, respect the ceiling, survive the host");
  {
    function makeState() { let t = ""; return { read: () => t, write: (x: string) => { t = x; }, current: () => t }; }
    function makeExec(script: { available?: boolean; priority?: string[]; units?: string[]; mac?: string[]; throwOn?: RegExp }) {
      const calls: string[] = [];
      const pos = { priority: 0, units: 0, mac: 0 };
      const exec = (cmd: string) => {
        calls.push(cmd);
        if (script.throwOn?.test(cmd)) throw new Error("the tool exploded");
        if (/command -v/.test(cmd)) return script.available === false ? "" : (/journalctl/.test(cmd) ? "/usr/bin/journalctl" : "/usr/bin/log");
        if (/log show/.test(cmd)) return (script.mac ?? [])[pos.mac++] ?? "";
        if (/-u /.test(cmd)) return (script.units ?? [])[pos.units++] ?? "";
        return (script.priority ?? [])[pos.priority++] ?? "";
      };
      return { exec, calls };
    }

    // Linux: ships, advances the cursor, persists, resumes.
    {
      const state = makeState();
      const emitted: any[] = [];
      const { exec, calls } = makeExec({
        priority: [`${j({ __CURSOR: "s=1", MESSAGE: "kernel oops" })}\n${j({ __CURSOR: "s=2", MESSAGE: "disk failing" })}`],
        units: [j({ __CURSOR: "u=1", PRIORITY: "6", MESSAGE: "Accepted publickey for root" })],
      });
      const c = createOsLog({ platform: "linux", exec, log: () => {}, emit: (e: any) => emitted.push(e), readState: state.read, writeState: state.write });
      eq(c.start(), true, "start() on Linux with journalctl present");
      eq(c.isAvailable(), true, "…and it reports itself available");
      eq(c.poll(), 3, "the priority query and the unit query both ship");
      eq(emitted[0].source, "journald", "events are sourced as journald");
      eq(emitted[0].metadata.unit, "sshd.service", "…with the unit in metadata");
      ok(emitted.some((e) => /Accepted publickey/.test(e.message)),
        "the notice-level sshd line is collected — which a priority-only filter would have dropped");
      eq(c.position().cursor, "s=2", "the priority cursor advances to the last entry");
      eq(c.position().unitCursor, "u=1", "…and the unit query keeps its own");
      ok(state.current().includes("s=2"), "…and both are persisted");
      ok(calls.some((x) => /--after-cursor/.test(x)) === false, "the first poll used --since, not a cursor it did not have");

      const emitted2: any[] = [];
      const next = makeExec({ priority: [""], units: [""] });
      const c2 = createOsLog({ platform: "linux", exec: next.exec, log: () => {}, emit: (e: any) => emitted2.push(e), readState: state.read, writeState: state.write });
      c2.start();
      eq(c2.position().cursor, "s=2", "a restart resumes from the persisted cursor");
      c2.poll();
      ok(next.calls.some((x) => /--after-cursor="s=2"/.test(x)), "…and asks journald for what came after it");
      eq(emitted2.length, 0, "…shipping nothing when nothing is new");
    }

    // The two queries overlap; the same entry is not shipped twice.
    {
      const emitted: any[] = [];
      const dup = j({ __CURSOR: "s=9", PRIORITY: "4", MESSAGE: "Failed password for root" });
      const { exec } = makeExec({ priority: [dup], units: [dup] });
      const c = createOsLog({ platform: "linux", exec, log: () => {}, emit: (e: any) => emitted.push(e), readState: () => "", writeState: () => {} });
      c.start();
      eq(c.poll(), 1, "an entry matched by BOTH queries ships once");
      eq(emitted.length, 1, "…exactly once");
    }

    // Two identical lines with different cursors are two events, not one.
    {
      const emitted: any[] = [];
      const repeated = `${j({ __CURSOR: "s=10", MESSAGE: "Failed password for root from 10.0.0.9" })}\n${j({ __CURSOR: "s=11", MESSAGE: "Failed password for root from 10.0.0.9" })}`;
      const { exec } = makeExec({ priority: [repeated], units: [""] });
      const c = createOsLog({ platform: "linux", exec, log: () => {}, emit: (e: any) => emitted.push(e), readState: () => "", writeState: () => {} });
      c.start();
      eq(c.poll(), 2, "the same message twice, with different cursors, is two events — dropping the second is what turns a brute force into a single failed login");
    }

    // macOS: windowed with an overlap, de-duplicated by content.
    {
      const emitted: any[] = [];
      const one = mac({ timestamp: "2026-09-18 07:00:00.000000+0000", eventMessage: "sudo: admin ran /bin/sh" });
      const { exec, calls } = makeExec({ mac: [one, one + "\n" + mac({ timestamp: "2026-09-18 07:00:30.000000+0000", eventMessage: "second" })] });
      const c = createOsLog({ platform: "darwin", exec, log: () => {}, emit: (e: any) => emitted.push(e), readState: () => "", writeState: () => {}, now: () => Date.parse("2026-09-18T07:00:10Z") });
      eq(c.start(), true, "start() on macOS with `log` present");
      eq(c.poll(), 1, "the first window ships what it found");
      eq(emitted[0].source, "macos-unified-log", "…sourced as the unified log");
      eq(c.poll(), 1, "the next window re-reads with an overlap and ships only what is genuinely new");
      eq(emitted.length, 2, "…so the overlap does not duplicate");
      ok(calls.some((x) => /log show --style ndjson --start/.test(x)), "…using a closed time window");
      ok(calls.every((x) => !(x.split("--predicate '")[1]?.split("' --info")[0] ?? "").includes("'")),
        "…with the predicate free of the one character that could end the shell's single quotes");
    }

    // No tool: quiet, and no interval's worth of work.
    {
      const { exec, calls } = makeExec({ available: false });
      const logged: string[] = [];
      const c = createOsLog({ platform: "linux", exec, log: (m: string) => logged.push(m), emit: () => {}, readState: () => "", writeState: () => {} });
      eq(c.start(), false, "a host with no journalctl reports unavailable");
      eq(c.isAvailable(), false, "…and says so");
      eq(c.poll(), 0, "…and polls nothing");
      ok(logged.some((m) => /journalctl is not available/.test(m) && /file tailing is unaffected/.test(m)),
        "…with a message that does not imply logging is broken");
      eq(calls.filter((x) => /journalctl --no-pager/.test(x)).length, 0, "…and never runs a query");
    }

    // Windows: not this collector's platform at all.
    {
      const { exec, calls } = makeExec({});
      const c = createOsLog({ platform: "win32", exec, log: () => {}, emit: () => {}, readState: () => "", writeState: () => {} });
      eq(c.start(), false, "Windows is not handled here (exsiem-winlog.js has it)");
      eq(calls.length, 0, "…and nothing is executed");
    }

    // The rate ceiling stops the cursor where shipping stopped.
    {
      const emitted: any[] = [];
      const { exec } = makeExec({ priority: [`${j({ __CURSOR: "s=1", MESSAGE: "one" })}\n${j({ __CURSOR: "s=2", MESSAGE: "two" })}\n${j({ __CURSOR: "s=3", MESSAGE: "three" })}`], units: [""] });
      const c = createOsLog({ platform: "linux", maxEventsPerSec: 1, exec, log: () => {}, emit: (e: any) => emitted.push(e), readState: () => "", writeState: () => {}, now: () => 5_000_000 });
      c.start();
      eq(c.poll(), 1, "with a 1/s ceiling one entry ships");
      eq(c.position().cursor, "s=1", "…and the cursor stops there, so the rest is re-read rather than lost");
      ok(c.droppedCount() >= 1, "…with the loss counted");
    }

    // A throwing tool leaves the position alone.
    {
      const state = makeState();
      const { exec } = makeExec({ priority: [j({ __CURSOR: "s=7" })], units: [""] });
      const c = createOsLog({ platform: "linux", exec, log: () => {}, emit: () => {}, readState: state.read, writeState: state.write });
      c.start(); c.poll();
      const before = c.position().cursor;
      const boom = createOsLog({ platform: "linux", log: () => {}, emit: () => {}, readState: state.read, writeState: state.write,
        exec: (cmd: string) => { if (/command -v/.test(cmd)) return "/usr/bin/journalctl"; throw new Error("journalctl exploded"); } });
      boom.start();
      let threw = false;
      try { boom.poll(); } catch { threw = true; }
      ok(!threw, "a throwing journalctl never throws out of poll()");
      eq(boom.position().cursor, before, "…and the position is unchanged");
    }

    // A corrupt state file resumes from now rather than replaying or refusing.
    {
      const { exec } = makeExec({ priority: [""], units: [""] });
      const c = createOsLog({ platform: "linux", exec, log: () => {}, emit: () => {}, readState: () => "{{{", writeState: () => {} });
      eq(c.start(), true, "a corrupt state file does not stop collection");
      eq(c.position().cursor, null, "…the cursor resets, so the next read is anchored at now");
    }
  }

  section("6. wiring: the agent builds it, ships it, protects it, and the console describes it");
  {
    const agent = readFileSync(join(ROOT, "agent/exsiem-agent.js"), "utf8");
    ok(/const \{ createOsLog \} = require\("\.\/exsiem-oslog"\);/.test(agent), "the agent requires the module");
    ok(/enableOsLog: getBool\("ENABLE_OS_LOG", "enableOsLog", true\)/.test(agent), "on by default, with an env and a config key");
    const remote = agent.slice(agent.indexOf("const REMOTE_CONFIG_KEYS = ["), agent.indexOf("const SECURITY_ENABLE_KEYS"));
    for (const k of ["enableOsLog", "osLogPriority", "osLogUnits", "osLogPollSecs", "osLogMaxEventsPerPoll", "osLogMaxEventsPerSec"]) {
      ok(new RegExp(`"${k}"`).test(remote), `remotely pushable: ${k}`);
    }
    ok(/function rebuildOsLog\(\)/.test(agent) && /rebuildOsLog\(\);/.test(agent), "a pushed unit or priority change rebuilds the collector");
    ok(/syncOsLog\(\);/.test(agent), "collection is armed at boot");
    ok(/"exsiem-oslog\.js",/.test(agent), "self-protection covers the module");
    ok(/capabilities\.push\("os-log"\)/.test(agent), "the agent advertises the capability where it is available");

    const { RUNTIME_JS } = await import("../server/agentInstaller");
    ok(RUNTIME_JS.includes("exsiem-oslog.js"), "the installers ship it — a required module they do not ship is an agent that will not start");

    const cap = AGENT_CAPABILITIES.find((c) => c.id === "oslog");
    ok(!!cap, "the capability catalog has an entry");
    ok(!cap?.os.includes("windows"), "…not offered on Windows");
    eq(cap?.configKey, "enableOsLog", "…keyed on the real toggle");

    const schema = readFileSync(join(ROOT, "shared/schema.ts"), "utf8");
    const update = schema.slice(schema.indexOf("export const updateAgentConfigSchema"), schema.indexOf("export const updateAgentConfigSchema") + 7000);
    for (const k of ["enableOsLog", "osLogPriority", "osLogUnits"]) {
      ok(new RegExp(`^\\s*${k}:`, "m").test(update), `the strict update schema accepts ${k}`);
    }

    const conf = readFileSync(join(ROOT, "docs/CONFIGURATION.md"), "utf8");
    ok(/ENABLE_OS_LOG/.test(conf) && /OS_LOG_UNITS/.test(conf), "the reference documents the settings");
    const readme = readFileSync(join(ROOT, "README.md"), "utf8");
    ok(/journald/i.test(readme), "README mentions journald collection");
    const ci = readFileSync(join(ROOT, ".github/workflows/ci.yml"), "utf8");
    ok(/npx tsx tests\/agent-oslog-collection\.test\.ts/.test(ci), "CI runs this gate");
  }

  section("7. the real unified log: does log(1) accept the command the collector builds?");
  if (onlyOn("darwin", "log show driven by the collector's own command, over the runner's own log")) {
    const run = (cmd: string): { ok: boolean; out: string; err: string } => {
      try {
        return { ok: true, out: execSync(cmd, { encoding: "utf8", timeout: 120_000, maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] }), err: "" };
      } catch (e) {
        const x = e as { stdout?: string; stderr?: string; message?: string };
        return { ok: false, out: String(x.stdout ?? ""), err: String(x.stderr || x.message || "") };
      }
    };
    ok(/\/log$/.test(run("command -v log 2>/dev/null || echo ''").out.trim()),
      "`command -v log`, the probe start() runs, finds the unified log tool");

    // The command ends in `2>/dev/null | tail -n N`, which turns a predicate
    // log(1) rejects into an empty, exit-0 answer — the collector cannot tell a
    // bad predicate from a quiet host. So ask log(1) itself, with the default
    // predicate exactly as buildMacCommand sends it (double quotes kept).
    const sinceMs = Date.now() - 120_000;
    const full = buildMacCommand({ sinceMs, predicate: DEFAULT_MAC_PREDICATE, maxEvents: 100 });
    const bare = full.replace(/\s*2>\/dev\/null\s*\|\s*tail -n \d+\s*$/, "");
    ok(bare !== full, "the pipe suffix was recognised and removed for the direct call");
    const direct = run(bare);
    ok(direct.ok, `log(1) accepts the default predicate as the collector sends it — ${direct.ok ? "exit 0" : (direct.err.trim().split("\n")[0] || "non-zero exit")}: ${bare.slice(0, 200)}`);

    // A predicate every host matches, so the end-to-end path is proven on
    // records that exist.
    const broad = 'eventType == "logEvent"';
    const wide = run(buildMacCommand({ sinceMs, predicate: broad, maxEvents: 100 }));
    const records = parseNdjson(wide.out, 100).map(normalizeMac).filter(Boolean);
    ok(records.length > 0, `the last two minutes of the runner's own log came back as NDJSON the collector reads (${records.length} record(s))`);
    if (records.length) {
      ok(records.every((r: any) => Number.isFinite(Date.parse(r.timestamp))),
        `…every record's timestamp parses (first: ${records[0].timestamp})`);
      ok(records.some((r: any) => typeof r.identifier === "string" && r.identifier.length > 0),
        `…and process names come off the image path (e.g. ${records.find((r: any) => r.identifier)?.identifier})`);
    }

    // The collector itself, with its real exec, against the real host.
    const emitted: any[] = [];
    const c = createOsLog({
      platform: "darwin", macPredicate: broad, maxEventsPerPoll: 100, execTimeoutMs: 120_000,
      log: () => {}, emit: (e: any) => emitted.push(e), readState: () => "", writeState: () => {},
    });
    eq(c.start(), true, "createOsLog on the real macOS reports the tool available");
    let threw: string | null = null;
    let shipped = -1;
    try { shipped = c.poll(); } catch (e) { threw = String((e as Error).message); }
    ok(threw === null, `poll() against the real log does not throw (${threw ?? "ok"})`);
    ok(shipped > 0 && emitted.length === shipped, `…and shipped what the last minute held (${shipped} event(s))`);
    ok(emitted.length > 0 && emitted.every((e) => e.source === "macos-unified-log"), "…each sourced as the unified log");
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  OS log collection: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
  console.log("\n✅ journald and the unified log reach the SIEM, from where they stopped");
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });

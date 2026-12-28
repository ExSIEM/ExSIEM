/**
 * Windows Event Log channels reach the SIEM, once each, from where they stopped.
 *
 * The agent read fourteen Security event ids and Sysmon 1/10. Everything else
 * Windows records — service failures in System, application faults, PowerShell
 * script blocks, Defender detections, scheduled-task creation, WinRM sessions —
 * was never collected, so it could not be searched, correlated or shown in an
 * investigation. agent/exsiem-winlog.js tails whole channels against a
 * persisted EventRecordID cursor.
 *
 * Proven here with no Windows, no network and no database (an injected exec
 * returns fixture XML):
 *   1. a channel spec is parsed and WHITELISTED — these strings are
 *      server-pushed and land in a shell command;
 *   2. the query carries the cursor, the channel's own predicate, the cap and
 *      oldest-first ordering;
 *   3. the XML parse produces normalized records and survives junk;
 *   4. the collector seeds at the newest record (a fresh agent does not replay
 *      history), ships each event once, advances and persists the cursor,
 *      resumes there after a restart, stops asking for a channel this host does
 *      not have, and never advances past an event the rate limit dropped;
 *   5. the defaults do not collect the Sysmon channel, which exsiem-proctree.js
 *      already carries — collecting both would ship every process start twice;
 *   6. the wiring: require, config keys, pushable keys, live rebuild,
 *      self-protect manifest, capability catalog, docs.
 *
 * Run:  npx tsx tests/agent-winlog-channels.test.ts
 */
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { AGENT_CAPABILITIES } from "../shared/agentCapabilities";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const requireCjs = createRequire(import.meta.url);
const winlog = requireCjs("../agent/exsiem-winlog.js");
const { createWinLog, parseChannelSpec, buildQuery, parseEvents, summarize, DEFAULT_CHANNELS } = winlog;

let passed = 0; let failed = 0; const failures: string[] = [];
function ok(cond: any, msg: string): void { if (cond) passed++; else { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); } }
function eq(actual: any, expected: any, msg: string): void {
  ok(actual === expected, `${msg} (got ${JSON.stringify(actual)}, expected ${JSON.stringify(expected)})`);
}
function section(name: string): void { console.log(`\n── ${name} ──`); }

// ── Fixture XML, the shape `wevtutil qe … /f:xml` emits ─────────────────────

function evt(recordId: number, eventId: number, level: number, extra = "", channel = "System") {
  return `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>` +
    `<Provider Name='Service Control Manager' Guid='{555908d1}'/><EventID>${eventId}</EventID><Version>0</Version>` +
    `<Level>${level}</Level><Task>0</Task><Opcode>0</Opcode><Keywords>0x80</Keywords>` +
    `<TimeCreated SystemTime='2026-09-18T04:00:0${recordId % 10}.000Z'/><EventRecordID>${recordId}</EventRecordID>` +
    `<Correlation/><Execution ProcessID='612' ThreadID='700'/><Channel>${channel}</Channel>` +
    `<Computer>WIN-01.corp.example</Computer><Security UserID='S-1-5-18'/></System>` +
    `<EventData><Data Name='param1'>ExSIEM Agent</Data><Data Name='param2'>stopped &amp; restarted</Data>${extra}</EventData></Event>`;
}

async function main() {
  section("1. channel specs are parsed and whitelisted (they are server-pushed and go into a shell command)");
  {
    eq(parseChannelSpec("System")?.name, "System", "a bare channel name parses");
    eq(parseChannelSpec("System")?.predicate, "", "…with no predicate");
    const withPred = parseChannelSpec("System|(Level=1 or Level=2)");
    eq(withPred?.name, "System", "a name|predicate spec splits on the bar");
    eq(withPred?.predicate, "(Level=1 or Level=2)", "…keeping the predicate");
    eq(parseChannelSpec("  Application  ")?.name, "Application", "surrounding whitespace is trimmed");
    eq(parseChannelSpec("Microsoft-Windows-PowerShell/Operational")?.name, "Microsoft-Windows-PowerShell/Operational", "a real operational channel name is accepted");
    eq(parseChannelSpec("Microsoft-Windows-Windows Defender/Operational")?.name, "Microsoft-Windows-Windows Defender/Operational", "…including one with a space");
    for (const bad of [
      'System" & calc.exe & "',                 // breaks out of the quoted name
      "System`whoami`",                          // backtick
      "System$(whoami)",                         // command substitution
      "System & del C:\\\\x",                    // shell operator
      "System|more",                             // a predicate that is not one
      "System>out.txt",                          // redirect
      "",                                        // empty
      "   ",                                     // whitespace only
      "-leading-dash",                           // must start alphanumeric
      "A".repeat(200),                           // over the length cap
    ]) {
      ok(parseChannelSpec(bad) === null, `refuses an unusable channel name: ${JSON.stringify(bad.slice(0, 30))}`);
    }
    ok(parseChannelSpec('System|Level=1 and Computer="x"') === null, "refuses a predicate containing a double quote");
    ok(parseChannelSpec("System|$(id)") === null, "refuses a predicate containing command substitution");
    ok(parseChannelSpec(null) === null, "refuses a non-string");
    ok(parseChannelSpec(`System|${"(Level=1 or ".repeat(40)}`) === null, "refuses an over-long predicate");
  }

  section("2. the query carries the cursor, the predicate, the cap and oldest-first ordering");
  {
    const spec = parseChannelSpec("System|(Level=1 or Level=2 or Level=3)")!;
    const q = buildQuery(spec, 42, 400);
    ok(/wevtutil qe "System"/.test(q), "the channel name is quoted");
    ok(/EventRecordID>42/.test(q), "the cursor becomes an EventRecordID predicate — exact, so no overlap and no gap");
    ok(/EventRecordID>42 and \(Level=1 or Level=2 or Level=3\)/.test(q), "…ANDed with the channel's own predicate");
    ok(/\/rd:false/.test(q), "oldest first, so the last record parsed is the new cursor even when the cap truncates");
    ok(/\/c:400/.test(q), "the per-poll cap is applied in the query, not after the fact");
    ok(/\/f:xml/.test(q), "XML, so the fields survive rather than being flattened to text");
    const first = buildQuery(parseChannelSpec("Application")!, 0, 10);
    ok(!/EventRecordID/.test(first), "no cursor yet → no cursor predicate");
    ok(/\/q:"\*"/.test(first) || !/\/q:"\*\[/.test(first), "…and no empty predicate brackets");
  }

  section("3. the XML parse produces normalized records and survives junk");
  {
    const recs = parseEvents(evt(7, 7036, 2) + evt(9, 7040, 3) + evt(8, 1074, 4), "System");
    eq(recs.length, 3, "every event block is parsed");
    ok(recs[0].recordId === 7 && recs[1].recordId === 8 && recs[2].recordId === 9, "…and returned oldest first whatever order the tool emitted");
    const r = recs[0];
    eq(r.eventId, 7036, "event id");
    eq(r.level, 2, "level number");
    eq(r.levelLabel, "Error", "…and its label");
    eq(r.provider, "Service Control Manager", "provider name comes off the attribute");
    eq(r.channel, "System", "channel");
    eq(r.computer, "WIN-01.corp.example", "computer");
    eq(r.timeCreated, "2026-09-18T04:00:07.000Z", "event time comes off TimeCreated/@SystemTime");
    eq(r.processId, 612, "execution process id");
    eq(r.userId, "S-1-5-18", "the security SID");
    eq(r.data.param1, "ExSIEM Agent", "named EventData fields are kept by name");
    eq(r.data.param2, "stopped & restarted", "…with XML entities decoded");
    eq(parseEvents("", "System").length, 0, "empty output → no records");
    eq(parseEvents("not xml at all", "System").length, 0, "junk → no records, no throw");
    eq(parseEvents(evt(1, 1, 2) + "<Event><System><EventID>5</EventID>", "System").length, 1, "a truncated trailing block is ignored, the complete one is kept");
    eq(parseEvents(null, "System").length, 0, "a null batch → no records");
    const many = parseEvents(evt(1, 1, 4, Array.from({ length: 60 }, (_, i) => `<Data Name='f${i}'>v${i}</Data>`).join("")), "System");
    ok(Object.keys(many[0].data).length <= 40, `the field count is capped (${Object.keys(many[0].data).length})`);
    const summary = summarize(recs[0]);
    ok(/System/.test(summary) && /7036/.test(summary) && /Service Control Manager/.test(summary) && /param1=ExSIEM Agent/.test(summary),
      `the summary names the channel, id, provider and fields: ${summary}`);
  }

  section("4. the collector: seed, ship once, persist, resume, skip absent channels, respect the ceiling");
  {
    // An injected exec that answers a seed query, a cursor query, and `gl`.
    function makeExec(script: { newest?: number; batches?: Record<string, string[]>; absent?: string[]; throwOn?: RegExp }) {
      const calls: string[] = [];
      const pos: Record<string, number> = {};
      const exec = (cmd: string) => {
        calls.push(cmd);
        if (script.throwOn?.test(cmd)) throw new Error("wevtutil exploded");
        const nameMatch = cmd.match(/wevtutil (?:qe|gl) "([^"]+)"/);
        const name = nameMatch ? nameMatch[1] : "";
        if (script.absent?.includes(name)) return "";           // no events, and `gl` says nothing
        if (/wevtutil gl/.test(cmd)) return `name: ${name}\n  enabled: true\n`;
        if (/\/rd:true \/f:xml/.test(cmd)) return evt(script.newest ?? 100, 1, 4, "", name);   // seed: newest record
        const queue = script.batches?.[name] ?? [];
        const i = pos[name] ?? 0;
        pos[name] = i + 1;
        return queue[i] ?? "";
      };
      return { exec, calls };
    }
    function makeState() {
      let text = "";
      return { read: () => text, write: (t: string) => { text = t; }, current: () => text };
    }

    // Non-Windows: nothing runs at all.
    {
      const { exec, calls } = makeExec({});
      const wl = createWinLog({ platform: "linux", exec, emit: () => {}, log: () => {}, readState: () => "", writeState: () => {} });
      eq(wl.start(), false, "start() on a non-Windows host returns false");
      eq(wl.poll(), 0, "…and a poll does nothing");
      eq(calls.length, 0, "…and no command is run");
    }

    // Seed → ship → persist → resume.
    {
      const state = makeState();
      const emitted: any[] = [];
      const { exec, calls } = makeExec({
        newest: 500,
        batches: { System: [evt(501, 7036, 2) + evt(502, 7000, 1)] },
      });
      const wl = createWinLog({
        platform: "win32", channels: ["System"], exec, log: () => {},
        emit: (e: any) => emitted.push(e), readState: state.read, writeState: state.write,
      });
      eq(wl.start(), true, "start() on Windows returns true");
      eq(wl.poll(), 0, "the first poll SEEDS and ships nothing — a fresh agent does not replay the channel's history");
      eq(wl.cursors().System, 500, "…the cursor is the channel's newest record");
      ok(/"System": *500/.test(state.current()) || JSON.parse(state.current()).System === 500, "…and it is persisted immediately");
      ok(calls.some((c) => /\/rd:true/.test(c)), "…via a newest-first single-record query");

      eq(wl.poll(), 2, "the next poll ships what arrived after the cursor");
      eq(emitted.length, 2, "…one event each");
      eq(emitted[0].metadata.record_id, 501, "…oldest first");
      eq(emitted[0].metadata.channel, "System", "…tagged with the channel");
      eq(emitted[0].metadata.event_id, 7036, "…and the event id");
      eq(emitted[0].source, "windows-eventlog", "…with a source the pipeline and parsers can key on");
      eq(emitted[0].level, "error", "Windows Level 2 → error");
      eq(emitted[1].level, "critical", "Windows Level 1 → critical");
      eq(emitted[0].metadata.event_data.param1, "ExSIEM Agent", "…carrying the named fields");
      eq(wl.cursors().System, 502, "the cursor advances to the last shipped record");

      eq(wl.poll(), 0, "a poll with nothing new ships nothing");
      eq(emitted.length, 2, "…and emits nothing — no event is shipped twice");

      // Restart against the SAME state file.
      const emitted2: any[] = [];
      const exec2 = makeExec({ newest: 999, batches: { System: [evt(503, 7040, 3)] } });
      const wl2 = createWinLog({
        platform: "win32", channels: ["System"], exec: exec2.exec, log: () => {},
        emit: (e: any) => emitted2.push(e), readState: state.read, writeState: state.write,
      });
      wl2.start();
      eq(wl2.cursors().System, 502, "a restart resumes from the persisted cursor…");
      eq(wl2.poll(), 1, "…and ships only what arrived while it was down");
      eq(emitted2[0].metadata.record_id, 503, "…that event, not the channel from scratch");
      ok(!exec2.calls.some((c) => /\/rd:true/.test(c)), "…without re-seeding (which would have skipped everything up to 999)");
    }

    // A channel this edition does not have is asked about once, then left alone.
    {
      const { exec, calls } = makeExec({ absent: ["Microsoft-Windows-Windows Defender/Operational"] });
      const wl = createWinLog({
        platform: "win32", channels: ["Microsoft-Windows-Windows Defender/Operational"], exec,
        log: () => {}, emit: () => {}, readState: () => "", writeState: () => {},
      });
      wl.start();
      wl.poll();
      const after = calls.length;
      ok(after > 0, "the absent channel is tried once");
      eq(wl.missingChannels().length, 1, "…and recorded as absent");
      wl.poll(); wl.poll();
      eq(calls.length, after, "…and never queried again — no per-poll error spam for a channel that does not exist here");
    }

    // The rate ceiling drops rather than floods, and the cursor does not jump the gap.
    {
      const emitted: any[] = [];
      const { exec } = makeExec({ newest: 10, batches: { System: [evt(11, 1, 4) + evt(12, 1, 4) + evt(13, 1, 4), evt(12, 1, 4) + evt(13, 1, 4)] } });
      const wl = createWinLog({
        platform: "win32", channels: ["System"], maxEventsPerSec: 1, exec, log: () => {},
        emit: (e: any) => emitted.push(e), readState: () => "", writeState: () => {},
        now: () => 1_000_000,   // frozen clock: the 1/s ceiling cannot refill
      });
      wl.start(); wl.poll();          // seed
      eq(wl.poll(), 1, "with a 1/s ceiling only one event ships");
      eq(wl.cursors().System, 11, "…and the cursor stops at the last event actually SHIPPED, not the last one read");
      ok(wl.droppedCount() >= 1, "…with the loss counted rather than silent");
    }

    // A busy channel keeps up. The ceiling is an average over wall time, so a
    // poll every 15 s may ship 15 s worth — it shipped one second's worth, 50 per
    // poll, and a Security log with more than 3.3 events a second (the Windows
    // CI runner's 4688s) fell further behind on every poll.
    {
      const emitted: any[] = [];
      const many = (from: number, n: number) => Array.from({ length: n }, (_, i) => evt(from + i, 1, 4)).join("");
      const { exec } = makeExec({ newest: 100, batches: { Security: [many(101, 300), many(401, 300)] } });
      const clock = { t: 5_000_000 };
      const wl = createWinLog({
        platform: "win32", channels: ["Security"], maxEventsPerSec: 50, exec, log: () => {},
        emit: (e: any) => emitted.push(e), readState: () => "", writeState: () => {}, now: () => clock.t,
      });
      wl.start(); wl.poll();          // seed
      clock.t += 15_000;
      eq(wl.poll(), 300, "a 15-second poll ships 15 seconds' worth at 50/s (300), not one second's (50)");
      clock.t += 1_000;
      const second = wl.poll();
      ok(300 + second <= 50 * 16 + 50, `…while the average stays at the ceiling: ${300 + second} in 16 s, never more than 50/s plus the opening second`);
      ok(second < 300, `…and the bucket does not refill to a whole poll in one second (${second})`);
    }

    // A corrupt cursor file re-seeds instead of refusing to collect or replaying.
    {
      const emitted: any[] = [];
      const { exec } = makeExec({ newest: 77, batches: { System: [evt(78, 1, 4)] } });
      const wl = createWinLog({
        platform: "win32", channels: ["System"], exec, log: () => {},
        emit: (e: any) => emitted.push(e), readState: () => "{not json", writeState: () => {},
      });
      eq(wl.start(), true, "a corrupt cursor file does not stop collection");
      eq(wl.poll(), 0, "…the channel re-seeds");
      eq(wl.cursors().System, 77, "…at its newest record, so nothing is replayed");
    }

    // A throwing wevtutil leaves the cursor alone and never escapes the poll.
    {
      const state = makeState();
      const { exec } = makeExec({ newest: 5, batches: { System: [evt(6, 1, 4)] } });
      const wl = createWinLog({
        platform: "win32", channels: ["System"], exec, log: () => {},
        emit: () => {}, readState: state.read, writeState: state.write,
      });
      wl.start(); wl.poll(); wl.poll();
      const before = wl.cursors().System;
      const boom = createWinLog({
        platform: "win32", channels: ["System"], log: () => {}, emit: () => {},
        exec: () => { throw new Error("wevtutil exploded"); },
        readState: state.read, writeState: state.write,
      });
      boom.start();
      let threw = false;
      try { boom.poll(); } catch { threw = true; }
      ok(!threw, "a throwing wevtutil never throws out of poll()");
      eq(boom.cursors().System, before, "…and leaves the cursor where it was, so the batch is retried");
    }
  }

  section("5. the defaults are the channels an analyst asks for, without double-shipping Sysmon");
  {
    const names = DEFAULT_CHANNELS.map((c: string) => parseChannelSpec(c)!.name);
    for (const want of ["System", "Application", "Microsoft-Windows-PowerShell/Operational",
      "Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-TaskScheduler/Operational",
      "Microsoft-Windows-WinRM/Operational"]) {
      ok(names.includes(want), `collected by default: ${want}`);
    }
    ok(!names.some((n: string) => /Sysmon/i.test(n)),
      "the Sysmon channel is NOT a default — exsiem-proctree.js already carries Sysmon 1 and 10 with lineage, and collecting both ships every process start twice");
    ok(!names.includes("Security"),
      "the Security channel is NOT a default — the identity, credguard and proctree collectors read it for specific ids with their own correlation");
    const sysSpec = DEFAULT_CHANNELS.find((c: string) => c.startsWith("System|"));
    ok(!!sysSpec && /Level=1 or Level=2 or Level=3/.test(sysSpec), "System is collected at Warning and worse, so the volume is bounded");
    ok(DEFAULT_CHANNELS.some((c: string) => c.startsWith("Application|") && /Level=/.test(c)), "…and Application the same way");
  }

  section("5b. two specs on one channel keep two cursors");
  {
    // Specs are de-duplicated by name|predicate, so "System|(Level=1 or Level=2)"
    // and "System|EventID=7045" are both legitimate — but the cursor map was
    // keyed by channel NAME alone, so the first spec's poll advanced the shared
    // cursor past everything the second spec's predicate selects, and the
    // second silently lost its events every poll.
    const state = { text: "" };
    const emitted: any[] = [];
    const cmds: string[] = [];
    // Level events (7000/7036 at Level 1-2) sit at records 501-502; the 7045
    // (service installed, Level 4) at 503. Newest is 510 for the seed.
    const exec = (cmd: string) => {
      cmds.push(cmd);
      if (/\/rd:true \/f:xml/.test(cmd)) return evt(510, 1, 4, "", "System");
      const after = parseInt(cmd.match(/EventRecordID>(\d+)/)?.[1] ?? "0", 10);
      if (/Level=1 or Level=2/.test(cmd)) {
        return [evt(511, 7036, 2), evt(512, 7000, 1)].filter((_, i) => 511 + i > after).join("");
      }
      if (/EventID=7045/.test(cmd)) {
        return [evt(513, 7045, 4, "<Data Name='ServiceName'>evil</Data>")].filter(() => 513 > after).join("");
      }
      return "";
    };
    const wl = createWinLog({
      platform: "win32", channels: ["System|(Level=1 or Level=2)", "System|EventID=7045"], exec, log: () => {},
      emit: (e: any) => emitted.push(e), readState: () => state.text, writeState: (t: string) => { state.text = t; },
    });
    wl.start();
    eq(wl.channels().length, 2, "both specs are kept — they are different queries on the same channel");
    eq(wl.poll(), 0, "the first poll seeds each spec");
    const cursors = wl.cursors();
    ok(cursors["System|(Level=1 or Level=2)"] === 510 && cursors["System|EventID=7045"] === 510,
      `each spec has its OWN cursor, keyed by the spec (${JSON.stringify(cursors)})`);
    eq(wl.poll(), 3, "the next poll ships the two Level events AND the 7045 — the second spec no longer loses to the first's cursor");
    const ids = emitted.map((e) => e.metadata.event_id).sort();
    eq(JSON.stringify(ids), JSON.stringify([7000, 7036, 7045]), "…all three event ids arrive");
    const after = wl.cursors();
    ok(after["System|(Level=1 or Level=2)"] === 512 && after["System|EventID=7045"] === 513, "…and each cursor advanced to ITS last shipped record");
    eq(wl.poll(), 0, "nothing is shipped twice");
    ok(!("System" in after), "no bare-name cursor is written for a predicate spec");

    // A cursor file from before the fix (keyed by name) migrates: the predicate
    // spec continues from the shared cursor rather than re-seeding at the newest
    // record, so nothing that arrived while the agent was down is skipped.
    const old = { text: JSON.stringify({ System: 511 }) };
    const em2: any[] = [];
    const wl2 = createWinLog({
      platform: "win32", channels: ["System|EventID=7045"], exec, log: () => {},
      emit: (e: any) => em2.push(e), readState: () => old.text, writeState: (t: string) => { old.text = t; },
    });
    wl2.start();
    eq(wl2.cursors()["System|EventID=7045"], 511, "a name-keyed cursor from the old file seeds the spec's own cursor");
    eq(wl2.poll(), 1, "…and the poll ships what arrived after it instead of re-seeding at the newest record");
    ok(!cmds.slice(-2).some((c) => /\/rd:true/.test(c)), "…without a seed query");
  }

  section("6. wiring: the agent builds it, pushes reach it, self-protect covers it, the console describes it");
  {
    const agent = readFileSync(join(ROOT, "agent/exsiem-agent.js"), "utf8");
    ok(/const \{ createWinLog \} = require\("\.\/exsiem-winlog"\);/.test(agent), "the agent requires the module");
    ok(/enableWinEventLog: getBool\("ENABLE_WIN_EVENTLOG", "enableWinEventLog", true\)/.test(agent), "it is on by default, with an env and a config key");
    for (const key of ["winlogChannels", "winlogPollSecs", "winlogMaxEventsPerPoll", "winlogMaxEventsPerSec"]) {
      ok(new RegExp(`${key}: `).test(agent), `${key} is a config key`);
      const remoteKeys = agent.slice(agent.indexOf("const REMOTE_CONFIG_KEYS = ["), agent.indexOf("const SECURITY_ENABLE_KEYS"));
      ok(new RegExp(`"${key}"`).test(remoteKeys), `…and is remotely pushable: ${key}`);
    }
    ok(/function rebuildWinLog\(\)/.test(agent) && /rebuildWinLog\(\);/.test(agent),
      "a pushed channel-list change rebuilds the collector — the list is resolved at construction, so re-syncing alone would keep reading the old one");
    ok(/syncWinLog\(\);/.test(agent), "collection is armed at boot");
    ok(/"exsiem-winlog\.js",/.test(agent), "the module is covered by self-protection's runtime file list");

    // The class of bug this closes, not just today's instance: a module the
    // agent requires but the installers do not ship is an agent that crashes on
    // its first line at every install.
    const { RUNTIME_JS } = await import("../server/agentInstaller");
    const required = [...new Set(Array.from(agent.matchAll(/require\("\.\/(exsiem-[a-z-]+)"\)/g)).map((m) => `${m[1]}.js`))];
    ok(required.includes("exsiem-winlog.js"), "the agent requires exsiem-winlog.js");
    const notShipped = required.filter((f) => !RUNTIME_JS.includes(f));
    ok(notShipped.length === 0, `every module the agent requires is in the installer's shipping list${notShipped.length ? ` — missing: ${notShipped.join(", ")}` : ""}`);
    const protectedList = agent.slice(agent.indexOf("SELFPROTECT_RUNTIME_FILES"), agent.indexOf("const selfProtect"));
    const unprotected = required.filter((f) => !protectedList.includes(`"${f}"`));
    ok(unprotected.length === 0, `every module the agent requires is covered by self-protection${unprotected.length ? ` — missing: ${unprotected.join(", ")}` : ""}`);
    ok(/capabilities\.push\("windows-eventlog"\)/.test(agent), "the agent advertises the capability when it is on");

    const cap = AGENT_CAPABILITIES.find((c) => c.id === "winlog");
    ok(!!cap, "the capability catalog has an entry");
    ok(cap?.os.length === 1 && cap.os[0] === "windows", "…marked Windows-only");
    eq(cap?.configKey, "enableWinEventLog", "…keyed on the real toggle");
    eq(cap?.defaultOn, true, "…and on by default");
    ok(/interface AgentConfig[\s\S]*enableWinEventLog\?: boolean;/.test(readFileSync(join(ROOT, "client/src/pages/agents.tsx"), "utf8")),
      "the Configure dialog's config contract carries the toggle");
    // The server-side schema is .strict(): a key it does not list is REFUSED, so
    // every pushable key has to be here or the console cannot set it.
    const schema = readFileSync(join(ROOT, "shared/schema.ts"), "utf8");
    const update = schema.slice(schema.indexOf("export const updateAgentConfigSchema"), schema.indexOf("export const updateAgentConfigSchema") + 6000);
    for (const key of ["enableWinEventLog", "winlogChannels", "winlogPollSecs", "winlogMaxEventsPerPoll", "winlogMaxEventsPerSec"]) {
      ok(new RegExp(`^\\s*${key}:`, "m").test(update), `the strict update schema accepts ${key}`);
    }
    ok(/winlogChannels: z\.array\(z\.string\(\)\.max\(\d+\)\)\.max\(\d+\)/.test(update), "…with the channel list bounded in length and count");

    const readme = readFileSync(join(ROOT, "README.md"), "utf8");
    ok(/Windows Event Log channels/i.test(readme), "README describes channel collection");
    const conf = readFileSync(join(ROOT, "docs/CONFIGURATION.md"), "utf8");
    ok(/WINLOG_CHANNELS/.test(conf) && /ENABLE_WIN_EVENTLOG/.test(conf), "the reference documents the settings");
    const ci = readFileSync(join(ROOT, ".github/workflows/ci.yml"), "utf8");
    ok(/npx tsx tests\/agent-winlog-channels\.test\.ts/.test(ci), "CI runs this gate");
  }

  section("7. PowerShell script blocks (4104): parsed, reassembled in one poll, or shipped part-by-part; text capped");
  {
    const { scriptBlockOf, reassembleScriptBlocks, SCRIPT_BLOCK_TEXT_CHARS } = winlog;

    // A 4104 record on the PowerShell operational channel, as wevtutil /f:xml
    // renders it: the script text and its part numbers are named EventData.
    function ps4104(recordId: number, o: { id: string; num: number; total: number; text: string; path?: string; level?: number }): string {
      const data =
        `<Data Name='MessageNumber'>${o.num}</Data><Data Name='MessageTotal'>${o.total}</Data>` +
        `<Data Name='ScriptBlockText'>${o.text.replace(/&/g, "&amp;").replace(/</g, "&lt;")}</Data>` +
        `<Data Name='ScriptBlockId'>${o.id}</Data>` +
        (o.path ? `<Data Name='Path'>${o.path}</Data>` : "<Data Name='Path'></Data>");
      return `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>` +
        `<Provider Name='Microsoft-Windows-PowerShell' Guid='{a0c1853b}'/><EventID>4104</EventID><Version>1</Version>` +
        `<Level>${o.level ?? 5}</Level><Task>2</Task><Opcode>15</Opcode><Keywords>0x0</Keywords>` +
        `<TimeCreated SystemTime='2026-09-18T05:00:0${recordId % 10}.000Z'/><EventRecordID>${recordId}</EventRecordID>` +
        `<Correlation/><Execution ProcessID='4444' ThreadID='9'/><Channel>Microsoft-Windows-PowerShell/Operational</Channel>` +
        `<Computer>WIN-01.corp.example</Computer><Security UserID='S-1-5-21-7'/></System>` +
        `<EventData>${data}</EventData></Event>`;
    }
    const CH = "Microsoft-Windows-PowerShell/Operational";

    // ── the discriminator ──
    {
      const [rec] = parseEvents(ps4104(10, { id: "AAA", num: 1, total: 1, text: "whoami" }), CH);
      const sb = scriptBlockOf(rec);
      ok(sb && sb.id === "AAA" && sb.part === 1 && sb.parts === 1 && sb.text === "whoami", "a 4104 record yields id, part, parts and text");
      const [notPs] = parseEvents(evt(11, 4103, 4, "", CH), CH);
      ok(scriptBlockOf(notPs) === null, "a non-4104 event on the same channel is not a script block (4103 rides the normal path)");
      const [wrong] = parseEvents(ps4104(12, { id: "B", num: 1, total: 1, text: "x" }).replace("Microsoft-Windows-PowerShell/Operational", "System"), "System");
      ok(scriptBlockOf(wrong) === null, "a 4104 id on another channel is not treated as a script block");
    }

    // ── reassembly plan ──
    {
      const recs = parseEvents(
        ps4104(21, { id: "G1", num: 2, total: 3, text: "-middle-" }) +
        ps4104(20, { id: "G1", num: 1, total: 3, text: "start-" }) +
        ps4104(22, { id: "G1", num: 3, total: 3, text: "-end" }), CH);
      const plan = reassembleScriptBlocks(recs);
      ok(plan.get(20)?.merged && plan.get(21)?.skip && plan.get(22)?.skip, "a complete group merges at its FIRST record; the later parts are skipped");
      ok(scriptBlockOf(plan.get(20)!.merged).text === "start--middle--end", "…with the parts concatenated in MessageNumber order");
      const partial = parseEvents(ps4104(30, { id: "G2", num: 1, total: 2, text: "half" }), CH);
      ok(reassembleScriptBlocks(partial).size === 0, "a group missing a part is not planned — each part ships on its own");
    }

    // ── end to end: three parts in one poll → ONE event ──
    {
      const emitted: any[] = [];
      const script = ps4104(101, { id: "SB", num: 1, total: 3, text: "$a=1;" }) +
        ps4104(102, { id: "SB", num: 2, total: 3, text: "IEX(...);" }) +
        ps4104(103, { id: "SB", num: 3, total: 3, text: "Invoke-Mimikatz" });
      const exec = (cmd: string) => {
        if (/\/rd:true \/f:xml/.test(cmd)) return ps4104(100, { id: "seed", num: 1, total: 1, text: "seed" });
        return /EventRecordID>100\b/.test(cmd) ? script : "";
      };
      const wl = createWinLog({ platform: "win32", channels: [CH], exec, log: () => {}, emit: (e: any) => emitted.push(e), readState: () => "", writeState: () => {} });
      wl.start();
      eq(wl.poll(), 0, "the first poll seeds");
      eq(wl.poll(), 1, "the three parts ship as ONE reassembled event");
      const e = emitted[0];
      eq(e.source, "windows-eventlog", "…on the windows-eventlog source");
      eq(e.metadata.script_block.reassembled, true, "…tagged reassembled");
      eq(e.metadata.script_block.text, "$a=1;IEX(...);Invoke-Mimikatz", "…with the full text in order");
      eq(JSON.stringify(e.metadata.script_block.record_ids), JSON.stringify([101, 102, 103]), "…carrying every part's record id");
      ok(/reassembled from 3 parts/.test(e.message) && /Invoke-Mimikatz/.test(e.message), "…and the message says so and carries the text");
      eq(wl.cursors()[CH], 103, "the cursor advances past all three parts");
      eq(wl.poll(), 0, "nothing is shipped twice");
    }

    // ── a block that straddles a poll ships its parts singly ──
    {
      const emitted: any[] = [];
      let batch = 0;
      const exec = (cmd: string) => {
        if (/\/rd:true \/f:xml/.test(cmd)) return ps4104(200, { id: "seed", num: 1, total: 1, text: "s" });
        if (!/EventRecordID>/.test(cmd)) return "";
        batch++;
        if (batch === 1) return ps4104(201, { id: "SP", num: 1, total: 2, text: "part-one" });
        if (batch === 2) return ps4104(202, { id: "SP", num: 2, total: 2, text: "part-two" });
        return "";
      };
      const wl = createWinLog({ platform: "win32", channels: [CH], exec, log: () => {}, emit: (e: any) => emitted.push(e), readState: () => "", writeState: () => {} });
      wl.start(); wl.poll();
      eq(wl.poll(), 1, "poll A ships part 1 on its own (its sibling has not arrived)");
      eq(wl.poll(), 1, "poll B ships part 2 on its own");
      ok(/part 1\/2/.test(emitted[0].message) && emitted[0].metadata.script_block.reassembled === false, "each part carries its position and is not marked reassembled");
      ok(/part 2\/2/.test(emitted[1].message) && emitted[1].metadata.script_block.id === "SP", "…and both carry the shared ScriptBlockId so an analyst can join them");
    }

    // ── an oversized block: text capped, message bounded, truncation flagged ──
    {
      const emitted: any[] = [];
      const huge = "A".repeat(SCRIPT_BLOCK_TEXT_CHARS + 5000);
      const exec = (cmd: string) => {
        if (/\/rd:true \/f:xml/.test(cmd)) return ps4104(300, { id: "seed", num: 1, total: 1, text: "s" });
        return /EventRecordID>300\b/.test(cmd) ? ps4104(301, { id: "BIG", num: 1, total: 1, text: huge }) : "";
      };
      const wl = createWinLog({ platform: "win32", channels: [CH], exec, log: () => {}, emit: (e: any) => emitted.push(e), readState: () => "", writeState: () => {} });
      wl.start(); wl.poll(); wl.poll();
      const sbm = emitted[0].metadata.script_block;
      eq(sbm.text.length, SCRIPT_BLOCK_TEXT_CHARS, `the shipped text is capped at ${SCRIPT_BLOCK_TEXT_CHARS} chars`);
      eq(sbm.truncated, true, "…and the record says it was truncated");
      ok(emitted[0].message.length <= 4096, `the message stays under the 4 KB a server rule regex reads (${emitted[0].message.length})`);
    }

    // ── a script block from a file names the file, not "in-memory" ──
    {
      const emitted: any[] = [];
      const exec = (cmd: string) => {
        if (/\/rd:true \/f:xml/.test(cmd)) return ps4104(400, { id: "seed", num: 1, total: 1, text: "s" });
        return /EventRecordID>400\b/.test(cmd) ? ps4104(401, { id: "F", num: 1, total: 1, text: "Get-Content", path: "C:\\ops\\deploy.ps1" }) : "";
      };
      const wl = createWinLog({ platform: "win32", channels: [CH], exec, log: () => {}, emit: (e: any) => emitted.push(e), readState: () => "", writeState: () => {} });
      wl.start(); wl.poll(); wl.poll();
      ok(/from C:\\ops\\deploy\.ps1/.test(emitted[0].message) && !/in-memory/.test(emitted[0].message), "a block backed by a file names the path, not in-memory");
      eq(emitted[0].metadata.script_block.path, "C:\\ops\\deploy.ps1", "…and the path is in metadata");
    }
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Windows event channels: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
  console.log("\n✅ whole channels, once each, from where they stopped");
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });

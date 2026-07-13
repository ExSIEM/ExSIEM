/**
 * Agent Loaded-Kernel-Module / Driver Change-Monitor Tests
 * (MITRE T1547.006 Boot or Logon Autostart Execution: Kernel Modules and
 * Extensions; T1014 Rootkit; T1068 Exploitation for Privilege Escalation).
 *
 * Exercises agent/exsiem-kmod.js with a fully injected fs/exec/clock collaborator —
 * no live OS needed:
 *  - pure parsers: parseProcModules (name/size/used_by/state, "-" -> null usedBy,
 *    malformed lines skipped), parseModuleTaint (E/O/P -> unsigned/out-of-tree,
 *    empty -> untainted), parseDriverqueryCsv (header-located columns, Kernel /
 *    File System driver types kept, user-mode dropped, state/path carried),
 *    parseKextstat (Index/Name/Size hex, header row skipped), parseCsvLine,
 *    makeRecord (stable id = name, tri-state signed/tainted), techniqueFamily
 *  - diffModules loaded/unloaded keyed on the module name, null-safe
 *  - baseline-then-diff lifecycle: first poll seeds silently (no events, a summary
 *    log), later polls emit loaded(warning|error) / unloaded(info) — per platform
 *    (Linux /proc/modules + /sys/module/<name>/taint; Windows driverquery; macOS
 *    kextstat)
 *  - an unsigned / out-of-tree / tainted NEW load escalates to level error and
 *    carries the rootkit (T1014) / priv-esc (T1068) techniques in metadata
 *  - each emitted event carries source/category 'kernel'/'kernel' + MITRE
 *    T1547.006 + mitre{} + changeType + correct level
 *  - the emit path is rate-limited with a drop-count summary
 *  - this module does NOT feed pre-detection (no evalProcess dependency)
 *  - garbage / throwing fs+exec never propagate out of poll()/enumerate()
 *
 * Same standalone style as tests/agent-fwmon.test.ts / agent-usbmon.test.ts.
 */

import { createRequire } from "module";

const requireCjs = createRequire(import.meta.url);
const {
  createKmod,
  TECHNIQUES,
  DEFAULT_TECHNIQUE_ID,
  ROOTKIT_TECHNIQUE_ID,
  parseProcModules,
  parseModuleTaint,
  parseDriverqueryCsv,
  parseKextstat,
  parseCsvLine,
  diffModules,
  techniqueFamily,
  makeRecord,
} = requireCjs("../agent/exsiem-kmod.js");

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
  exec?: Record<string, string>;   // command-substring -> output
  maxEventsPerSec?: number;
  startAt?: number;
}
interface Harness {
  p: any;
  events: any[];
  logs: string[];
  clock: { t: number };
  files: Record<string, string>;
  execMap: Record<string, string>;
}
function makeKmod(sys: Sys = {}): Harness {
  const events: any[] = [];
  const logs: string[] = [];
  const clock = { t: sys.startAt ?? 1_800_000_000_000 };
  const files = sys.files || {};
  const execMap = sys.exec || {};
  const p = createKmod({
    platform: sys.platform || "linux",
    now: () => clock.t,
    maxEventsPerSec: sys.maxEventsPerSec,
    log: (m: string) => logs.push(m),
    emit: (ev: any) => events.push(ev),
    exec: (cmd: string) => {
      for (const key of Object.keys(execMap)) if (cmd.includes(key)) return execMap[key];
      return "";
    },
    readFileSync: (path: string) => {
      if (Object.prototype.hasOwnProperty.call(files, path)) return files[path];
      throw new Error("ENOENT " + path);
    },
    existsSync: (path: string) =>
      Object.prototype.hasOwnProperty.call(files, path),
  });
  return { p, events, logs, clock, files, execMap };
}

const changes = (h: Harness) => h.events.filter((e) => e.metadata && e.metadata.changeType);
const byType = (h: Harness, t: string) => changes(h).filter((e) => e.metadata.changeType === t);
const dropSummaries = (h: Harness) => h.events.filter((e) => e.metadata && e.metadata.droppedCount != null);

// A canonical /proc/modules body with a variable set of modules.
function procModules(names: string[]): string {
  const lines: string[] = [];
  let addr = 0;
  for (const n of names) {
    addr += 0x1000;
    lines.push(`${n} 249856 1 - Live 0x${addr.toString(16).padStart(16, "0")}`);
  }
  return lines.join("\n") + "\n";
}

// ── Pure parser: parseProcModules ─────────────────────────────────────────────
section("Pure parser: parseProcModules");
{
  const text = [
    "nf_tables 249856 1 nft_chain_nat,nf_nat Live 0x0000000000000000",
    "xt_conntrack 16384 2 - Live 0xffffffffc0abc000",
    "e1000 147456 0 - Live 0xffffffffc0000000",
    "",              // blank skipped
    "garbage",       // single field -> still a name with null size (>=2? no) => skipped
    "solo",          // 1 field -> skipped (needs >=2)
  ].join("\n");
  const rows = parseProcModules(text);
  assertEq(rows.length, 3, "procmodules: 3 well-formed rows kept (blank + 1-field lines skipped)");
  const nft = rows.find((r: any) => r.name === "nf_tables");
  assertEq(nft.size, 249856, "procmodules: size parsed as int");
  assertEq(nft.usedBy, "nft_chain_nat,nf_nat", "procmodules: used_by list captured");
  assertEq(nft.state, "Live", "procmodules: state Live parsed");
  const xt = rows.find((r: any) => r.name === "xt_conntrack");
  assertEq(xt.usedBy, null, "procmodules: '-' used_by normalized to null");
  assertEq(xt.state, "Live", "procmodules: state parsed with '-' usedBy");
  const e1000 = rows.find((r: any) => r.name === "e1000");
  assertEq(e1000.usedBy, null, "procmodules: unused module usedBy null");
  assertEq(parseProcModules("").length, 0, "procmodules: empty -> []");
  assertEq(parseProcModules(null as any).length, 0, "procmodules: null -> [] (no throw)");
  // A 2-field line (name + size only) is still valid.
  const twoCol = parseProcModules("mymod 8192");
  assertEq(twoCol.length, 1, "procmodules: 2-field line (name+size) accepted");
  assertEq(twoCol[0].name, "mymod", "procmodules: 2-field name");
  assertEq(twoCol[0].usedBy, null, "procmodules: 2-field usedBy null");
  assertEq(twoCol[0].state, null, "procmodules: 2-field state null");
  // A non-numeric size becomes null but the row is kept.
  const badSize = parseProcModules("weird notanumber 0 - Live 0x0");
  assertEq(badSize[0].size, null, "procmodules: non-numeric size -> null");
  assertEq(badSize[0].name, "weird", "procmodules: name kept despite bad size");
}

// ── Pure parser: parseModuleTaint ─────────────────────────────────────────────
section("Pure parser: parseModuleTaint");
{
  assertEq(parseModuleTaint(""), { tainted: false, unsigned: false, outOfTree: false }, "taint: empty -> untainted");
  assertEq(parseModuleTaint("   "), { tainted: false, unsigned: false, outOfTree: false }, "taint: whitespace -> untainted");
  assertEq(parseModuleTaint("E"), { tainted: true, unsigned: true, outOfTree: false }, "taint: E -> unsigned");
  assertEq(parseModuleTaint("O"), { tainted: true, unsigned: false, outOfTree: true }, "taint: O -> out-of-tree");
  assertEq(parseModuleTaint("P"), { tainted: true, unsigned: false, outOfTree: false }, "taint: P (proprietary, e.g. NVIDIA) -> tainted but NOT unsigned");
  assertEq(parseModuleTaint("OE"), { tainted: true, unsigned: true, outOfTree: true }, "taint: OE -> unsigned + out-of-tree");
  assertEq(parseModuleTaint("G"), { tainted: true, unsigned: false, outOfTree: false }, "taint: G (GPL) -> tainted but not unsigned/out-of-tree");
  assertEq(parseModuleTaint("\n"), { tainted: false, unsigned: false, outOfTree: false }, "taint: newline-only -> untainted");
  assertEq(parseModuleTaint(null as any), { tainted: false, unsigned: false, outOfTree: false }, "taint: null -> untainted (no throw)");
}

// ── Pure parser: parseCsvLine ─────────────────────────────────────────────────
section("Pure parser: parseCsvLine");
{
  assertEq(parseCsvLine('"a","b","c"'), ["a", "b", "c"], "csv: simple quoted fields");
  assertEq(parseCsvLine('"a,b","c"'), ["a,b", "c"], "csv: comma inside quotes preserved");
  assertEq(parseCsvLine('"a""b","c"'), ['a"b', "c"], 'csv: "" escape -> literal quote');
  assertEq(parseCsvLine("a,b,c"), ["a", "b", "c"], "csv: unquoted fields");
  assertEq(parseCsvLine(""), [""], "csv: empty -> single empty field");
  assertEq(parseCsvLine(null as any), [""], "csv: null -> single empty (no throw)");
}

// ── Pure parser: parseDriverqueryCsv ──────────────────────────────────────────
section("Pure parser: parseDriverqueryCsv");
{
  const csv = [
    '"Module Name","Display Name","Driver Type","Link Date","Path","State"',
    '"beep","Beep","Kernel","1/1/2020","C:\\Windows\\System32\\drivers\\beep.sys","Running"',
    '"mrxsmb","SMB MiniRedirector","File System","1/1/2020","C:\\Windows\\System32\\drivers\\mrxsmb.sys","Running"',
    '"stopped_drv","Stopped Driver","Kernel","1/1/2020","C:\\drivers\\stopped.sys","Stopped"',
    '"usermode","User Mode Svc","","1/1/2020","","Running"',
  ].join("\n");
  const rows = parseDriverqueryCsv(csv);
  // Kernel + File System kept; the empty-type user-mode row is kept (no type filter
  // hit), but the two Kernel + one File System are the kernel-mode ones we assert.
  const beep = rows.find((r: any) => r.name === "beep");
  assert(!!beep, "driverquery: Kernel driver 'beep' kept");
  assertEq(beep.kind, "Kernel", "driverquery: Driver Type carried as kind");
  assertEq(beep.state, "Running", "driverquery: State Running carried");
  assertEq(beep.path, "C:\\Windows\\System32\\drivers\\beep.sys", "driverquery: Path carried");
  assertEq(beep.displayName, "Beep", "driverquery: Display Name carried");
  const smb = rows.find((r: any) => r.name === "mrxsmb");
  assert(!!smb, "driverquery: File System driver kept (kernel-mode)");
  assertEq(smb.kind, "File System", "driverquery: File System kind carried");
  const stopped = rows.find((r: any) => r.name === "stopped_drv");
  assert(!!stopped, "driverquery: Stopped kernel driver still enumerated");
  assertEq(stopped.state, "Stopped", "driverquery: Stopped state carried");
  assertEq(parseDriverqueryCsv("").length, 0, "driverquery: empty -> []");
  assertEq(parseDriverqueryCsv(null as any).length, 0, "driverquery: null -> [] (no throw)");

  // A row with an explicit user-mode-ish type that is NOT kernel/file-system is
  // dropped by the type filter.
  const withUser = [
    '"Module Name","Driver Type","State"',
    '"kdrv","Kernel","Running"',
    '"udrv","Session","Running"',
  ].join("\n");
  const filtered = parseDriverqueryCsv(withUser);
  assert(filtered.some((r: any) => r.name === "kdrv"), "driverquery: Kernel row kept in filtered set");
  assert(!filtered.some((r: any) => r.name === "udrv"), "driverquery: non-kernel 'Session' type dropped");

  // Column order independence: reorder headers.
  const reordered = [
    '"State","Driver Type","Module Name"',
    '"Running","Kernel","reord"',
  ].join("\n");
  const ro = parseDriverqueryCsv(reordered);
  assertEq(ro[0].name, "reord", "driverquery: columns located by header (order-independent)");
  assertEq(ro[0].state, "Running", "driverquery: reordered state resolved");
}

// ── Pure parser: parseKextstat ────────────────────────────────────────────────
section("Pure parser: parseKextstat");
{
  const text = [
    "Index Refs Address            Size       Wired      Name (Version) <Linked Against>",
    "    1    0 0xffffff7f80e00000 0x8000     0x8000     com.apple.kpi.bsd (20.1)",
    "  144    0 0xffffff7f83a00000 0x4000     0x4000     com.evil.rootkit (1.0) <5 4 3>",
    "",
    "junk line without leading index",
  ].join("\n");
  const rows = parseKextstat(text);
  assertEq(rows.length, 2, "kextstat: 2 data rows kept (header + junk skipped)");
  const bsd = rows.find((r: any) => r.name === "com.apple.kpi.bsd");
  assertEq(bsd.index, 1, "kextstat: Index parsed");
  assertEq(bsd.size, 0x8000, "kextstat: Size parsed from hex");
  const evil = rows.find((r: any) => r.name === "com.evil.rootkit");
  assertEq(evil.index, 144, "kextstat: second kext Index parsed");
  assert(!!evil, "kextstat: bundle-id name parsed (stops before version paren)");
  assertEq(parseKextstat("").length, 0, "kextstat: empty -> []");
  assertEq(parseKextstat(null as any).length, 0, "kextstat: null -> [] (no throw)");
}

// ── Helpers: makeRecord / techniqueFamily ─────────────────────────────────────
section("Helpers: makeRecord / techniqueFamily");
{
  const r = makeRecord({ name: "evil_mod", kind: "module", size: 4096, signed: false, tainted: true });
  assertEq(r.id, "evil_mod", "makeRecord: id defaults to name");
  assertEq(r.name, "evil_mod", "makeRecord: name preserved");
  assertEq(r.kind, "module", "makeRecord: kind preserved");
  assertEq(r.size, 4096, "makeRecord: size preserved");
  assertEq(r.signed, false, "makeRecord: signed tri-state boolean preserved");
  assertEq(r.tainted, true, "makeRecord: tainted tri-state boolean preserved");
  assertEq(r.techniqueId, "T1547.006", "makeRecord: default technique id");
  assertEq(r.techniqueName, TECHNIQUES["T1547.006"], "makeRecord: technique name resolved");
  const bare = makeRecord({});
  assertEq(bare.id, "", "makeRecord: no name/id -> empty id");
  assertEq(bare.signed, null, "makeRecord: missing signed -> null (unknown)");
  assertEq(bare.tainted, null, "makeRecord: missing tainted -> null (unknown)");
  assertEq(bare.size, null, "makeRecord: missing size -> null");
  // Non-boolean signed/tainted collapse to null (unknown).
  const weird = makeRecord({ name: "m", signed: "yes" as any, tainted: 1 as any });
  assertEq(weird.signed, null, "makeRecord: non-boolean signed -> null");
  assertEq(weird.tainted, null, "makeRecord: non-boolean tainted -> null");
  assertEq(makeRecord(null as any).id, "", "makeRecord: null -> defaults (no throw)");
  assertEq(techniqueFamily("T1547.006"), "T1547", "techniqueFamily: sub -> family");
  assertEq(techniqueFamily("T1014"), "T1014", "techniqueFamily: base unchanged");
  assertEq(DEFAULT_TECHNIQUE_ID, "T1547.006", "default technique id is T1547.006");
  assertEq(ROOTKIT_TECHNIQUE_ID, "T1014", "rootkit technique id is T1014");
  assert(typeof TECHNIQUES["T1547.006"] === "string" && TECHNIQUES["T1547.006"].length > 0, "TECHNIQUES has T1547.006");
  assert(typeof TECHNIQUES["T1014"] === "string", "TECHNIQUES has T1014 (Rootkit)");
  assert(typeof TECHNIQUES["T1068"] === "string", "TECHNIQUES has T1068 (Priv Esc)");
  assert(typeof TECHNIQUES["T1547"] === "string", "TECHNIQUES has T1547 base");
}

// ── diffModules ───────────────────────────────────────────────────────────────
section("diffModules: loaded / unloaded");
{
  const a = makeRecord({ name: "a" });
  const b = makeRecord({ name: "b" });
  const c = makeRecord({ name: "c" });

  const loaded = diffModules([a], [a, b]);
  assertEq(loaded.loaded.map((r: any) => r.name), ["b"], "diff: new module -> loaded");
  assertEq(loaded.loaded[0].changeType, "loaded", "diff: loaded changeType");
  assertEq(loaded.unloaded.length, 0, "diff: nothing unloaded here");

  const unloaded = diffModules([a, b], [a]);
  assertEq(unloaded.unloaded.map((r: any) => r.name), ["b"], "diff: gone module -> unloaded");
  assertEq(unloaded.unloaded[0].changeType, "unloaded", "diff: unloaded changeType");
  assertEq(unloaded.loaded.length, 0, "diff: nothing loaded here");

  const both = diffModules([a, b], [a, c]);
  assertEq(both.loaded.map((r: any) => r.name), ["c"], "diff: simultaneous load (c)");
  assertEq(both.unloaded.map((r: any) => r.name), ["b"], "diff: simultaneous unload (b)");

  const same = diffModules([a, b], [a, b]);
  assertEq(same.loaded.length, 0, "diff: unchanged -> nothing loaded");
  assertEq(same.unloaded.length, 0, "diff: unchanged -> nothing unloaded");

  const nul = diffModules(null as any, undefined as any);
  assert(nul.loaded.length === 0 && nul.unloaded.length === 0, "diff: null/undefined -> all empty (no throw)");
  const garbage = diffModules("x" as any, 5 as any);
  assert(garbage.loaded.length === 0 && garbage.unloaded.length === 0, "diff: garbage args -> all empty (no throw)");
}

// ── Linux lifecycle: baseline -> load -> unload ───────────────────────────────
section("Linux /proc/modules lifecycle: baseline -> load / unload");
{
  const h = makeKmod({
    platform: "linux",
    files: { "/proc/modules": procModules(["nf_tables", "e1000"]) },
  });
  assertEq(h.p.isPollDriven(), true, "linux: isPollDriven true");
  assertEq(h.p.start(), "kmod-poll", "linux: start() source kmod-poll");
  assertEq(h.p.getSource(), "kmod-poll", "linux: getSource kmod-poll");

  h.p.poll(); // baseline (2 modules)
  assertEq(changes(h).length, 0, "linux: first poll emits nothing (baseline)");
  assert(h.logs.some((l) => /baseline established/.test(l)), "linux: baseline summary logged");
  assertEq(h.p.baselineSize(), 2, "linux: baseline size = 2 modules");

  // Load a new (untainted, no /sys taint file) module -> WARNING.
  h.files["/proc/modules"] = procModules(["nf_tables", "e1000", "usbcore"]);
  h.p.poll();
  const load = byType(h, "loaded");
  assertEq(load.length, 1, "linux: loading a module emits one loaded event");
  assertEq(load[0].level, "warning", "linux: untainted new load is level warning");
  assertEq(load[0].source, "kernel", "linux: event source kernel");
  assertEq(load[0].category, "kernel", "linux: event category kernel");
  assertEq(load[0].metadata.changeType, "loaded", "linux: metadata changeType loaded");
  assertEq(load[0].metadata.name, "usbcore", "linux: metadata names the module");
  assertEq(load[0].metadata.kind, "module", "linux: metadata kind module");
  assertEq(load[0].metadata.techniqueId, "T1547.006", "linux: load carries T1547.006");
  assertEq(load[0].metadata.mitre.techniqueName, TECHNIQUES["T1547.006"], "linux: load carries mitre{} name");
  assert(/loaded/i.test(load[0].message), "linux: message says loaded");
  assert(/usbcore/.test(load[0].message), "linux: message names the module");
  assert(typeof load[0].timestamp === "string", "linux: event carries a timestamp");

  // Unload it -> INFO.
  h.events.length = 0;
  h.files["/proc/modules"] = procModules(["nf_tables", "e1000"]);
  h.p.poll();
  const unload = byType(h, "unloaded");
  assertEq(unload.length, 1, "linux: unloading a module emits one unloaded event");
  assertEq(unload[0].level, "info", "linux: unload is level info");
  assertEq(unload[0].metadata.changeType, "unloaded", "linux: metadata changeType unloaded");
  assertEq(unload[0].metadata.name, "usbcore", "linux: unloaded names the module");

  // Unchanged re-poll -> no churn.
  h.events.length = 0;
  h.p.poll();
  assertEq(changes(h).length, 0, "linux: unchanged re-poll emits nothing");
}

// ── Linux escalation: unsigned / out-of-tree taint -> error + T1014/T1068 ──────
section("Linux escalation: tainted new load -> error (rootkit / BYOVD)");
{
  const h = makeKmod({
    platform: "linux",
    files: { "/proc/modules": procModules(["nf_tables"]) },
  });
  h.p.poll(); // baseline

  // A new module with an 'OE' (out-of-tree + unsigned) taint -> ERROR.
  h.files["/proc/modules"] = procModules(["nf_tables", "evil_rk"]);
  h.files["/sys/module/evil_rk/taint"] = "OE\n";
  h.p.poll();
  const load = byType(h, "loaded");
  assertEq(load.length, 1, "taint: one loaded event for the new module");
  assertEq(load[0].level, "error", "taint: unsigned/out-of-tree new load ESCALATES to error");
  assertEq(load[0].metadata.tainted, true, "taint: metadata tainted true");
  assertEq(load[0].metadata.signed, false, "taint: metadata signed false");
  assertEq(load[0].metadata.techniqueId, "T1547.006", "taint: primary technique stays T1547.006");
  assertEq(load[0].metadata.rootkitTechniqueId, "T1014", "taint: rootkit technique id exposed (T1014)");
  const tids = (load[0].metadata.techniques || []).map((t: any) => t.techniqueId);
  assert(tids.includes("T1547.006"), "taint: techniques map includes T1547.006");
  assert(tids.includes("T1014"), "taint: techniques map includes T1014 (Rootkit)");
  assert(tids.includes("T1068"), "taint: techniques map includes T1068 (Priv Esc)");
  assert(/rootkit|BYOVD|unsigned/i.test(load[0].message), "taint: message flags the rootkit / BYOVD shape");

  // A signed (untainted, present-but-empty taint file) new module stays warning.
  h.events.length = 0;
  h.files["/proc/modules"] = procModules(["nf_tables", "evil_rk", "clean_mod"]);
  h.files["/sys/module/clean_mod/taint"] = "";      // empty taint => signed true
  h.p.poll();
  const clean = byType(h, "loaded").find((e) => e.metadata.name === "clean_mod");
  assert(!!clean, "taint: clean module load surfaced");
  assertEq(clean!.level, "warning", "taint: untainted (empty taint) new load stays warning");
  assertEq(clean!.metadata.tainted, false, "taint: clean module tainted false");
  assertEq(clean!.metadata.signed, true, "taint: clean module signed true (empty taint)");
  assert(!clean!.metadata.techniques, "taint: clean load carries no escalated techniques map");

  // A tainted-but-not-UNSIGNED taint ('G' GPL — also 'P' proprietary / 'O'
  // out-of-tree) is legitimate (NVIDIA/VirtualBox/DKMS/GPL) and must NOT escalate
  // to error — only a genuinely unsigned ('E') load does. It stays a warning.
  h.events.length = 0;
  h.files["/proc/modules"] = procModules(["nf_tables", "evil_rk", "clean_mod", "gpl_mod"]);
  h.files["/sys/module/gpl_mod/taint"] = "G\n";
  h.p.poll();
  const gpl = byType(h, "loaded").find((e) => e.metadata.name === "gpl_mod");
  assert(!!gpl, "taint: gpl module load surfaced");
  assertEq(gpl!.level, "warning", "taint: GPL/proprietary/out-of-tree (non-E) load stays a warning, not error");
  assertEq(gpl!.metadata.tainted, true, "taint: gpl module tainted true");
  assertEq(gpl!.metadata.signed, null, "taint: gpl module signed unknown (tainted but not unsigned)");

  // A genuinely UNSIGNED ('E') load DOES escalate to error (the real rootkit shape).
  h.events.length = 0;
  h.files["/proc/modules"] = procModules(["nf_tables", "evil_rk", "clean_mod", "unsigned_rk"]);
  h.files["/sys/module/unsigned_rk/taint"] = "E\n";
  h.p.poll();
  const unsignedRk = byType(h, "loaded").find((e) => e.metadata.name === "unsigned_rk");
  assert(!!unsignedRk, "taint: unsigned module load surfaced");
  assertEq(unsignedRk!.level, "error", "taint: unsigned (E) new load escalates to error");
  assertEq(unsignedRk!.metadata.signed, false, "taint: unsigned module signed=false");
}

// ── Windows driverquery lifecycle ─────────────────────────────────────────────
section("Windows driverquery: enumeration + new driver load");
{
  const drivers = (names: string[]) => {
    const lines = ['"Module Name","Display Name","Driver Type","Path","State"'];
    for (const n of names) lines.push(`"${n}","${n} driver","Kernel","C:\\\\drivers\\\\${n}.sys","Running"`);
    return lines.join("\n");
  };
  const h = makeKmod({
    platform: "win32",
    exec: { "driverquery": drivers(["beep", "tcpip"]) },
  });
  const st = h.p.enumerate();
  assertEq(st.length, 2, "windows: two kernel drivers enumerated");
  const beep = st.find((r: any) => r.name === "beep");
  assertEq(beep.id, "beep", "windows: id = driver name");
  assertEq(beep.kind, "Kernel", "windows: kind Kernel");
  assertEq(beep.state, "Running", "windows: state Running carried");
  assert(/beep\.sys/.test(beep.path), "windows: path carried");

  h.p.poll(); // baseline
  // A new (BYOVD-shaped) kernel driver appears Running.
  h.execMap["driverquery"] = drivers(["beep", "tcpip", "RTCore64"]);
  h.p.poll();
  const load = byType(h, "loaded");
  assertEq(load.length, 1, "windows: a new Running kernel driver emits one loaded event");
  assertEq(load[0].metadata.name, "RTCore64", "windows: loaded names the new driver");
  assertEq(load[0].level, "warning", "windows: new driver load is warning (signature unknown)");
  assertEq(load[0].source, "kernel", "windows: event source kernel");
  assertEq(load[0].metadata.techniqueId, "T1547.006", "windows: load carries T1547.006");

  // Unload -> info.
  h.events.length = 0;
  h.execMap["driverquery"] = drivers(["beep", "tcpip"]);
  h.p.poll();
  const unload = byType(h, "unloaded");
  assertEq(unload.length, 1, "windows: a removed driver emits one unloaded event");
  assertEq(unload[0].level, "info", "windows: unload is info");
  assertEq(unload[0].metadata.name, "RTCore64", "windows: unloaded names the driver");
}

// ── Windows BYOVD: pre-registered (Stopped) driver later STARTED ──────────────
section("Windows driverquery: Stopped→Running (BYOVD load) surfaces as loaded");
{
  // driverquery lists BOTH Running and Stopped kernel drivers. Only a Running
  // driver is loaded into the kernel, so a Stopped (registered-but-inactive)
  // driver must NOT be baselined — else starting it later (the classic BYOVD
  // move: register the vulnerable driver's service, then start it) never emits a
  // load because the name was already in the baseline while Stopped.
  const drv = (specs: Array<[string, string]>) => {
    const lines = ['"Module Name","Display Name","Driver Type","Path","State"'];
    for (const [name, state] of specs) lines.push(`"${name}","${name} driver","Kernel","C:\\\\drivers\\\\${name}.sys","${state}"`);
    return lines.join("\n");
  };
  const h = makeKmod({
    platform: "win32",
    exec: { "driverquery": drv([["beep", "Running"], ["RTCore64", "Stopped"]]) },
  });
  const st = h.p.enumerate();
  assert(st.some((r: any) => r.name === "beep"), "byovd: a Running driver is baselined");
  assert(!st.some((r: any) => r.name === "RTCore64"), "byovd: a Stopped registered driver is NOT baselined (not loaded into the kernel)");

  h.p.poll(); // baseline: beep Running; RTCore64 Stopped (untracked)
  assertEq(byType(h, "loaded").length, 0, "byovd: seeding while the driver is Stopped emits no load");

  // The attacker STARTS the pre-registered vulnerable driver → State→Running.
  h.execMap["driverquery"] = drv([["beep", "Running"], ["RTCore64", "Running"]]);
  h.p.poll();
  const load = byType(h, "loaded");
  assertEq(load.length, 1, "byovd: Stopped→Running emits exactly one loaded event (the BYOVD moment)");
  assertEq(load[0].metadata.name, "RTCore64", "byovd: the started driver is named");
  assertEq(load[0].metadata.techniqueId, "T1547.006", "byovd: the load carries T1547.006");

  // Stopping it again (unloaded from the kernel) → one unloaded event.
  h.events.length = 0;
  h.execMap["driverquery"] = drv([["beep", "Running"], ["RTCore64", "Stopped"]]);
  h.p.poll();
  assertEq(byType(h, "unloaded").length, 1, "byovd: Running→Stopped emits one unloaded event");

  // A driver with NO State column (best-effort editions) is kept, not dropped.
  const h2 = makeKmod({
    platform: "win32",
    exec: { "driverquery": '"Module Name","Display Name","Driver Type","Path"\n"nostate","n","Kernel","C:\\\\drivers\\\\n.sys"' },
  });
  assert(h2.p.enumerate().some((r: any) => r.name === "nostate"), "byovd: a driver with unknown State is kept (best-effort, not dropped)");
}

// ── macOS kextstat lifecycle ──────────────────────────────────────────────────
section("macOS kextstat: enumeration + new kext load");
{
  const kexts = (names: string[]) => {
    const lines = ["Index Refs Address            Size       Wired      Name (Version) <Linked Against>"];
    let i = 0;
    for (const n of names) { i++; lines.push(`  ${i}    0 0xffffff7f80000000 0x4000     0x4000     ${n} (1.0)`); }
    return lines.join("\n");
  };
  const h = makeKmod({
    platform: "darwin",
    exec: { "kextstat": kexts(["com.apple.kpi.bsd", "com.apple.iokit"]) },
  });
  const st = h.p.enumerate();
  assertEq(st.length, 2, "macos: two kexts enumerated");
  assertEq(st[0].kind, "kext", "macos: kind kext");

  h.p.poll(); // baseline
  h.execMap["kextstat"] = kexts(["com.apple.kpi.bsd", "com.apple.iokit", "com.evil.kext"]);
  h.p.poll();
  const load = byType(h, "loaded");
  assertEq(load.length, 1, "macos: a new kext emits one loaded event");
  assertEq(load[0].metadata.name, "com.evil.kext", "macos: loaded names the kext");
  assertEq(load[0].level, "warning", "macos: new kext load is warning");
  assertEq(load[0].metadata.techniqueId, "T1547.006", "macos: load carries T1547.006");
}

// ── Rate limiting ─────────────────────────────────────────────────────────────
section("Rate limiting");
{
  const h = makeKmod({
    platform: "linux",
    maxEventsPerSec: 2,
    files: { "/proc/modules": procModules(["base"]) },
  });
  h.p.poll(); // baseline (1 module)
  h.files["/proc/modules"] = procModules(["base", "m1", "m2", "m3", "m4", "m5", "m6"]);
  h.p.poll();
  assertEq(byType(h, "loaded").length, 2, "rate-limit: at most 2 change events/sec");
  assert(dropSummaries(h).length >= 1, "rate-limit: a drop-count summary is emitted");
  assertEq(dropSummaries(h)[0].source, "kernel", "rate-limit: drop summary source kernel");
  assertEq(dropSummaries(h)[0].category, "kernel", "rate-limit: drop summary category kernel");
}

// ── No pre-detection dependency ───────────────────────────────────────────────
section("No evalProcess / pre-detection feed");
{
  // The factory takes NO evalProcess (a loaded module is not a process) and must
  // never emit a pre-detection event — only kernel events.
  const events: any[] = [];
  const p = createKmod({
    platform: "linux",
    now: () => 1_800_000_000_000,
    emit: (ev: any) => events.push(ev),
    readFileSync: (path: string) => {
      if (path === "/proc/modules") return procModules(["nf_tables"]);
      throw new Error("ENOENT " + path);
    },
    existsSync: () => false,
  });
  p.start();
  p.poll(); // baseline
  assert(!events.some((e) => e.source === "pre-detection"), "no-predetect: no pre-detection events ever emitted");
  assert(events.every((e) => e.source === undefined || e.source === "kernel"), "no-predetect: only kernel-source events");
}

// ── Resilience ────────────────────────────────────────────────────────────────
section("Resilience — throwing / empty fs+exec isolated");
{
  const h = makeKmod({ platform: "linux" }); // no /proc/modules file => reads throw
  let threw = false;
  try {
    h.p.start();
    h.p.poll(); // baseline (empty)
    h.p.poll(); // diff (still empty)
    h.p.enumerate();
    h.p.stop();
  } catch { threw = true; }
  assert(!threw, "resilience: missing /proc/modules never throws out of poll()/enumerate()");
  assertEq(changes(h).length, 0, "resilience: no spurious change events");
  assertEq(h.p.baselineSize(), 0, "resilience: stop() clears the baseline");

  // A readFileSync that THROWS on everything is caught.
  const events: any[] = [];
  const bad = createKmod({
    platform: "linux",
    emit: (ev: any) => events.push(ev),
    log: () => {},
    readFileSync: () => { throw new Error("fs blew up"); },
  });
  let threw2 = false;
  try { bad.start(); bad.poll(); bad.poll(); } catch { threw2 = true; }
  assert(!threw2, "resilience: a throwing readFileSync is isolated (no propagation)");

  // An exec that THROWS (Windows path) is caught by safeExec.
  const wevents: any[] = [];
  const badWin = createKmod({
    platform: "win32",
    emit: (ev: any) => wevents.push(ev),
    log: () => {},
    exec: () => { throw new Error("exec blew up"); },
  });
  let threw3 = false;
  try { badWin.start(); badWin.poll(); badWin.poll(); } catch { threw3 = true; }
  assert(!threw3, "resilience: a throwing exec is isolated (Windows path)");

  // Unknown platform enumerates to an empty list without throwing.
  const other = makeKmod({ platform: "freebsd", files: { "/proc/modules": procModules(["x"]) } });
  assertEq(other.p.enumerate().length, 0, "resilience: unknown platform -> no records (collector not run)");

  // Garbage inputs to the pure parsers never throw.
  let threw4 = false;
  try {
    parseProcModules(null as any);
    parseModuleTaint(undefined as any);
    parseDriverqueryCsv(null as any);
    parseKextstat(undefined as any);
    parseCsvLine(null as any);
    diffModules("x" as any, 5 as any);
    makeRecord(null as any);
    techniqueFamily(null as any);
  } catch { threw4 = true; }
  assert(!threw4, "resilience: pure parsers tolerate null/garbage");
}

// ── Dedup / cap ───────────────────────────────────────────────────────────────
section("Dedup by stable id");
{
  // Two /proc lines with the SAME module name collapse to one record (stable id).
  const h = makeKmod({
    platform: "linux",
    files: { "/proc/modules": "dup 100 0 - Live 0x0\ndup 200 0 - Live 0x1\nuniq 50 0 - Live 0x2\n" },
  });
  const recs = h.p.enumerate();
  assertEq(recs.length, 2, "dedup: duplicate module name collapses to one record");
  assert(recs.some((r: any) => r.name === "dup"), "dedup: dup kept once");
  assert(recs.some((r: any) => r.name === "uniq"), "dedup: uniq kept");
}

// ── Summary ───────────────────────────────────────────────────────────────────
console.log(`\n${"═".repeat(60)}`);
console.log(`Kernel-module-monitor tests: ${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log("\nFailures:");
  for (const f of failures) console.log(`  ❌ ${f}`);
  process.exit(1);
}
console.log("All kernel-module-monitor tests passed ✅");

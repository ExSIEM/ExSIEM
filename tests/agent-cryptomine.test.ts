/**
 * Agent Cryptomining / Resource-Hijacking Monitor Tests
 * (MITRE T1496 Resource Hijacking).
 *
 * Exercises agent/exsiem-cryptomine.js with fully injected exec / fs / clock
 * collaborators — no live OS needed:
 *  - pure helpers (the core value): parseProcStat (utime field 14 / stime field 15,
 *    comm with spaces+parens), computeCpuPercent (delta/(elapsed*clk)*100 + guards),
 *    matchMinerSignature (miner names, mining flags, config extras, and — critically
 *    — a benign "pool" mention NOT matching), isSuspiciousExePath (/tmp, /dev/shm,
 *    /var/tmp, hidden dir, `(deleted)`; benign system paths not), classifyProcess
 *    precedence (signature > sustained-suspicious > benign-high-cpu → NO event)
 *  - pure source parsers: parseWinPerfCsv (Name/IDProcess/PercentProcessorTime),
 *    parsePsCpu (pid/pcpu/comm/command)
 *  - the enumerate→%CPU→streak→classify lifecycle: first poll SEEDS the CPU snapshot
 *    silently (no events), later polls emit on a signature (CPU-independent) or on
 *    sustained high CPU from a suspicious path — per platform (Linux /proc; Windows
 *    perf CSV; macOS ps)
 *  - the FP-avoidance rule: sustained high CPU on a BENIGN path emits NOTHING
 *  - sustained-streak logic (needs >= sustainedSamples consecutive high polls)
 *  - dedupe (once per pid per detection) + re-arm when it drops and returns
 *  - each emitted event carries source/category 'cryptominer' + level 'warning' +
 *    MITRE T1496 mitre{} + reason
 *  - the emit path is rate-limited with a drop-count summary
 *  - this module does NOT feed pre-detection (no evalProcess dependency)
 *  - garbage / throwing exec never propagate out of poll()/enumerate()
 *
 * Same standalone style as tests/agent-dnsmon.test.ts / agent-kmod.test.ts.
 */

import { createRequire } from "module";

const requireCjs = createRequire(import.meta.url);
const {
  createCryptoMine,
  TECHNIQUE_ID,
  TECHNIQUE_NAME,
  DEFAULT_CPU_THRESHOLD,
  DEFAULT_SUSTAINED_SAMPLES,
  CLK_TCK,
  parseProcStat,
  parseWinPerfCsv,
  parsePsCpu,
  matchMinerSignature,
  isSuspiciousExePath,
  firstAbsPath,
  classifyProcess,
  computeCpuPercent,
  parseCsvLine,
} = requireCjs("../agent/exsiem-cryptomine.js");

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
function approx(a: number, e: number, name: string, tol = 0.001) {
  assert(Number.isFinite(a) && Math.abs(a - e) <= tol, name);
}
function section(n: string) { console.log(`\n── ${n} ──`); }

// ── /proc/<pid>/stat builder (utime = field 14, stime = field 15) ─────────────
// After the closing ')' the fields are state, ppid, then 9 fillers, then utime,
// stime — matching the indices parseProcStat reads (rest[11]/rest[12]).
function stat(pid: number, comm: string, utime: number, stime: number, ppid = 1): string {
  return `${pid} (${comm}) S ${ppid} 0 0 0 0 0 0 0 0 0 ${utime} ${stime} 0 0 0 0`;
}
// NUL-separated cmdline (as /proc/<pid>/cmdline is stored).
function cmd(...argv: string[]): string { return argv.join("\0"); }

// ── Harness: injectable exec + /proc + clock ──────────────────────────────────
interface ProcRec { stat?: string; cmdline?: string; exe?: string }
interface Sys {
  platform?: string;
  procs?: Record<number, ProcRec>;  // Linux /proc simulation (mutable across polls)
  exec?: Record<string, string>;     // command-substring -> output (win/mac)
  cpuThreshold?: number;
  sustainedSamples?: number;
  signatures?: string[];
  maxEventsPerSec?: number;
  startAt?: number;
}
interface Harness {
  p: any;
  events: any[];
  logs: string[];
  clock: { t: number };
  procs: Record<number, ProcRec>;
  execMap: Record<string, string>;
}
const BASE = 1_800_000_000_000;
function makeCrypto(sys: Sys = {}): Harness {
  const events: any[] = [];
  const logs: string[] = [];
  const clock = { t: sys.startAt ?? BASE };
  const procs = sys.procs || {};
  const execMap = sys.exec || {};
  const p = createCryptoMine({
    platform: sys.platform || "linux",
    now: () => clock.t,
    cpuThreshold: sys.cpuThreshold,
    sustainedSamples: sys.sustainedSamples,
    signatures: sys.signatures,
    maxEventsPerSec: sys.maxEventsPerSec,
    log: (m: string) => logs.push(m),
    emit: (ev: any) => events.push(ev),
    exec: (c: string) => {
      const mm = c.match(/readlink \/proc\/(\d+)\/exe/);
      if (mm) { const rec = procs[Number(mm[1])]; return rec && rec.exe ? rec.exe : ""; }
      for (const key of Object.keys(execMap)) if (c.includes(key)) return execMap[key];
      return "";
    },
    readFileSync: (path: string) => {
      const m = String(path).match(/^\/proc\/(\d+)\/(stat|cmdline)$/);
      if (m) {
        const rec = procs[Number(m[1])];
        if (!rec) throw new Error("ENOENT " + path);
        if (m[2] === "stat") { if (rec.stat == null) throw new Error("ENOENT " + path); return rec.stat; }
        return rec.cmdline == null ? "" : rec.cmdline;
      }
      throw new Error("ENOENT " + path);
    },
    readdirSync: (dir: string) => {
      if (dir === "/proc") return Object.keys(procs);
      throw new Error("ENOENT " + dir);
    },
    existsSync: () => true,
  });
  return { p, events, logs, clock, procs, execMap };
}
const detections = (h: Harness) => h.events.filter((e) => e.metadata && e.metadata.reason != null);
const dropSummaries = (h: Harness) => h.events.filter((e) => e.metadata && e.metadata.droppedCount != null);

// ── parseProcStat ─────────────────────────────────────────────────────────────
section("parseProcStat");
{
  const s = parseProcStat(stat(1000, "node", 500, 300, 7));
  assertEq(s.comm, "node", "procstat: comm parsed");
  assertEq(s.ppid, 7, "procstat: ppid parsed");
  assertEq(s.utime, 500, "procstat: utime = field 14");
  assertEq(s.stime, 300, "procstat: stime = field 15");

  // comm containing spaces AND parens — split on the LAST ')'.
  const w = parseProcStat("42 (weird (proc) name) R 1 0 0 0 0 0 0 0 0 0 11 22 0 0 0 0");
  assertEq(w.comm, "weird (proc) name", "procstat: comm with spaces+parens (last-paren split)");
  assertEq(w.utime, 11, "procstat: utime after tricky comm");
  assertEq(w.stime, 22, "procstat: stime after tricky comm");

  assertEq(parseProcStat(""), null, "procstat: empty -> null");
  assertEq(parseProcStat("no parens here"), null, "procstat: no parens -> null");
  assertEq(parseProcStat(null as any), null, "procstat: null -> null (no throw)");
  // Missing tick fields degrade to 0 rather than NaN.
  const short = parseProcStat("5 (x) S 1");
  assertEq(short.utime, 0, "procstat: missing utime -> 0");
  assertEq(short.stime, 0, "procstat: missing stime -> 0");
}

// ── computeCpuPercent ─────────────────────────────────────────────────────────
section("computeCpuPercent");
{
  approx(computeCpuPercent(0, 100, 1, 100), 100, "cpu%: 100 ticks / 1s @100Hz = 100%");
  approx(computeCpuPercent(0, 50, 1, 100), 50, "cpu%: 50 ticks / 1s @100Hz = 50%");
  approx(computeCpuPercent(1000, 7000, 60, 100), 100, "cpu%: 6000 ticks / 60s @100Hz = 100%");
  approx(computeCpuPercent(0, 100, 1), 100, "cpu%: default clk (100) applied when omitted");
  assertEq(computeCpuPercent(500, 500, 1, 100), 0, "cpu%: zero delta -> 0");
  assertEq(computeCpuPercent(500, 400, 1, 100), 0, "cpu%: negative delta (counter reset) -> 0");
  assertEq(computeCpuPercent(0, 100, 0, 100), 0, "cpu%: zero elapsed -> 0 (no div-by-zero)");
  assertEq(computeCpuPercent(0, 100, -5, 100), 0, "cpu%: negative elapsed -> 0");
  assertEq(computeCpuPercent(NaN as any, 100, 1, 100), 0, "cpu%: NaN prev -> 0");
  assertEq(computeCpuPercent(0, "x" as any, 1, 100), 0, "cpu%: garbage cur -> 0 (no throw)");
  assertEq(CLK_TCK, 100, "cpu%: CLK_TCK exported as 100");
}

// ── matchMinerSignature ───────────────────────────────────────────────────────
section("matchMinerSignature");
{
  assert(!!matchMinerSignature("/usr/local/bin/xmrig -o x", null), "sig: xmrig name matches");
  assertEq(matchMinerSignature("XMRIG --config", null), "xmrig", "sig: case-insensitive (XMRIG)");
  assert(!!matchMinerSignature("./minerd -a scrypt", null), "sig: minerd matches");
  assert(!!matchMinerSignature("cpuminer-avx2", null), "sig: cpuminer matches");
  assert(!!matchMinerSignature("ethminer -G", null), "sig: ethminer matches");
  assert(!!matchMinerSignature("./worker --donate-level 1", null), "sig: --donate-level flag matches");
  assert(!!matchMinerSignature("./x -o stratum+tcp://pool.foo:3333", null), "sig: stratum+tcp:// matches");
  assert(!!matchMinerSignature("miner --nicehash", null), "sig: --nicehash matches");
  assert(!!matchMinerSignature("m --cpu-priority 5", null), "sig: --cpu-priority matches");

  // A pool marker + a mining flag → the most specific pool detection.
  const paired = matchMinerSignature("./x --stratum -o pool.minexmr.com:3333", null);
  assert(!!paired && /pool\.|:3333/.test(paired), "sig: pool marker PAIRED with a flag matches");

  // CRITICAL FP guards: a lone pool marker / a page mention of "pool" never matches.
  assertEq(matchMinerSignature("/opt/site -o pool.example.com:3333", null), null, "sig: lone pool marker (no flag) -> null");
  assertEq(matchMinerSignature("chrome https://swimming-pool.example.com/blog", null), null, "sig: benign 'pool' page mention -> null");
  assertEq(matchMinerSignature("node server.js --port 3333", null), null, "sig: a service on :3333 alone -> null");
  assertEq(matchMinerSignature("gcc -O2 -o app main.c", null), null, "sig: a compiler cmd -> null");
  assertEq(matchMinerSignature("postgres: writer process", null), null, "sig: a database -> null");

  // Config-supplied extra signatures merge with the built-ins.
  assertEq(matchMinerSignature("./kdevtmpfsi run", ["kdevtmpfsi"]), "kdevtmpfsi", "sig: config extra substring matches");
  assertEq(matchMinerSignature("./kdevtmpfsi run", null), null, "sig: same string without config -> null (not a built-in)");

  assertEq(matchMinerSignature(null as any, null), null, "sig: null text -> null (no throw)");
  assertEq(matchMinerSignature("", null), null, "sig: empty -> null");
}

// ── isSuspiciousExePath ───────────────────────────────────────────────────────
section("isSuspiciousExePath");
{
  assert(isSuspiciousExePath("/tmp/xmrig"), "path: /tmp -> suspicious");
  assert(isSuspiciousExePath("/var/tmp/miner"), "path: /var/tmp -> suspicious");
  assert(isSuspiciousExePath("/dev/shm/x"), "path: /dev/shm -> suspicious");
  assert(isSuspiciousExePath("/home/user/.cache/kworker"), "path: hidden dir -> suspicious");
  assert(isSuspiciousExePath("/tmp/xmrig (deleted)"), "path: (deleted) inode -> suspicious");
  assert(isSuspiciousExePath("/usr/bin/.hidden"), "path: hidden executable -> suspicious");

  assertEq(isSuspiciousExePath("/usr/bin/node"), false, "path: /usr/bin -> benign");
  assertEq(isSuspiciousExePath("/opt/app/bin/server"), false, "path: /opt -> benign");
  assertEq(isSuspiciousExePath("/usr/lib/postgresql/16/bin/postgres"), false, "path: postgres -> benign");
  assertEq(isSuspiciousExePath("C:\\Program Files\\App\\app.exe"), false, "path: Windows program files -> benign");
  assertEq(isSuspiciousExePath("/tmpfoo/bin/x"), false, "path: /tmpfoo (not /tmp/) -> benign");
  assertEq(isSuspiciousExePath(null as any), false, "path: null -> false (no throw)");
  assertEq(isSuspiciousExePath(""), false, "path: empty -> false");

  // Windows staging dirs (backslash paths) — the rule was dead off-Linux before.
  assert(isSuspiciousExePath("C:\\Windows\\Temp\\xmrig.exe"), "path: C:\\Windows\\Temp -> suspicious");
  assert(isSuspiciousExePath("C:\\Users\\bob\\AppData\\Local\\Temp\\m.exe"), "path: user %TEMP% -> suspicious");
  assert(isSuspiciousExePath("C:\\Users\\Public\\miner.exe"), "path: C:\\Users\\Public -> suspicious");
  assertEq(isSuspiciousExePath("C:\\Windows\\System32\\svchost.exe"), false, "path: System32 -> benign");
  assertEq(isSuspiciousExePath("C:\\Program Files (x86)\\Vendor\\app.exe"), false, "path: Program Files (x86) -> benign");
}

// ── firstAbsPath (macOS exe path from `ps command=`) ──────────────────────────
section("firstAbsPath");
{
  assertEq(firstAbsPath("/tmp/.x/xmrig --pool stratum+tcp://x -u y"), "/tmp/.x/xmrig",
    "firstAbsPath: leading absolute path extracted from a macOS command line");
  assertEq(firstAbsPath("/usr/bin/node server.js"), "/usr/bin/node", "firstAbsPath: benign absolute path");
  assertEq(firstAbsPath("worker --flag"), null, "firstAbsPath: a relative/non-path first token -> null");
  assertEq(firstAbsPath(""), null, "firstAbsPath: empty -> null");
  assertEq(firstAbsPath(null as any), null, "firstAbsPath: null -> null (no throw)");
  // End-to-end: a dropped macOS miner's cmd → exe → suspicious.
  assert(isSuspiciousExePath(firstAbsPath("/tmp/.hidden/kdevtmpfsi -o pool") as any),
    "firstAbsPath + isSuspiciousExePath: a /tmp macOS miner path is flagged");
}

// ── classifyProcess (precedence) ──────────────────────────────────────────────
section("classifyProcess precedence");
{
  const opts = { signatures: [], cpuThreshold: 85, sustainedSamples: 3 };

  // 1. Signature fires REGARDLESS of CPU (even at 0%).
  const sig = classifyProcess({ name: "xmrig", cmd: "xmrig -o x", exe: "/usr/bin/xmrig", cpuPercent: 1, streak: 0 }, opts);
  assertEq(sig.reason, "signature", "classify: signature match -> reason signature");
  assertEq(sig.level, "warning", "classify: signature -> warning");
  assertEq(sig.matchedSignature, "xmrig", "classify: matchedSignature carried");

  // 2. Sustained high CPU from a suspicious path.
  const sus = classifyProcess({ name: "worker", cmd: "./worker", exe: "/tmp/worker", cpuPercent: 99, streak: 3 }, opts);
  assertEq(sus.reason, "sustained-cpu-suspicious-path", "classify: sustained + suspicious path -> reason");
  assertEq(sus.level, "warning", "classify: sustained -> warning");

  // 2b. The same rule now fires cross-platform (was Linux-only): a Windows %TEMP%
  // miner and a macOS /tmp miner both classify as sustained-cpu-suspicious-path.
  const win = classifyProcess({ name: "svc", cmd: null, exe: "C:\\Users\\bob\\AppData\\Local\\Temp\\svc.exe", cpuPercent: 97, streak: 5 }, opts);
  assertEq(win?.reason, "sustained-cpu-suspicious-path", "classify: Windows %TEMP% miner -> fires (no longer dead off-Linux)");
  const mac = classifyProcess({ name: "kdevtmpfsi", cmd: "/tmp/.x/kdevtmpfsi -o pool", exe: "/tmp/.x/kdevtmpfsi", cpuPercent: 99, streak: 4 }, opts);
  assertEq(mac?.reason, "sustained-cpu-suspicious-path", "classify: macOS /tmp miner -> fires");

  // 3. FP-avoidance: sustained high CPU on a BENIGN path -> NO EVENT.
  assertEq(classifyProcess({ name: "gcc", cmd: "gcc -O2", exe: "/usr/bin/gcc", cpuPercent: 100, streak: 10 }, opts), null,
    "classify: sustained high CPU on benign path -> null (FP avoidance)");
  assertEq(classifyProcess({ name: "postgres", cmd: "postgres", exe: "/usr/lib/postgresql/16/bin/postgres", cpuPercent: 98, streak: 20 }, opts), null,
    "classify: busy database -> null");

  // Streak below the sustained threshold -> no event even on a suspicious path.
  assertEq(classifyProcess({ name: "x", cmd: "./x", exe: "/tmp/x", cpuPercent: 99, streak: 2 }, opts), null,
    "classify: suspicious path but streak < sustainedSamples -> null");
  // CPU below threshold -> no event even on a suspicious path with a long streak.
  assertEq(classifyProcess({ name: "x", cmd: "./x", exe: "/tmp/x", cpuPercent: 40, streak: 9 }, opts), null,
    "classify: suspicious path but CPU < threshold -> null");

  // Signature BEATS sustained (precedence) — a miner in /tmp reports 'signature'.
  const both = classifyProcess({ name: "xmrig", cmd: "xmrig", exe: "/tmp/xmrig", cpuPercent: 99, streak: 5 }, opts);
  assertEq(both.reason, "signature", "classify: signature takes precedence over sustained");

  assertEq(classifyProcess(null as any, opts), null, "classify: null proc -> null (no throw)");
}

// ── parseWinPerfCsv ───────────────────────────────────────────────────────────
section("parseWinPerfCsv");
{
  const csv = [
    '"Name","IDProcess","PercentProcessorTime"',
    '"xmrig","4321","99"',
    '"chrome","1000","5"',
    '"System","4","0"',
  ].join("\r\n");
  const rows = parseWinPerfCsv(csv);
  assertEq(rows.length, 3, "winperf: 3 data rows parsed");
  assertEq(rows[0].name, "xmrig", "winperf: name column");
  assertEq(rows[0].pid, 4321, "winperf: IDProcess column");
  assertEq(rows[0].cpuPercent, 99, "winperf: PercentProcessorTime is a direct percent");
  assertEq(rows[1].cpuPercent, 5, "winperf: second row cpu");
  assertEq(parseWinPerfCsv("").length, 0, "winperf: empty -> []");
  assertEq(parseWinPerfCsv(null as any).length, 0, "winperf: null -> [] (no throw)");
  // parseCsvLine handles quoted fields + doubled-quote escape.
  assertEq(parseCsvLine('"a","b,c","d""e"'), ["a", "b,c", 'd"e'], "csv: quoted fields + escape");
}

// ── parsePsCpu ────────────────────────────────────────────────────────────────
section("parsePsCpu");
{
  const text = [
    "4321 99.0 xmrig /tmp/xmrig -o pool.foo:3333",
    " 1000 3.5 bash -bash",
    "  50 0.0 kthreadd",
    "garbage line",
  ].join("\n");
  const rows = parsePsCpu(text);
  assertEq(rows.length, 3, "pscpu: 3 rows parsed (garbage skipped)");
  assertEq(rows[0].pid, 4321, "pscpu: pid parsed");
  assertEq(rows[0].cpuPercent, 99, "pscpu: pcpu is a direct percent");
  assertEq(rows[0].comm, "xmrig", "pscpu: comm parsed");
  assert(/pool\.foo:3333/.test(rows[0].command), "pscpu: full command captured");
  assertEq(rows[2].command, "kthreadd", "pscpu: command falls back to comm when no argv");
  assertEq(parsePsCpu(null as any).length, 0, "pscpu: null -> [] (no throw)");
}

// ── Linux lifecycle: seed silent -> signature detection + dedupe ──────────────
section("Linux lifecycle: seed silent, signature detection, dedupe");
{
  const h = makeCrypto({
    platform: "linux",
    procs: {
      1000: { stat: stat(1000, "node", 100, 50), cmdline: cmd("node", "server.js"), exe: "/usr/bin/node" },
      4321: { stat: stat(4321, "xmrig", 200, 100), cmdline: cmd("./xmrig", "-o", "stratum+tcp://pool.foo:3333"), exe: "/tmp/xmrig" },
    },
  });
  assertEq(h.p.isPollDriven(), true, "linux: isPollDriven true");
  assertEq(h.p.start(), "cryptomine-poll", "linux: start() -> cryptomine-poll");
  assertEq(h.p.getSource(), "cryptomine-poll", "linux: getSource cryptomine-poll");
  assert(h.logs.some((l) => /\/proc/.test(l)), "linux: start logs the /proc source");

  h.p.poll(); // seed (silent)
  assertEq(detections(h).length, 0, "linux: first poll emits nothing (baseline seed)");
  assert(h.p.isSeeded(), "linux: seeded after first poll");
  assert(h.logs.some((l) => /baseline established/.test(l)), "linux: baseline logged");
  assert(h.p.trackedPids() >= 2, "linux: snapshot seeded the pid set");

  h.p.poll(); // diff — the miner signature fires (CPU-independent)
  const det = detections(h);
  assertEq(det.length, 1, "linux: exactly one detection for the miner");
  assertEq(det[0].source, "cryptominer", "linux: event source cryptominer");
  assertEq(det[0].category, "cryptominer", "linux: event category cryptominer");
  assertEq(det[0].level, "warning", "linux: event level warning");
  assertEq(det[0].metadata.pid, 4321, "linux: event carries the pid");
  assertEq(det[0].metadata.reason, "signature", "linux: reason signature");
  assertEq(det[0].metadata.mitre.techniqueId, "T1496", "linux: mitre T1496");
  assertEq(det[0].metadata.mitre.techniqueName, TECHNIQUE_NAME, "linux: mitre techniqueName");
  assert(det[0].metadata.matchedSignature != null, "linux: matchedSignature present");
  assert(/T1496/.test(det[0].message), "linux: message names the technique");
  assert(typeof det[0].timestamp === "string", "linux: event carries a timestamp");

  // Dedupe: the same miner does not re-emit on the next poll.
  h.events.length = 0;
  h.p.poll();
  assertEq(detections(h).length, 0, "linux: dedupe — same pid does not re-emit");
}

// ── Linux: sustained high CPU from a suspicious path ──────────────────────────
section("Linux: sustained high CPU from a suspicious path");
{
  const h = makeCrypto({
    platform: "linux",
    cpuThreshold: 85,
    sustainedSamples: 3,
    procs: {
      7777: { stat: stat(7777, "kworkerx", 0, 0), cmdline: cmd("./kworkerx"), exe: "/tmp/.hidden/kworkerx" },
    },
  });
  h.p.start();
  const advance = (ticks: number) => {
    h.clock.t += 60_000; // 60s per poll
    const cur = parseProcStat(h.procs[7777].stat!);
    h.procs[7777].stat = stat(7777, "kworkerx", cur.utime + ticks, 0);
    h.p.poll();
  };
  h.p.poll(); // seed
  assertEq(detections(h).length, 0, "sustained: seed silent");
  advance(6000); // poll2: ~100% -> streak 1
  assertEq(detections(h).length, 0, "sustained: streak 1 -> no event yet");
  advance(6000); // poll3: streak 2
  assertEq(detections(h).length, 0, "sustained: streak 2 -> no event yet");
  advance(6000); // poll4: streak 3 -> emit
  const det = detections(h);
  assertEq(det.length, 1, "sustained: emits once streak reaches sustainedSamples");
  assertEq(det[0].metadata.reason, "sustained-cpu-suspicious-path", "sustained: reason is sustained-cpu-suspicious-path");
  assertEq(det[0].metadata.mitre.techniqueId, "T1496", "sustained: mitre T1496");
  assert(det[0].metadata.exe != null && /kworkerx/.test(det[0].metadata.exe), "sustained: exe resolved + carried");
  assert(det[0].metadata.cpuPercent >= 85, "sustained: cpuPercent >= threshold reported");

  // Dedupe holds while it keeps mining.
  h.events.length = 0;
  advance(6000);
  assertEq(detections(h).length, 0, "sustained: dedupe — no re-emit while still mining");

  // Re-arm: CPU drops to idle (streak resets), then a later spike re-emits.
  h.clock.t += 60_000; h.p.poll(); // idle poll (no tick bump) -> streak 0, re-arm
  h.clock.t += 60_000; h.p.poll(); // idle
  assertEq(detections(h).length, 0, "sustained: idle produces nothing");
  h.events.length = 0;
  advance(6000); advance(6000); advance(6000); // climb again to streak 3
  assert(detections(h).length >= 1, "sustained: re-arms and re-emits after dropping out");
}

// ── FP avoidance: a busy compiler on a BENIGN path never emits ────────────────
section("FP avoidance: sustained high CPU on a benign path emits nothing");
{
  const h = makeCrypto({
    platform: "linux",
    cpuThreshold: 85,
    sustainedSamples: 3,
    procs: {
      2222: { stat: stat(2222, "cc1plus", 0, 0), cmdline: cmd("/usr/bin/cc1plus", "-O2", "big.cpp"), exe: "/usr/bin/cc1plus" },
    },
  });
  h.p.start();
  h.p.poll(); // seed
  for (let i = 0; i < 8; i++) {
    h.clock.t += 60_000;
    const cur = parseProcStat(h.procs[2222].stat!);
    h.procs[2222].stat = stat(2222, "cc1plus", cur.utime + 6000, 0); // pinned at ~100%
    h.p.poll();
  }
  assertEq(detections(h).length, 0, "fp: a compiler at 100% CPU on /usr/bin never emits");
  assertEq(h.p.alertedPids(), 0, "fp: nothing armed for the benign process");
}

// ── Rate limiting ─────────────────────────────────────────────────────────────
section("Rate limiting");
{
  const procs: Record<number, ProcRec> = {};
  for (let i = 0; i < 6; i++) {
    const pid = 5000 + i;
    procs[pid] = { stat: stat(pid, "xmrig", 10, 5), cmdline: cmd("./xmrig", "-o", "x"), exe: "/tmp/xmrig" };
  }
  const h = makeCrypto({ platform: "linux", maxEventsPerSec: 2, procs });
  h.p.start();
  h.p.poll(); // seed
  h.p.poll(); // 6 miners match signature -> only 2 emit, the rest summarized
  assertEq(detections(h).length, 2, "rate-limit: at most 2 detections/sec");
  assert(dropSummaries(h).length >= 1, "rate-limit: a drop-count summary is emitted");
  assertEq(dropSummaries(h)[0].source, "cryptominer", "rate-limit: drop summary source cryptominer");
  assertEq(dropSummaries(h)[0].category, "cryptominer", "rate-limit: drop summary category cryptominer");
}

// ── Windows lifecycle: signature match on Name ────────────────────────────────
section("Windows lifecycle: perf CSV + Name signature");
{
  const base = [
    '"Name","IDProcess","PercentProcessorTime"',
    '"chrome","1000","5"',
  ].join("\r\n");
  const withMiner = [
    '"Name","IDProcess","PercentProcessorTime"',
    '"chrome","1000","5"',
    '"xmrig","4321","99"',
  ].join("\r\n");
  const h = makeCrypto({ platform: "win32", exec: { "PerfFormattedData": base } });
  assertEq(h.p.start(), "cryptomine-poll", "win: start -> cryptomine-poll");
  assert(h.logs.some((l) => /PerfFormattedData|Name match/.test(l)), "win: start logs the perf source");
  h.p.poll(); // seed
  assertEq(detections(h).length, 0, "win: seed silent");
  h.execMap["PerfFormattedData"] = withMiner;
  h.p.poll();
  const det = detections(h);
  assertEq(det.length, 1, "win: one detection for the miner Name");
  assertEq(det[0].metadata.reason, "signature", "win: reason signature (Name match)");
  assertEq(det[0].metadata.pid, 4321, "win: pid from IDProcess");
  assertEq(det[0].metadata.mitre.techniqueId, "T1496", "win: mitre T1496");
}

// ── macOS lifecycle: ps pcpu + comm/command signature ─────────────────────────
section("macOS lifecycle: ps pcpu + comm signature");
{
  const base = "1000 3.0 bash -bash\n50 0.0 kthreadd";
  const withMiner = "1000 3.0 bash -bash\n4321 97.0 xmrig /tmp/xmrig -o stratum+tcp://pool.foo:3333";
  const h = makeCrypto({ platform: "darwin", exec: { "ps -A": base } });
  h.p.start();
  assert(h.logs.some((l) => /ps -A|pcpu/.test(l)), "macos: start logs the ps source");
  h.p.poll(); // seed
  assertEq(detections(h).length, 0, "macos: seed silent");
  h.execMap["ps -A"] = withMiner;
  h.p.poll();
  const det = detections(h);
  assertEq(det.length, 1, "macos: one detection for the miner");
  assertEq(det[0].metadata.reason, "signature", "macos: reason signature");
  assertEq(det[0].metadata.mitre.techniqueId, "T1496", "macos: mitre T1496");
}

// ── Defaults + introspection ──────────────────────────────────────────────────
section("Defaults + introspection");
{
  assertEq(DEFAULT_CPU_THRESHOLD, 85, "default: cpuThreshold 85");
  assertEq(DEFAULT_SUSTAINED_SAMPLES, 3, "default: sustainedSamples 3");
  assertEq(TECHNIQUE_ID, "T1496", "default: technique id T1496");
  const h = makeCrypto({ platform: "linux" });
  assertEq(h.p.cpuThreshold(), 85, "introspect: cpuThreshold default");
  assertEq(h.p.sustainedSamples(), 3, "introspect: sustainedSamples default");
  assertEq(h.p.pollSecs(), 60, "introspect: pollSecs default 60");
  // A clamped/invalid threshold falls back to the default.
  const h2 = makeCrypto({ platform: "linux", cpuThreshold: 0, sustainedSamples: 0 });
  assertEq(h2.p.cpuThreshold(), 85, "introspect: invalid cpuThreshold -> default");
  assertEq(h2.p.sustainedSamples(), 3, "introspect: invalid sustainedSamples -> default");
}

// ── No pre-detection dependency ───────────────────────────────────────────────
section("No evalProcess / pre-detection feed");
{
  const events: any[] = [];
  const p = createCryptoMine({
    platform: "linux",
    now: () => BASE,
    emit: (ev: any) => events.push(ev),
    readdirSync: () => ["4321"],
    readFileSync: (path: string) => {
      if (/\/stat$/.test(path)) return stat(4321, "xmrig", 10, 5);
      if (/\/cmdline$/.test(path)) return cmd("./xmrig");
      throw new Error("ENOENT");
    },
    exec: () => "/tmp/xmrig",
    existsSync: () => true,
  });
  p.start();
  p.poll();
  p.poll();
  assert(!events.some((e) => e.source === "pre-detection"), "no-predetect: never emits pre-detection events");
  assert(events.every((e) => e.source === undefined || e.source === "cryptominer"), "no-predetect: only cryptominer-source events");
}

// ── Resilience ────────────────────────────────────────────────────────────────
section("Resilience — throwing / empty exec + garbage isolated");
{
  // Empty /proc never throws and emits nothing.
  const h = makeCrypto({ platform: "linux", procs: {} });
  let threw = false;
  try {
    h.p.start();
    h.p.poll();
    h.p.poll();
    h.p.enumerate();
    h.p.stop();
  } catch { threw = true; }
  assert(!threw, "resilience: empty /proc never throws out of poll()/enumerate()");
  assertEq(detections(h).length, 0, "resilience: no spurious detections");
  assertEq(h.p.isSeeded(), false, "resilience: stop() clears the seeded flag");
  assertEq(h.p.trackedPids(), 0, "resilience: stop() clears the snapshot");

  // A throwing exec/readdir is caught.
  const events: any[] = [];
  const bad = createCryptoMine({
    platform: "linux",
    emit: (ev: any) => events.push(ev),
    log: () => {},
    readdirSync: () => { throw new Error("readdir blew up"); },
    readFileSync: () => { throw new Error("read blew up"); },
    exec: () => { throw new Error("exec blew up"); },
  });
  let threw2 = false;
  try { bad.start(); bad.poll(); bad.poll(); } catch { threw2 = true; }
  assert(!threw2, "resilience: throwing collaborators are isolated");

  // Unknown platform -> no source, no throw, no events.
  const other = makeCrypto({ platform: "freebsd" });
  let threw3 = false;
  try { other.p.start(); other.p.poll(); other.p.poll(); } catch { threw3 = true; }
  assert(!threw3, "resilience: unknown platform never throws");
  assertEq(detections(other).length, 0, "resilience: unknown platform emits nothing");

  // Garbage into the pure functions never throws.
  let threw4 = false;
  try {
    parseProcStat(null as any);
    computeCpuPercent(null as any, null as any, null as any, null as any);
    matchMinerSignature(null as any, null as any);
    isSuspiciousExePath(null as any);
    classifyProcess(null as any, {} as any);
    parseWinPerfCsv(null as any);
    parsePsCpu(undefined as any);
    parseCsvLine(null as any);
  } catch { threw4 = true; }
  assert(!threw4, "resilience: pure functions tolerate null/garbage");
}

// ── Summary ───────────────────────────────────────────────────────────────────
console.log(`\n${"═".repeat(60)}`);
console.log(`Cryptominer-monitor tests: ${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log("\nFailures:");
  for (const f of failures) console.log(`  ❌ ${f}`);
  process.exit(1);
}
console.log("All cryptominer-monitor tests passed ✅");

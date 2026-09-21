/**
 * agent-winsys — Windows system facts without wmic.
 *
 * The agent core read CPU load, disk usage and the process list from wmic,
 * which is absent from Windows 11 24H2 and Windows Server 2025. Each caller
 * swallowed the failure and answered 0% / 0% / no processes, so on a current
 * build the process monitor and the SCA `p:` rules saw an empty host, a live
 * `processes` query returned nothing, and the heartbeat's metrics were not
 * measurements. agent/exsiem-winsys.js reads the three facts from
 * Get-CimInstance first, wmic second, and says so once when neither answers.
 *
 * Here: the scripts and the argument shape (-EncodedCommand, so no shell can
 * rewrite them), every parser on recorded output, the CPU arithmetic, the
 * fallback order and the once-per-fact warning with an injected exec, the
 * source pins that keep wmic out of the core, and — on the Windows lane — the
 * real thing against a host that no longer ships wmic.
 */
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { onlyOn } from "./_platform";
import { RUNTIME_JS } from "../server/agentInstaller";

const require_ = createRequire(import.meta.url);
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const winsys = require_("../agent/exsiem-winsys.js");

let passed = 0;
const failures: string[] = [];
function ok(cond: unknown, name: string, detail?: string) {
  if (cond) { passed++; console.log(`  ✓ ${name}`); }
  else { failures.push(name + (detail ? ` — ${detail}` : "")); console.log(`  ✗ ${name}${detail ? ` — ${detail}` : ""}`); }
}
function eq(name: string, actual: unknown, expected: unknown) {
  ok(JSON.stringify(actual) === JSON.stringify(expected), name, `got ${JSON.stringify(actual)}, expected ${JSON.stringify(expected)}`);
}

// ── 1. The scripts, and how they travel ──────────────────────────────────────
console.log("\n1. the scripts and the argument shape");
{
  const { PS_PROCESSES, PS_DISKS, WMIC_PROCESSES_ARGS, WMIC_DISKS_ARGS, powerShellArgs, encodePowerShell, powerShellPath } = winsys;
  ok(/Get-CimInstance -ClassName Win32_Process\b/.test(PS_PROCESSES), "processes come from Get-CimInstance Win32_Process");
  ok(/Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3'/.test(PS_DISKS), "disks are the fixed ones (DriveType=3): the spool lives on one of those");
  for (const [name, script] of [["processes", PS_PROCESSES], ["disks", PS_DISKS]] as const) {
    ok(!/\bwmic\b/i.test(script), `${name}: the script never mentions wmic`);
    ok(/\[Console\]::OutputEncoding = \[System\.Text\.Encoding\]::UTF8/.test(script), `${name}: stdout is UTF-8, so a non-ASCII path survives the OEM code page`);
    ok(/SilentlyContinue/.test(script), `${name}: a class that cannot be read prints nothing rather than an error dialogue`);
    ok(/"`t"/.test(script), `${name}: records are tab-separated`);
  }
  ok(/CommandLine[\s\S]*ExecutablePath[\s\S]*\$_\.Name/.test(PS_PROCESSES), "a process with no command line falls back to its path, then its name (System, smss.exe)");
  ok(/-replace '\[\\r\\n\\t\]', ' '/.test(PS_PROCESSES), "CR, LF and TAB inside a command line are replaced, so one record is one line");

  const args = powerShellArgs(PS_PROCESSES);
  eq("the arguments are -NoProfile -NonInteractive -EncodedCommand <b64>", args.slice(0, 3), ["-NoProfile", "-NonInteractive", "-EncodedCommand"]);
  eq("…and the encoding is UTF-16LE base64, which is what -EncodedCommand reads", Buffer.from(args[3], "base64").toString("utf16le"), PS_PROCESSES);
  eq("encodePowerShell round-trips", Buffer.from(encodePowerShell("Get-Date"), "base64").toString("utf16le"), "Get-Date");
  ok(/powershell\.exe$/.test(powerShellPath()), `the interpreter is powershell.exe (${powerShellPath()})`);
  eq("the wmic fallback for processes is the command the core used to run", WMIC_PROCESSES_ARGS, ["process", "get", "processid,commandline", "/format:csv"]);
  eq("…and for disks", WMIC_DISKS_ARGS, ["logicaldisk", "get", "size,freespace,caption", "/format:csv"]);
}

// ── 2. Parsers on recorded output ────────────────────────────────────────────
console.log("\n2. the tab-separated parsers");
{
  const { parseProcessLines, parseDiskLines } = winsys;
  const recorded = [
    "0\tSystem Idle Process",
    "4\tSystem",
    "1234\t\"C:\\Program Files\\ExSIEM Agent\\ExSIEMAgent.exe\" --service",
    "2048\tpowershell.exe -NoProfile -Command \"Get-Date, 'a,b'\"",
    "not a pid\tignored",
    "",
    "3000\t",
  ].join("\r\n") + "\r\n";
  const procs = parseProcessLines(recorded);
  eq("pids are read, pid 0 and non-numeric lines are dropped", procs.map((p: any) => p.pid), [4, 1234, 2048, 3000]);
  eq("a command line keeps its quotes and commas", procs[1].cmd, "\"C:\\Program Files\\ExSIEM Agent\\ExSIEMAgent.exe\" --service");
  eq("…and its embedded quoted commas", procs[2].cmd, "powershell.exe -NoProfile -Command \"Get-Date, 'a,b'\"");
  eq("an empty command line is an empty string, not undefined", procs[3].cmd, "");
  eq("no record at all is null, which sends the caller to the next source", parseProcessLines(""), null);
  eq("…so is output with nothing parseable", parseProcessLines("Access denied\r\n"), null);

  const disks = parseDiskLines("C:\t53687091200\t255000000000\r\nD:\t\t\r\nE:\t1000\t2000\r\n");
  eq("fixed disks are summed, a row without a size is skipped", disks, { free: 53687092200, size: 255000002000 });
  eq("percent used is rounded and bounded", winsys.percentUsed({ free: 25, size: 100 }), 75);
  eq("…100% when nothing is free", winsys.percentUsed({ free: 0, size: 100 }), 100);
  eq("…0 for no totals", winsys.percentUsed(null), 0);
  eq("no disk row is null", parseDiskLines("\r\n"), null);
}

console.log("\n3. the wmic fallback parsers, on wmic's own CSV");
{
  const { parseWmicProcessCsv, parseWmicDiskCsv } = winsys;
  // wmic ends lines with \r\r\n and prints the properties alphabetically after
  // a Node column: Node,CommandLine,ProcessId.
  const procCsv = "\r\r\nNode,CommandLine,ProcessId\r\r\nHOST,,4\r\r\nHOST,\"C:\\a b\\x.exe\" --flag,1234\r\r\nHOST,cmd /c echo a,b,2048\r\r\n";
  const procs = parseWmicProcessCsv(procCsv);
  eq("pid is the last field", procs.map((p: any) => p.pid), [4, 1234, 2048]);
  eq("the command line is everything between, commas included", procs[2].cmd, "cmd /c echo a,b");
  eq("garbage is null", parseWmicProcessCsv("wmic is not recognized"), null);

  const diskCsv = "\r\r\nNode,Caption,FreeSpace,Size\r\r\nHOST,C:,50,200\r\r\nHOST,D:,,\r\r\nHOST,E:,10,100\r\r\n";
  eq("FreeSpace and Size are located by the header's names", parseWmicDiskCsv(diskCsv), { free: 60, size: 300 });
  // The defect the header lookup was written for: columns in another order.
  const reordered = "Node,Size,FreeSpace,Caption\r\r\nHOST,200,50,C:\r\r\n";
  eq("…so a reordered header still reads the right columns", parseWmicDiskCsv(reordered), { free: 50, size: 200 });
  eq("no disk row is null", parseWmicDiskCsv("Node,Caption,FreeSpace,Size\r\r\n"), null);
}

console.log("\n4. CPU from two samples of os.cpus()");
{
  const { cpuSample, cpuPercentBetween } = winsys;
  const t = (user: number, idle: number) => ({ times: { user, nice: 0, sys: 0, idle, irq: 0 } });
  const a = cpuSample([t(100, 900), t(200, 800)]);
  eq("a sample sums every CPU's counters", a, { idle: 1700, total: 2000 });
  const b = cpuSample([t(300, 1000), t(400, 1000)]);
  eq("the percentage is the busy share of the elapsed ticks", cpuPercentBetween(a, b), 57);
  eq("no elapsed ticks is 0, not NaN", cpuPercentBetween(a, a), 0);
  eq("no previous sample is 0", cpuPercentBetween(null, b), 0);
  eq("counters that went backwards clamp to 0", cpuPercentBetween(b, a), 0);
  eq("an empty cpu list is a zero sample", cpuSample([]), { idle: 0, total: 0 });
}

// ── 5. The fallback order, with an injected exec ─────────────────────────────
console.log("\n5. Get-CimInstance first, wmic second, then say so once");
{
  const calls: Array<{ file: string; args: string[] }> = [];
  const warnings: string[] = [];
  const cimOut = "1234\tC:\\x.exe\r\n";
  const wmicOut = "Node,CommandLine,ProcessId\r\r\nHOST,C:\\y.exe,5678\r\r\n";
  const make = (behaviour: (file: string, args: string[]) => string) => winsys.createWinSys({
    exec: (file: string, args: string[]) => { calls.push({ file, args }); return behaviour(file, args); },
    warn: (m: string) => warnings.push(m),
    cpus: () => [],
    diskCacheMs: 0,
  });

  const cim = make(() => cimOut);
  eq("PowerShell answers → its records", cim.listProcesses(), [{ pid: 1234, cmd: "C:\\x.exe" }]);
  eq("…and wmic is never run", calls.map((c) => c.file), [winsys.powerShellPath()]);
  ok(calls[0].args[2] === "-EncodedCommand" && Buffer.from(calls[0].args[3], "base64").toString("utf16le") === winsys.PS_PROCESSES,
    "…the encoded script is exactly PS_PROCESSES");

  calls.length = 0;
  const enoent = (): string => { const e: any = new Error("spawn powershell.exe ENOENT"); e.code = "ENOENT"; throw e; };
  const fallback = make((file) => (/powershell/.test(file) ? enoent() : wmicOut));
  eq("PowerShell missing → wmic's records", fallback.listProcesses(), [{ pid: 5678, cmd: "C:\\y.exe" }]);
  eq("…in that order", calls.map((c) => c.file), [winsys.powerShellPath(), "wmic"]);
  eq("…with the arguments the core used to pass", calls[1].args, winsys.WMIC_PROCESSES_ARGS);
  eq("a source that answered is not a warning", warnings, []);

  calls.length = 0;
  const nothing = make(() => enoent());
  eq("neither answers → an empty list, never a throw", nothing.listProcesses(), []);
  eq("…0% disk", nothing.diskPercent(), 0);
  nothing.listProcesses(); nothing.listProcesses(); nothing.diskPercent();
  eq("…and ONE warning per fact however often it is asked", warnings.length, 2);
  ok(/^processes: neither Get-CimInstance nor wmic answered \(PowerShell not found; wmic not found\); reported as unknown/.test(warnings[0]),
    `…naming both failures (${warnings[0]})`);
  ok(/^disks: /.test(warnings[1]), `…per fact (${warnings[1]})`);

  // Empty output is a failed source too: a Windows host always has processes.
  calls.length = 0; warnings.length = 0;
  const empty = make((file) => (/powershell/.test(file) ? "" : wmicOut));
  eq("PowerShell printing nothing → wmic is tried", empty.listProcesses().map((p: any) => p.pid), [5678]);
  eq("…because 'no record' is not a measurement", calls.length, 2);

  // The disk figure is cached: one PowerShell start per window, not per tick.
  calls.length = 0;
  let clock = 1_000_000;
  const cached = winsys.createWinSys({
    exec: (file: string, args: string[]) => { calls.push({ file, args }); return "C:\t25\t100\r\n"; },
    warn: (m: string) => warnings.push(m), now: () => clock, diskCacheMs: 60_000, cpus: () => [],
  });
  eq("disk percent from the fixed disks", cached.diskPercent(), 75);
  clock += 30_000; cached.diskPercent();
  eq("a second call inside the window does not start PowerShell again", calls.length, 1);
  clock += 31_000; cached.diskPercent();
  eq("…and one past it does", calls.length, 2);

  // CPU never starts a process.
  calls.length = 0;
  let cpuTimes = { user: 100, nice: 0, sys: 0, idle: 900, irq: 0 };
  const cpu = winsys.createWinSys({ exec: () => { throw new Error("must not exec"); }, cpus: () => [{ times: cpuTimes }], warn: () => {} });
  eq("the first CPU reading is 0 (nothing to compare with)", cpu.cpuPercent(), 0);
  cpuTimes = { user: 400, nice: 0, sys: 100, idle: 1400, irq: 0 };
  eq("the second is the busy share since the first (400 busy of 900 elapsed)", cpu.cpuPercent(), 44);
  eq("…without a single exec", calls.length, 0);
}

// ── 6. Source pins: the core no longer shells out to wmic ────────────────────
console.log("\n6. the core, the live-query default and the bundle registry go through it");
{
  const src = (p: string) => readFileSync(join(ROOT, p), "utf8");
  const core = src("agent/exsiem-agent.js");
  const lq = src("agent/exsiem-livequery.js");
  const collect = src("agent/exsiem-agent-collect.js");
  const WMIC_CMD = /["'`]wmic\s/;
  ok(!WMIC_CMD.test(core), "exsiem-agent.js runs no wmic command");
  ok(!WMIC_CMD.test(lq), "exsiem-livequery.js runs no wmic command");
  ok(!WMIC_CMD.test(collect), "exsiem-agent-collect.js runs no wmic command");
  ok(/require\("\.\/exsiem-winsys"\)/.test(core), "the core requires exsiem-winsys");
  ok(/require\("\.\/exsiem-winsys"\)/.test(lq), "…so does the live-query default process lister");
  ok(RUNTIME_JS.includes("exsiem-winsys.js"), "exsiem-winsys.js is shipped (RUNTIME_JS)");
  const selfprotect = /SELFPROTECT_RUNTIME_FILES = \[([\s\S]*?)\];/.exec(core);
  ok(!!selfprotect && /"exsiem-winsys\.js"/.test(selfprotect[1]), "…and self-protection watches it");
  // The three call sites, by shape.
  ok(/function getCpuPercent\(\) \{[\s\S]*?winSys\(\)\.cpuPercent\(\)/.test(core), "getCpuPercent (win32) reads os.cpus() through winsys");
  ok(/function getDiskPercent\(\) \{[\s\S]*?winSys\(\)\.diskPercent\(\)/.test(core), "getDiskPercent (win32) reads the fixed disks through winsys");
  ok(/function listProcesses\(\) \{[\s\S]*?winSys\(\)\.listProcesses\(\)/.test(core), "listProcesses (win32) reads Win32_Process through winsys");
  const readme = src("agent/README.md");
  ok(/Get-CimInstance[^\n]*\bwmic\b[^\n]*fallback|wmic[^\n]*fallback[^\n]*Get-CimInstance|\[winsys\]/.test(readme),
    "agent/README.md describes the order and the [winsys] warning, not a fallback that did not exist");
}

// ── 7. The real thing, on the Windows lane ───────────────────────────────────
if (onlyOn("win32", "Get-CimInstance answers for processes, disks and CPU on a real Windows host")) {
  console.log("\n7. a real Windows host (windows-latest no longer ships wmic)");
  const files: string[] = [];
  const warnings: string[] = [];
  const real = winsys.createWinSys({
    exec: (file: string, args: string[], timeoutMs: number) => {
      files.push(file);
      return execFileSync(file, args, { encoding: "utf8", timeout: timeoutMs, windowsHide: true, stdio: ["ignore", "pipe", "ignore"], maxBuffer: 16 * 1024 * 1024 });
    },
    warn: (m: string) => warnings.push(m),
  });
  const procs = real.listProcesses();
  ok(procs.length >= 10, `the process list is populated (${procs.length})`);
  const me = procs.find((p: any) => p.pid === process.pid);
  ok(!!me, `…and carries this very process (pid ${process.pid})`);
  ok(!!me && /node/i.test(me.cmd), `…with its command line (${me?.cmd.slice(0, 120)})`);
  const disk = real.diskPercent();
  ok(disk > 0 && disk < 100, `the fixed disks are ${disk}% used — a measurement, not the 0 of a failed source`);
  eq("the first CPU reading is 0", real.cpuPercent(), 0);
  const until = Date.now() + 300; while (Date.now() < until) { /* burn a little */ }
  const cpu = real.cpuPercent();
  ok(cpu >= 0 && cpu <= 100, `the second CPU reading is a percentage (${cpu}%)`);
  eq("every source that answered was PowerShell — wmic was never needed", [...new Set(files)], [winsys.powerShellPath()]);
  eq("…and nothing was reported as unknown", warnings, []);
}

console.log(`\n${failures.length === 0 ? "✅" : "❌"} agent-winsys: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }

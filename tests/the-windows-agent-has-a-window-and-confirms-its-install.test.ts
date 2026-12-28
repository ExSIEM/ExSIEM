/** ExSIEM — release regression test. */
/**
 * The Windows agent's setup window, its notification-area icon, and the
 * confirmation the installer now waits for — the parts that can be proven on
 * any platform (the window itself is driven on windows-latest by
 * tests/windows-agent-end-to-end.test.ts):
 *
 *   1. the REAL agent, against a stand-in ExSIEM, writes status.json with the id
 *      the server gave it and the time it answered — and the failure when the
 *      server refuses it. That file is what "confirmed" means;
 *   2. status.json can never carry a credential or the decoy layout, and is
 *      rewritten in place (so the Users-read ACL the installer sets survives);
 *   3. the icon's copy of the executable is the same image marked GUI
 *      subsystem — nothing else changes;
 *   4. the two window scripts are constants (no value is ever spliced in), fit
 *      a Windows command line, and — on Windows — parse under PowerShell;
 *   5. the installer waits for the confirmation, says so, fails when it does not
 *      come, and uninstall takes everything away.
 *
 * Run: npx tsx tests/the-windows-agent-has-a-window-and-confirms-its-install.test.ts
 */
import { createServer } from "node:http";
import { spawn, spawnSync } from "node:child_process";
import { copyFileSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync, existsSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const IS_WIN = process.platform === "win32";
let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const winui = require(join(ROOT, "agent/exsiem-winui.js"));
const sf = require(join(ROOT, "agent/exsiem-statusfile.js"));
const sea = require(join(ROOT, "agent/exsiem-agent-sea.js"));
const seaSrc = readFileSync(join(ROOT, "agent/exsiem-agent-sea.js"), "utf8");
const work = mkdtempSync(join(tmpdir(), "exsiem-winui-gate-"));

async function runAgentAgainst(answer: (path: string) => { status: number; body: string }) {
  const seen: string[] = [];
  const srv = createServer((req, res) => {
    const p = (req.url ?? "").split("?")[0];
    seen.push(`${req.method} ${p}`);
    req.resume();
    const a = answer(p);
    res.writeHead(a.status, { "content-type": "application/json" });
    res.end(a.body);
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const port = (srv.address() as any).port;
  const dir = mkdtempSync(join(work, "agent-"));
  const manifest = readFileSync(join(ROOT, "server/agentInstaller.ts"), "utf8").match(/export const RUNTIME_JS = \[([^\]]*)\]/)![1].match(/"([^"]+)"/g)!.map((s) => s.replace(/"/g, ""));
  for (const f of manifest) copyFileSync(join(ROOT, "agent", f), join(dir, f));
  const statusPath = join(dir, "status.json");
  writeFileSync(statusPath, "{}\n");
  const inoBefore = statSync(statusPath).ino;
  const child = spawn(process.execPath, ["exsiem-agent.js"], {
    cwd: dir, stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, EXSIEM_URL: `http://127.0.0.1:${port}`, EXSIEM_API_KEY: "exs_gate_status_notasecret", EXSIEM_STATUS_FILE: statusPath,
      EXSIEM_SELFUPDATE: "0", EXSIEM_SERVICE_MANAGED: "0", AGENT_HOSTNAME: "status-gate-host", ENABLE_DECOY: "true", DECOY_PORTS: "0=telnet" },
  });
  let out = ""; child.stdout!.on("data", (d) => { out += d; }); child.stderr!.on("data", (d) => { out += d; });
  let st: any = null;
  const t0 = Date.now();
  while (Date.now() - t0 < 30000) {
    await sleep(500);
    try { st = JSON.parse(readFileSync(statusPath, "utf8")); } catch { st = null; }
    if (st && (st.lastContactAt || st.lastFailure)) break;
  }
  child.kill("SIGTERM");
  await new Promise((r) => child.once("close", r));
  srv.close();
  const raw = existsSync(statusPath) ? readFileSync(statusPath, "utf8") : "";
  return { st, raw, seen, out, sameFile: existsSync(statusPath) && statSync(statusPath).ino === inoBefore };
}

try {
  console.log("\n1. the real agent writes what ExSIEM answered");
  const good = await runAgentAgainst((p) => p.startsWith("/api/agents/register")
    ? { status: 200, body: JSON.stringify({ agentId: "gate-agent-7", status: "registered" }) }
    : p.startsWith("/api/agents/config") ? { status: 200, body: JSON.stringify({ config: {} }) }
    : { status: 200, body: "{}" });
  ok(good.seen.some((s) => s === "POST /api/agents/register"), `the agent registered with the stand-in (${good.seen.slice(0, 4).join(", ")})`);
  ok(good.st?.agentId === "gate-agent-7", `status.json carries the id the server gave (${good.st?.agentId})`);
  ok(good.st?.lastContactKind === "register" && Number.isFinite(Date.parse(good.st?.lastContactAt)), `…and when the server answered (${good.st?.lastContactKind} at ${good.st?.lastContactAt})`);
  ok(good.st?.serverUrl?.startsWith("http://127.0.0.1:") && good.st?.hostname === "status-gate-host" && good.st?.schema === 1, "…its server, its hostname and the schema");
  ok(good.raw && !/exs_gate_status_notasecret|apiKey|enrollToken|decoy|canary/i.test(good.raw), "…and nothing secret, nor the decoys it armed");
  ok(good.sameFile, "the agent rewrote the installer's file in place (same file, so its Users-read ACL survives)");
  ok(sf.contactVerdict(good.st, Date.now()).connected, `contactVerdict reads it as connected (${sf.contactVerdict(good.st, Date.now()).reason})`);

  const refused = await runAgentAgainst((p) => p.startsWith("/api/agents/register") || p.startsWith("/api/agents/heartbeat")
    ? { status: 401, body: JSON.stringify({ message: "Invalid API key" }) }
    : { status: 200, body: "{}" });
  ok(!refused.st?.lastContactAt && /register/.test(String(refused.st?.lastFailure)), `a refused agent records why, not a contact (${refused.st?.lastFailure})`);
  ok(!sf.contactVerdict(refused.st, Date.now()).connected, "…and contactVerdict reads it as not connected");

  console.log("\n2. status.json cannot carry a secret");
  const f = sf.createStatusFile({ path: join(work, "s.json"), agentVersion: "1", hostname: "h", serverUrl: "https://user:pw@siem.example:8443/path?x=1" });
  f.contactOk("heartbeat", "id-1");
  const snap = JSON.parse(readFileSync(join(work, "s.json"), "utf8"));
  ok(snap.serverUrl === "https://siem.example:8443", `the server address is reduced to its origin — no user, password, path or query (${snap.serverUrl})`);
  let threw = "";
  try { const s2 = sf.createStatusFile({ path: join(work, "s2.json"), agentVersion: "1", hostname: "h", serverUrl: "" }); (s2 as any).snapshot(); const st2 = (s2 as any); st2.counters({}); } catch (e: any) { threw = e.message; }
  ok(threw === "", "ordinary writes pass the check");
  for (const k of ["apiKey", "enrollToken", "uninstallToken", "decoyPorts", "canaryPaths", "honeyTokens", "password"]) ok(sf.FORBIDDEN_KEY.test(k), `a field named ${k} would be refused`);
  ok(!sf.contactVerdict({ lastContactAt: new Date(Date.now() - 10 * 60000).toISOString() }, Date.now()).connected, "an answer ten minutes old reads as not connected");

  console.log("\n3. the icon's executable is the same image, marked GUI");
  const pe = Buffer.alloc(0x200);
  pe.write("MZ", 0, "latin1"); pe.writeUInt32LE(0x80, 0x3c); pe.write("PE\0\0", 0x80, "latin1"); pe.writeUInt16LE(0x20b, 0x80 + 24); pe.writeUInt16LE(3, 0x80 + 24 + 68);
  const gui = winui.withGuiSubsystem(pe);
  ok(winui.peSubsystem(pe) === 3 && winui.peSubsystem(gui) === 2, `console (3) becomes GUI (2) at e_lfanew+0x5C (${winui.peSubsystem(pe)} → ${winui.peSubsystem(gui)})`);
  let diff = 0; for (let i = 0; i < pe.length; i++) if (pe[i] !== gui[i]) diff++;
  ok(diff === 1 && pe.readUInt16LE(0x80 + 24 + 68) === 3, `exactly one byte differs, and the original is untouched (${diff})`);
  let refusedPe = ""; try { winui.withGuiSubsystem(Buffer.from("#!/bin/sh\n")); } catch (e: any) { refusedPe = e.message; }
  ok(/not a PE image/.test(refusedPe), `anything that is not a PE is refused (${refusedPe})`);
  if (IS_WIN) {
    const real = readFileSync(process.execPath);
    ok(winui.peSubsystem(real) === 3 && winui.peSubsystem(winui.withGuiSubsystem(real)) === 2, "this runner's node.exe: console → GUI");
  }

  console.log("\n4. the window scripts are constants that fit and parse");
  const scripts: Record<string, string> = {
    TRAY_SCRIPT: winui.TRAY_SCRIPT, SETUP_SCRIPT: winui.SETUP_SCRIPT, PS_TRAY_AUTOSTART_ON: winui.PS_TRAY_AUTOSTART_ON,
    PS_TRAY_AUTOSTART_OFF: winui.PS_TRAY_AUTOSTART_OFF, PS_ARP_REGISTER: winui.PS_ARP_REGISTER, PS_ARP_REMOVE: winui.PS_ARP_REMOVE,
    PS_REMOVE_DIR_LATER: winui.PS_REMOVE_DIR_LATER, PS_STOP_AGENT: winui.PS_STOP_AGENT, PS_RESTART_TASK: winui.PS_RESTART_TASK,
    PS_START_TRAY_AS_USER: winui.PS_START_TRAY_AS_USER,
  };
  const data = { a: "C:\\Program Files\\ExSIEM'; Write-Output PROBE; #\\ExSIEMAgent.exe", b: "https://siem.example:8443", c: "ExSIEM Agent Tray" };
  for (const [name, script] of Object.entries(scripts)) {
    let err = ""; try { sea.assertNoDataInScript(script, data); } catch (e: any) { err = e.message; }
    ok(!err && !/\$\{/.test(script), `${name} holds no data (values arrive as $env:)`);
    const cmdLen = ["powershell.exe", "-STA", ...sea.powerShellArgs(script)].join(" ").length;
    ok(cmdLen < 32000, `${name} fits a Windows command line (${cmdLen} of 32767 characters)`);
  }
  ok(!/New-Item[^\n]*RUNKEY/.test(winui.PS_TRAY_AUTOSTART_ON), "the Run key is written with Set-ItemProperty, never New-Item -Force (which would wipe every other autostart)");
  ok(/\[System\.IO\.File\]::ReadAllText|Get-Content -LiteralPath \$statusPath/.test(winui.TRAY_SCRIPT), "the icon reads status.json by its full path");
  ok(/Verb RunAs/.test(winui.TRAY_SCRIPT) && /'--status'/.test(winui.TRAY_SCRIPT) && /'--restart'/.test(winui.TRAY_SCRIPT), "its two Administrator actions go through the UAC prompt");
  ok(/\^https\?:\/\//.test(winui.TRAY_SCRIPT) && /\^https\?:\/\//.test(winui.SETUP_SCRIPT), "Open ExSIEM starts only an http(s) address");
  if (IS_WIN) {
    for (const [name, script] of Object.entries(scripts)) {
      const parse = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command",
        "$e = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($env:EXSIEM_GATE_SCRIPT, [ref]$null, [ref]$e); if ($e.Count) { $e | % { $_.Message }; exit 1 }"],
        { encoding: "utf8", env: { ...process.env, EXSIEM_GATE_SCRIPT: script } });
      ok(parse.status === 0, `${name} parses under Windows PowerShell${parse.status ? `: ${(parse.stdout + parse.stderr).trim().slice(0, 200)}` : ""}`);
    }
  }

  console.log("\n5. the installer waits for the confirmation, and uninstall takes everything");
  ok(/await step\("Confirming with ExSIEM"\)/.test(seaSrc) && /waitForConfirmation\(path\.join\(dir, "status\.json"\), startedIso/.test(seaSrc), "the last install step waits for an answer given after this install began");
  ok(/CONFIRMED by ExSIEM — /.test(seaSrc) && /NOT CONFIRMED — /.test(seaSrc), "it says CONFIRMED, or NOT CONFIRMED and why");
  ok(/if \(LAST_INSTALL && !LAST_INSTALL\.ok && !force\) code = 1;/.test(seaSrc), "an install ExSIEM did not confirm exits non-zero (except under --force)");
  ok(/\*S-1-5-32-545:\(R\)/.test(seaSrc) && /\*S-1-5-32-545:\(RX\)/.test(seaSrc), "Users get read on status.json and run on the icon — nothing else in the folder");
  const un = seaSrc.slice(seaSrc.indexOf("function uninstall()"), seaSrc.indexOf("function removeInstallDir"));
  for (const what of ["PS_TRAY_AUTOSTART_OFF", "PS_STOP_AGENT", "PS_UNREGISTER_TASK", "PS_ARP_REMOVE", "removeInstallDir"]) ok(un.includes(what), `uninstall runs ${what}`);
  const rm = seaSrc.slice(seaSrc.indexOf("function removeInstallDir"), seaSrc.indexOf("function restartAgent"));
  ok(/Wait-Process -Id \(\[int\]\$env:EXSIEM_PS_PARENT\)/.test(winui.PS_REMOVE_DIR_LATER) && /Add-Content -LiteralPath \$env:EXSIEM_PS_LOG/.test(winui.PS_REMOVE_DIR_LATER) && /EXSIEM_PS_PARENT: String\(process\.pid\)/.test(rm),
    "the folder's delayed removal waits for the uninstaller to exit, and writes why when it cannot remove it");
  ok(/const parked = parkRunningExecutable\(/.test(rm) && /fs\.renameSync\(exePath, to\)/.test(rm) && /fs\.rmSync\(target, \{ recursive: true, force: true \}\);\n\s+if \(!fs\.existsSync\(target\)\) say/.test(rm),
    "the running executable moves out of the folder (Windows allows a move, not a delete), so the folder itself is removed before uninstall returns");
  ok(/Note \('removal started/.test(winui.PS_REMOVE_DIR_LATER) && /Note 'removal finished'/.test(winui.PS_REMOVE_DIR_LATER), "the detached step records that it started and how it ended");
  ok(/if \(name\.toLowerCase\(\) === selfName\) continue;/.test(rm), "everything but the running executable is removed at once, not left to the detached step");
  ok(/checkWindowsInstallDir\(dir, process\.env\)/.test(rm) && /reparsePointOn\(target\)/.test(rm) && /EXE_NAME\)\) && !fs\.existsSync\(path\.join\(target, "agent-config\.json"\)/.test(rm),
    "it deletes only a directory the install policy allows, that holds the agent, and that is not a junction");
  ok(/--with-tray/.test(seaSrc) && /--no-tray/.test(seaSrc) && /--restart/.test(seaSrc) && /--console/.test(seaSrc), "the help names --with-tray, --no-tray, --restart and --console");
} finally {
  try { rmSync(work, { recursive: true, force: true }); } catch { /* best effort */ }
}
console.log(`\n${failed ? "✗" : "✓"} the-windows-agent-has-a-window-and-confirms-its-install: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);

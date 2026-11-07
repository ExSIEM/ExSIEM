// ExSIEM — test double for Windows `powershell.exe`, used by
// tests/agents-installed-agents-adopt-the-bootstrap-on-every-platform.test.ts.
//
// Takes the same command line the agent gives the real one
// (-NonInteractive -NoProfile -ExecutionPolicy Bypass -EncodedCommand <b64>),
// decodes the program, records it (and the EXSIEM_PS_* data beside it) in
// EXSIEM_FAKE_CALLS, and runs it against a scheduled task kept as JSON in
// EXSIEM_FAKE_TASK:
//
//   - with EXSIEM_FAKE_PWSH=<path to pwsh>: the REAL program text runs in real
//     PowerShell, after mock-scheduledtasks.ps1 has defined Get-, Export-,
//     Set- and Register-ScheduledTask over that JSON;
//   - without it: the program is recognised by its first line and emulated
//     here, with the same semantics as the mocks.
//
// State: { task: { name, taskPath, state, userId, logonType, runLevel,
//                  triggers[], actions[{ type, execute, arguments, workingDirectory }] },
//          knobs: { describeFails, setFails, setIgnored, setClobbers,
//                   restoreArgsFails, registerFails } }
"use strict";
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");

const argv = process.argv.slice(2);
const at = argv.indexOf("-EncodedCommand");
if (at < 0 || !argv[at + 1]) { process.stderr.write("fake powershell: only -EncodedCommand is supported\n"); process.exit(2); }
const script = Buffer.from(argv[at + 1], "base64").toString("utf16le");
const data = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.startsWith("EXSIEM_PS_")));
if (process.env.EXSIEM_FAKE_CALLS) fs.appendFileSync(process.env.EXSIEM_FAKE_CALLS, JSON.stringify({ cmd: "powershell", argv: argv.slice(0, at), script, data }) + "\n");

const pwsh = process.env.EXSIEM_FAKE_PWSH;
if (pwsh) {
  const prelude = fs.readFileSync(path.join(__dirname, "mock-scheduledtasks.ps1"), "utf8");
  const tmp = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-fakeps-")), "program.ps1");
  fs.writeFileSync(tmp, prelude + "\n" + script + "\n");
  const r = spawnSync(pwsh, ["-NoProfile", "-NonInteractive", "-File", tmp], { encoding: "utf8", env: process.env, timeout: 60000 });
  fs.rmSync(path.dirname(tmp), { recursive: true, force: true });
  process.stdout.write(r.stdout || "");
  process.stderr.write(r.stderr || "");
  process.exit(r.status === null ? 1 : r.status);
}

const statePath = process.env.EXSIEM_FAKE_TASK;
const S = JSON.parse(fs.readFileSync(statePath, "utf8"));
const K = S.knobs || {};
const save = () => fs.writeFileSync(statePath, JSON.stringify(S, null, 2));
const fail = (m) => { process.stderr.write(m + "\n"); process.exit(1); };
const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&apos;");
const unesc = (s) => String(s).replace(/&(lt|gt|amp|quot|apos);/g, (_, e) => ({ lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" })[e]);

function exportXml(t) {
  const a = t.actions;
  return [
    '<?xml version="1.0" encoding="UTF-16"?>',
    '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">',
    "  <Triggers>", ...t.triggers.map(() => "    <BootTrigger><Enabled>true</Enabled></BootTrigger>"), "  </Triggers>",
    '  <Principals><Principal id="Author">',
    `    <UserId>${esc(t.userId === "SYSTEM" ? "S-1-5-18" : t.userId)}</UserId><RunLevel>HighestAvailable</RunLevel>`,
    "  </Principal></Principals>",
    "  <Settings><RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure><ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings>",
    '  <Actions Context="Author">',
    ...a.map((x) => `    <Exec><Command>${esc(x.execute)}</Command><Arguments>${esc(x.arguments)}</Arguments><WorkingDirectory>${esc(x.workingDirectory)}</WorkingDirectory></Exec>`),
    "  </Actions>",
    "</Task>",
  ].join("\r\n");
}

// Every program asks for -TaskPath '\\' (the root folder), as the installers registered it.
function haveTask() {
  if (process.env.EXSIEM_PS_TASK !== S.task.name || S.task.taskPath !== "\\") fail(`No MSFT_ScheduledTask objects found with property 'TaskName' equal to '${process.env.EXSIEM_PS_TASK}'.`);
}

const first = script.split("\n")[0].trim();
if (first === "# exsiem-task:describe") {
  if (K.describeFails) fail("fake: describe fails");
  haveTask();
  const t = S.task;
  process.stdout.write(JSON.stringify({ taskPath: t.taskPath, state: t.state, userId: t.userId, logonType: t.logonType, runLevel: t.runLevel, triggers: t.triggers, actions: t.actions, xml: exportXml(t) }) + "\r\n");
  process.exit(0);
}
if (first === "# exsiem-task:set-arguments") {
  haveTask();
  const from = process.env.EXSIEM_PS_FROM;
  if (from && K.setFails) fail("fake: Set-ScheduledTask : Access is denied.");
  if (!from && K.restoreArgsFails) fail("fake: Set-ScheduledTask (restore) : Access is denied.");
  if (S.task.actions.length !== 1) fail("the task does not hold exactly one action");
  if (from && S.task.actions[0].arguments !== from) fail("the task changed since it was read");
  if (from && K.setIgnored) process.exit(0);
  S.task.actions[0].arguments = process.env.EXSIEM_PS_TO || "";
  if (from && K.setClobbers) S.task.actions[0].workingDirectory = "C:\\Elsewhere";
  save();
  process.exit(0);
}
if (first === "# exsiem-task:register-xml") {
  haveTask();
  if (K.registerFails) fail("fake: Register-ScheduledTask : Access is denied.");
  const xml = process.env.EXSIEM_PS_XML || "";
  const execs = [...xml.matchAll(/<Exec><Command>([^<]*)<\/Command><Arguments>([^<]*)<\/Arguments><WorkingDirectory>([^<]*)<\/WorkingDirectory><\/Exec>/g)];
  if (!execs.length) fail("fake: the XML holds no Exec action");
  S.task.actions = execs.map((m) => ({ type: "MSFT_TaskExecAction", execute: unesc(m[1]), arguments: unesc(m[2]), workingDirectory: unesc(m[3]) }));
  save();
  process.exit(0);
}
fail(`fake powershell: unrecognised program (${first})`);

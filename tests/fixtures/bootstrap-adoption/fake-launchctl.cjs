// ExSIEM — test double for macOS `launchctl`, used by
// tests/agents-installed-agents-adopt-the-bootstrap-on-every-platform.test.ts.
//
// Answers `launchctl print system/<label>` from the JSON state file named by
// EXSIEM_FAKE_LAUNCHD, in the layout launchctl prints (top-level fields, an
// `arguments = { … }` block, other nested blocks). Every invocation is
// appended to EXSIEM_FAKE_CALLS, so the test can show that nothing but
// `print` was ever asked for — no bootout, bootstrap, load, unload, kickstart
// or kill: adoption must never restart the agent.
//
// State: { loaded: { label, path, arguments[], pid, workingDirectory } | null,
//          printFails?: bool,
//          pathAfterEdit?: string }  — once the plist on disk mentions
//          exsiem-boot.js, report this path instead (a job that changed under us).
"use strict";
const fs = require("fs");

const argv = process.argv.slice(2);
if (process.env.EXSIEM_FAKE_CALLS) fs.appendFileSync(process.env.EXSIEM_FAKE_CALLS, JSON.stringify({ cmd: "launchctl", argv }) + "\n");
const state = JSON.parse(fs.readFileSync(process.env.EXSIEM_FAKE_LAUNCHD, "utf8"));

if (argv[0] !== "print") {
  // Recorded above; the test fails on any of these.
  process.exit(0);
}
const job = state.loaded;
if (state.printFails || !job || argv[1] !== `system/${job.label}`) {
  process.stderr.write(`Could not find service "${String(argv[1] || "").replace(/^system\//, "")}" in domain for system\n`);
  process.exit(113);
}
let p = job.path;
if (state.pathAfterEdit) {
  let text = "";
  try { text = fs.readFileSync(job.path, "utf8"); } catch {}
  if (text.includes("exsiem-boot.js")) p = state.pathAfterEdit;
}
const out = [
  `system/${job.label} = {`,
  "\tactive count = 1",
  `\tpath = ${p}`,
  "\ttype = LaunchDaemon",
  "\tstate = running",
  "",
  `\tprogram = ${job.arguments[0]}`,
  "\targuments = {",
  ...job.arguments.map((a) => `\t\t${a}`),
  "\t}",
  "",
  `\tworking directory = ${job.workingDirectory}`,
  "",
  "\tinherited environment = {",
  "\t\tSSH_AUTH_SOCK => /private/tmp/com.apple.launchd.x/Listeners",
  "\t}",
  "",
  "\tdefault environment = {",
  "\t\tPATH => /usr/bin:/bin:/usr/sbin:/sbin",
  "\t}",
  "",
  "\tenvironment = {",
  `\t\tXPC_SERVICE_NAME => ${job.label}`,
  "\t}",
  "",
  "\tdomain = system",
  "\tminimum runtime = 10",
  "\texit timeout = 5",
  "\truns = 1",
  `\tpid = ${job.pid}`,
  "\timmediate reason = speculative",
  "\tforks = 0",
  "\texecs = 1",
  "\tinitialized = 1",
  "\ttrampolined = 1",
  "\tstarted suspended = 0",
  "\tproxy started suspended = 0",
  "\tlast exit code = (never exited)",
  "",
  "\tspawn type = daemon (3)",
  "",
  "\tproperties = keepalive | runatload | inferred program",
  "}",
];
process.stdout.write(out.join("\n") + "\n");

/**
 * MSI custom-action config builder (packaging/msi/msi-configure.js).
 *
 * The MSI is the fleet-deployment artifact: one file, pushed by GPO/Intune/SCCM
 * to every endpoint, carrying a SHARED enrollment token that each machine
 * exchanges for its own key. buildAgentConfig is the piece that turns msiexec
 * properties into the agent's on-disk config, and it is the piece that decides
 * whether a thousand endpoints come up configured or come up broken.
 *
 * The specific trap it guards: an MSI hands over every DECLARED property whether
 * or not the operator set it on the command line, so an unset property arrives
 * as the EMPTY STRING, not as undefined. A naive `if (apiKey)`-style check that
 * treats "" as absent is fine; one that treats it as present writes a config
 * with a credential of "" and every endpoint fails on first boot complaining
 * about a missing key that is, technically, right there in the file.
 *
 * Standalone: npx tsx tests/msi-configure.test.ts
 */

import { createRequire } from "module";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { mkdtempSync, readFileSync, statSync } from "fs";
import { tmpdir } from "os";

const __dirname = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const { parseArgs, buildAgentConfig, writeConfig } =
  require(join(__dirname, "..", "packaging", "msi", "msi-configure.js"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); }
}
function throws(fn: () => unknown, match: RegExp, msg: string) {
  try { fn(); ok(false, `${msg} (expected a throw, got none)`); }
  catch (e: any) { ok(match.test(e.message), `${msg}${match.test(e.message) ? "" : ` (got: ${e.message})`}`); }
}
function section(n: string) { console.log(`\n── ${n} ──`); }

console.log("═══════════════════════════════════════════════════════════════");
console.log("  MSI configure — fleet install property handling");
console.log("═══════════════════════════════════════════════════════════════");

// ── parseArgs ────────────────────────────────────────────────────────────────
section("parseArgs");
ok(parseArgs(["--url", "https://a", "--api-key", "k"]).url === "https://a",
  "reads a --flag value pair");
ok(parseArgs(["--register-task"])["register-task"] === true,
  "a valueless flag becomes true");
ok(parseArgs(["--url", "--api-key", "k"]).url === true,
  "a flag followed by another flag does not swallow it as a value");
ok(parseArgs([]).anything === undefined, "empty argv yields nothing");

// ── Credential exclusivity ───────────────────────────────────────────────────
section("exactly one credential");
ok(buildAgentConfig({ url: "https://s.example.com", enrollToken: "exse_abc" }).enrollToken === "exse_abc",
  "a fleet token alone is accepted");
ok(buildAgentConfig({ url: "https://s.example.com", apiKey: "exs_abc" }).apiKey === "exs_abc",
  "a per-agent key alone is accepted");
ok(buildAgentConfig({ url: "https://s.example.com", enrollToken: "exse_abc" }).apiKey === undefined,
  "a fleet install writes no apiKey field at all");
throws(() => buildAgentConfig({ url: "https://s.example.com", enrollToken: "t", apiKey: "k" }),
  /not both/i, "both credentials at once is refused");
throws(() => buildAgentConfig({ url: "https://s.example.com" }),
  /required/i, "neither credential is refused");

// The installing account keeps an explicit ACE of its own on a file it creates
// (materialised from the parent's CREATOR OWNER entry), which /inheritance:r
// does not touch. writeConfig strips it by SID unless the installer is SYSTEM.
const { creatorSidToStrip } = require(join(__dirname, "..", "packaging", "msi", "msi-configure.js"));
ok(creatorSidToStrip('"CORP\\deploy","S-1-5-21-9-8-7-1105"\r\n') === "S-1-5-21-9-8-7-1105", "the installing account's SID is read from whoami's CSV");
ok(creatorSidToStrip('"NT AUTHORITY\\SYSTEM","S-1-5-18"') === null, "SYSTEM is never stripped");
ok(creatorSidToStrip("S-1-5-21-9-8-7-1105\r\n") === "S-1-5-21-9-8-7-1105" && creatorSidToStrip("S-1-5-32-544") === null, "a bare SID line (PowerShell's WindowsIdentity) is read too; the Administrators group is never stripped");
ok(creatorSidToStrip("") === null && creatorSidToStrip("nonsense") === null, "unreadable output strips nothing");
const mcSrc = readFileSync(join(__dirname, "..", "packaging", "msi", "msi-configure.js"), "utf8");
const mcGrants = mcSrc.indexOf('"/grant:r", "*S-1-5-32-544:(F)"');
ok(mcGrants > 0 && mcSrc.indexOf('"/remove:g", `*${mine}`', mcGrants) > mcGrants, "writeConfig removes the installing account's ACE after the two grants");

// THE MSI EMPTY-STRING TRAP. These four are the reason this file exists.
section("unset msiexec properties arrive as empty strings");
throws(() => buildAgentConfig({ url: "https://s.example.com", enrollToken: "", apiKey: "" }),
  /required/i, "two empty credentials are 'neither', not 'both'");
ok(buildAgentConfig({ url: "https://s.example.com", enrollToken: "exse_a", apiKey: "" }).enrollToken === "exse_a",
  "an empty apiKey alongside a real token does not trip the 'both' guard");
ok(buildAgentConfig({ url: "https://s.example.com", enrollToken: "", apiKey: "exs_a" }).apiKey === "exs_a",
  "an empty token alongside a real key does not trip the 'both' guard");
throws(() => buildAgentConfig({ url: "", enrollToken: "exse_a" }),
  /EXSIEM_URL is required/i, "an empty URL is 'missing', not a valid relative URL");

// ── URL handling ─────────────────────────────────────────────────────────────
section("server URL");
ok(buildAgentConfig({ url: "https://s.example.com/", enrollToken: "t" }).url === "https://s.example.com",
  "a trailing slash is stripped");
ok(buildAgentConfig({ url: "  https://s.example.com  ", enrollToken: "t" }).url === "https://s.example.com",
  "surrounding whitespace is trimmed (a GPO command line is full of it)");
throws(() => buildAgentConfig({ url: "siem.example.com", enrollToken: "t" }),
  /must be http/i, "a bare hostname with no scheme is refused rather than guessed at");
throws(() => buildAgentConfig({ url: "file:///etc/passwd", enrollToken: "t" }),
  /must be http/i, "a non-http scheme is refused");

// ── tlsVerify ────────────────────────────────────────────────────────────────
section("tlsVerify follows the scheme");
ok(buildAgentConfig({ url: "https://s.example.com", enrollToken: "t" }).tlsVerify === true,
  "https enables certificate verification");
ok(buildAgentConfig({ url: "http://10.0.0.5:5000", enrollToken: "t" }).tlsVerify === false,
  "plain http (a lab choice) does not pretend to verify");
ok(buildAgentConfig({ url: "HTTPS://S.EXAMPLE.COM", enrollToken: "t" }).tlsVerify === true,
  "scheme comparison is case-insensitive — an uppercase URL still verifies");

// ── The elevated custom action's install directory ───────────────────────────
// INSTALLFOLDER crosses the elevation boundary into a DEFERRED custom action
// that writes a live credential and registers node.exe from that directory as
// a SYSTEM task. The MSI's own default ([ProgramFiles64Folder]\ExSIEM Agent) is
// safe; an msiexec command line, a transform or a deployment tool choosing
// something else is not. Until 2.1339.0 this script took whatever it was handed
// and interpolated it into single-quoted PowerShell, where a legal apostrophe
// in a directory name closed the literal.
//
// The exhaustive vector list lives in tests/windows-installer-boundary.test.ts,
// which drives BOTH installers through the same cases. These are the ones this
// file's own subject must never lose.
section("INSTALLFOLDER is judged before anything is written");
{
  const mc = require(join(__dirname, "..", "packaging", "msi", "msi-configure.js"));
  const env = { ProgramFiles: "C:\\Program Files", "ProgramFiles(x86)": "C:\\Program Files (x86)" };
  ok(mc.checkWindowsInstallDir("C:\\Program Files\\ExSIEM Agent\\", env).dir === "C:\\Program Files\\ExSIEM Agent",
    "a Program Files descendant is accepted, and MSI's trailing backslash is canonicalised away");
  ok(mc.checkWindowsInstallDir("C:\\Program Files\\ExSIEM Agent\\.", env).dir === "C:\\Program Files\\ExSIEM Agent",
    "…and so is the `\\.` the .wxs appends to keep \\\" out of the custom-action command line");
  ok(mc.checkWindowsInstallDir("C:\\ExSIEM", env).ok === false,
    "a directory outside Program Files is REFUSED — it would be a SYSTEM task launched from somewhere a user can write");
  ok(mc.checkWindowsInstallDir("C:\\ExSIEM", { ...env, EXSIEM_ALLOW_UNTRUSTED_INSTALL_DIR: "1" }).ok === true,
    "…unless the documented escape hatch is set");
  ok(mc.checkWindowsInstallDir("\\\\attacker\\share\\ExSIEM", env).ok === false, "a UNC path is refused");
  ok(mc.checkWindowsInstallDir("C:\\Program Files\\ExSIEM\" --url \"http://evil", env).ok === false,
    "a path carrying a double quote is refused rather than escaped");

  // The audit's own probe path, through the real generator.
  const hostile = "C:\\Program Files\\ExSIEM'; Write-Output EXSIEM_INDEPENDENT_PROBE; #";
  const plan = mc.registerTaskPlan(hostile);
  ok(plan.script === mc.PS_REGISTER_TASK,
    "the task-registration PowerShell is a module CONSTANT, whatever directory it is given");
  ok(!plan.script.includes("EXSIEM_INDEPENDENT_PROBE") && !plan.script.includes(hostile),
    "…so the injected command cannot appear in the program text");
  ok(plan.data.EXSIEM_PS_DIR === hostile,
    "…while the directory still reaches the task WHOLE, as environment data");
  const args = mc.powerShellArgs(plan.script);
  ok(args.includes("-EncodedCommand") && !args.includes("-Command"),
    "…carried by -EncodedCommand, so no quoting rule of cmd.exe or PowerShell applies on the way in");
  ok(Buffer.from(args[args.indexOf("-EncodedCommand") + 1], "base64").toString("utf16le") === mc.PS_REGISTER_TASK,
    "…and the encoded payload decodes back to exactly that constant");
}

// ── On-disk permissions ──────────────────────────────────────────────────────
// The file holds a live FLEET credential: a token that could enrol
// attacker-controlled machines into the tenant until it expires. Every other
// install path (Linux, macOS, .deb, the PowerShell installer) locks this file
// down, so the MSI path must too.
section("written config is not world-readable");
const dir = mkdtempSync(join(tmpdir(), "exsiem-msi-"));
const written = writeConfig(dir, buildAgentConfig({ url: "https://s.example.com", enrollToken: "exse_secret" }));
const mode = statSync(written).mode & 0o777;
ok(mode === 0o600, `config is mode 600 on POSIX (got ${mode.toString(8)})`);
const onDisk = readFileSync(written, "utf8");
ok(!onDisk.startsWith("﻿"), "config is written BOM-less (JSON.parse refuses a BOM)");
ok(JSON.parse(onDisk).enrollToken === "exse_secret", "config round-trips through JSON.parse");

console.log("\n═══════════════════════════════════════════════════════════════");
console.log(`  MSI configure tests: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════════════════");
if (failed > 0) { failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
console.log("✅ All MSI configure tests passed!");

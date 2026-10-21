/**
 * The Windows privileged-installer boundary: where a caller-supplied path meets
 * an elevated process that registers a SYSTEM task.
 *
 * WHAT THIS IS ABOUT. Two Windows installers copy an executable into a
 * directory and register THAT COPY as a scheduled task running as SYSTEM at
 * startup: the single-executable installer (agent/exsiem-agent-sea.js, via
 * EXSIEM_INSTALL_DIR) and the MSI's deferred custom action
 * (packaging/msi/msi-configure.js, via INSTALLFOLDER). Both took the directory
 * they were handed, and both built a PowerShell PROGRAM out of it:
 *
 *     `$action = New-ScheduledTaskAction -Execute '${exe}' -WorkingDirectory '${dir}'`
 *
 * `'` is a legal character in a Windows directory name. An external audit of
 * 2.1339.0 reproduced the consequence without executing anything, using the
 * legal path
 *
 *     C:\Program Files\ExSIEM'; Write-Output EXSIEM_INDEPENDENT_PROBE; #
 *
 * and the probe's command came out as CODE in both templates. Independently of
 * the quoting, neither installer checked where the directory was, who owned it,
 * whether a junction redirected it, or what its DACL said — while the generated
 * PowerShell installer's Initialize-SecureInstallDir had been doing exactly
 * that for its own fixed directory since the last round.
 *
 * WHAT IS PINNED HERE, and it is all PURE — no Windows, no filesystem, no
 * PowerShell — so it runs in the Linux lane like any other gate:
 *
 *   1. the auditor's own probe path, plus backtick / $ / $( ) / newline /
 *      quote / semicolon variants, through the REAL generators of both
 *      installers: the program text is a CONSTANT and the injected command
 *      cannot appear in it;
 *   2. the transport is -EncodedCommand over UTF-16LE base64, and decoding it
 *      back yields that same constant;
 *   3. assertNoDataInScript actually throws — the guarantee is checked at
 *      runtime, not merely arranged for;
 *   4. the directory policy: a canonical Program Files descendant, or an
 *      explicit documented escape hatch, and nothing else;
 *   5. the trust rule applied to a directory that already exists is the SAME
 *      rule Initialize-SecureInstallDir applies, read from the generated
 *      installer rather than restated here;
 *   6. the ORDER: judged and hardened before the first write, in both.
 *
 * What is NOT here: everything that needs a real Windows host — icacls, a real
 * junction, a real owner, a real Task Scheduler. Those are in
 * tests/agent-installer-windows-acl.test.ts and tests/agent-exe-build.test.ts,
 * behind onlyOn("win32"), on the windows lane of
 * .github/workflows/platform-gates.yml.
 *
 * Standalone: npx tsx tests/windows-installer-boundary.test.ts
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-32-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://unused:unused@127.0.0.1:1/unused";

import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { join } from "node:path";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
function throws(fn: () => unknown, re: RegExp, msg: string): void {
  try { fn(); ok(false, `${msg} — did not throw`); }
  catch (e) { const m = String((e as Error)?.message ?? e); ok(re.test(m), `${msg}${re.test(m) ? "" : ` — got: ${m}`}`); }
}

const ROOT = join(import.meta.dirname, "..");
const req = createRequire(import.meta.url);
const sea = req(join(ROOT, "agent", "exsiem-agent-sea.js"));
const msi = req(join(ROOT, "packaging", "msi", "msi-configure.js"));
const seaSrc = readFileSync(join(ROOT, "agent", "exsiem-agent-sea.js"), "utf8");
const msiSrc = readFileSync(join(ROOT, "packaging", "msi", "msi-configure.js"), "utf8");
const wxs = readFileSync(join(ROOT, "packaging", "msi", "ExSIEMAgent.wxs"), "utf8");

const { generateInstaller } = await import("../server/agentInstaller");
const ps1 = generateInstaller("windows-ps1",
  { agentName: "win-boundary", apiKey: "ak_notasecret", baseUrl: "https://siem.example" } as never, []).body.toString();

const PF = "C:\\Program Files";
const WINENV = { ProgramFiles: PF, "ProgramFiles(x86)": "C:\\Program Files (x86)", ProgramW6432: PF };

// The two generators, behind one name each, so every vector below is fed to
// BOTH and a fix that reached only one is a red line rather than a silence.
const GENERATORS: Array<{ name: string; plan: (d: string) => { script: string; data: Record<string, string> }; constant: string }> = [
  { name: "SEA", plan: sea.registerTaskPlan, constant: sea.PS_REGISTER_TASK },
  { name: "MSI", plan: msi.registerTaskPlan, constant: msi.PS_REGISTER_TASK },
];

// ───────────────────────── 1. the audit's own probe, and its relatives
console.log("\n1. a hostile-but-legal Windows path cannot become code");
{
  const MARK = "EXSIEM_INDEPENDENT_PROBE";
  // The first is verbatim from the auditor's no-execution reproduction
  // (evidence/independent-windows-installer-injection-probe.cjs). The rest are
  // every other way PowerShell reads a character as syntax.
  const VECTORS: Array<[string, string]> = [
    ["the auditor's probe path", `${PF}\\ExSIEM'; Write-Output ${MARK}; #`],
    ["a single apostrophe", `${PF}\\Rock 'n' Roll`],
    ["a doubled apostrophe (the escape, supplied as data)", `${PF}\\ExSIEM''; Write-Output ${MARK}; #`],
    ["a backtick escape", `${PF}\\ExSIEM\`n Write-Output ${MARK}`],
    ["a bare variable", `${PF}\\ExSIEM$env:USERNAME`],
    ["a subexpression", `${PF}\\ExSIEM$(Write-Output ${MARK})`],
    ["a statement separator", `${PF}\\ExSIEM; Write-Output ${MARK}`],
    ["a pipeline", `${PF}\\ExSIEM | Write-Output ${MARK}`],
    ["a background operator", `${PF}\\ExSIEM & Write-Output ${MARK}`],
    ["a real newline", `${PF}\\ExSIEM\nWrite-Output ${MARK}`],
    ["a carriage return", `${PF}\\ExSIEM\r\nWrite-Output ${MARK}`],
    ["a here-string terminator", `${PF}\\ExSIEM'@\nWrite-Output ${MARK}\n@'`],
  ];

  for (const { name, plan, constant } of GENERATORS) {
    for (const [label, dir] of VECTORS) {
      const { script, data } = plan(dir);
      // The whole claim, in one line: the program text does not depend on the
      // path AT ALL. Not "is escaped correctly" — is not there.
      ok(script === constant, `${name}: ${label} — the script is the module constant, byte for byte`);
      ok(!script.includes(MARK) && !script.includes(dir),
        `${name}: ${label} — neither the path nor the injected command appears in the program text`);
      // …and the path is still delivered WHOLE, or the fix would be "break it".
      ok(data.EXSIEM_PS_DIR === dir, `${name}: ${label} — the directory reaches the task as data, unaltered`);
      ok(String(data.EXSIEM_PS_EXE).startsWith(dir),
        `${name}: ${label} — and so does the executable path built from it`);
      // The transport: no quoting rule of cmd.exe or PowerShell applies to
      // UTF-16LE base64, and decoding it back must give the same constant.
      const args = (name === "SEA" ? sea : msi).powerShellArgs(script) as string[];
      ok(args.includes("-EncodedCommand") && !args.includes("-Command"),
        `${name}: ${label} — it travels as -EncodedCommand, never as -Command`);
      const decoded = Buffer.from(args[args.indexOf("-EncodedCommand") + 1], "base64").toString("utf16le");
      ok(decoded === constant, `${name}: ${label} — the encoded payload decodes to the constant script`);
      ok(!decoded.includes(MARK), `${name}: ${label} — …carrying no trace of the injected command`);
    }
    // The task name travels the same way, so a later refactor that made it
    // caller-influenced could not reopen this.
    ok(!constant.includes("ExSIEM Agent"),
      `${name}: even the task NAME is read from $env:, not interpolated into the program`);
    ok(/\$env:EXSIEM_PS_(EXE|DIR|TASK)/.test(constant),
      `${name}: the script reads its values with $env:`);
    ok(!/\$\{/.test(constant), `${name}: the script has no template-literal hole left in it`);
  }
}

// ───────────────────────── 2. the runtime assertion is real
console.log("\n2. the guarantee is CHECKED, not merely arranged for");
{
  for (const { name } of GENERATORS) {
    const mod = name === "SEA" ? sea : msi;
    // The failure this is here to catch: someone reintroduces interpolation and
    // the data ends up in the script. It must refuse to run at all.
    throws(() => mod.assertNoDataInScript("Register-ScheduledTask -TaskName 'C:\\Evil Dir'", { EXSIEM_PS_DIR: "C:\\Evil Dir" }),
      /program text contains EXSIEM_PS_DIR/, `${name}: a value that reached the program text is refused before PowerShell starts`);
    ok(mod.assertNoDataInScript(mod.PS_REGISTER_TASK, { EXSIEM_PS_DIR: "C:\\Program Files\\ExSIEM Agent" }) === undefined,
      `${name}: …and the real script with real data passes it`);
    // Short values are skipped on purpose (any script contains "C" by
    // coincidence); the exemption must not swallow a real path.
    ok((() => { try { mod.assertNoDataInScript("$exe = $env:EXSIEM_PS_EXE", { EXSIEM_PS_EXE: "$e" }); return true; } catch { return false; } })(),
      `${name}: a one- or two-character value does not fire the check on a coincidence`);
    ok(mod.encodePowerShell("ab") === Buffer.from("ab", "utf16le").toString("base64"),
      `${name}: the encoder is UTF-16LE base64, which is what -EncodedCommand reads`);
  }
}

// ───────────────────────── 3. the source itself carries no interpolated program
console.log("\n3. no PowerShell program is built from a path anywhere in either file");
{
  // COMMENTS STRIPPED FIRST. Both files document the template this replaced,
  // verbatim, because the next person needs to recognise it — and a scan that
  // read the explanation as the code would be red on the fix and green on the
  // defect, which is the wrong way round for an assertion.
  const stripComments = (t: string) => t.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  for (const [name, withComments] of [["SEA", seaSrc], ["MSI", msiSrc]] as const) {
    const src = stripComments(withComments);
    // The strip must not have removed the thing being scanned, or every
    // assertion below would pass on an empty string.
    ok(/New-ScheduledTaskAction/.test(src) && /execFileSync\(\s*"powershell\.exe"/.test(src),
      `${name}: the task registration and the powershell.exe call survive the comment strip — there is something to scan`);
    ok(!/New-ScheduledTaskAction[^\n]*'\$\{/.test(src),
      `${name}: no New-ScheduledTaskAction line interpolates into a single-quoted literal`);
    ok(!/"-Command"/.test(src),
      `${name}: powershell.exe is never invoked with -Command (the argument the injection lived inside)`);
    // Every powershell.exe invocation goes through the one helper.
    const invocations = [...src.matchAll(/execFileSync\(\s*"powershell\.exe"\s*,\s*([A-Za-z]+)/g)].map((m) => m[1]);
    ok(invocations.length > 0 && invocations.every((v) => v === "powerShellArgs"),
      `${name}: every powershell.exe invocation builds its argv with powerShellArgs (${invocations.join(", ") || "none"})`);
    // A PowerShell literal built by interpolation, anywhere.
    const interpolatedLiterals = [...src.matchAll(/'\$\{[A-Za-z_][A-Za-z0-9_.]*\}'/g)].map((m) => m[0]);
    ok(interpolatedLiterals.length === 0,
      `${name}: nothing is wrapped in PowerShell single quotes by interpolation (${interpolatedLiterals.join(", ") || "none"})`);
  }
}

// ───────────────────────── 4. where the agent may be installed
console.log("\n4. the install directory must be a canonical Program Files descendant");
{
  const ACCEPT: Array<[string, string, string]> = [
    ["the shipped default", `${PF}\\ExSIEM Agent`, `${PF}\\ExSIEM Agent`],
    ["a deeper descendant", `${PF}\\Corp\\ExSIEM Agent`, `${PF}\\Corp\\ExSIEM Agent`],
    ["the 32-bit root", "C:\\Program Files (x86)\\ExSIEM Agent", "C:\\Program Files (x86)\\ExSIEM Agent"],
    ["a trailing backslash (what MSI hands over)", `${PF}\\ExSIEM Agent\\`, `${PF}\\ExSIEM Agent`],
    ["the .wxs's `\\.` form", `${PF}\\ExSIEM Agent\\.`, `${PF}\\ExSIEM Agent`],
    ["forward slashes", "C:/Program Files/ExSIEM Agent", `${PF}\\ExSIEM Agent`],
    ["a lower-case drive and root", "c:\\program files\\exsiem agent", "c:\\program files\\exsiem agent"],
    ["an apostrophe in the name (legal, and now inert)", `${PF}\\Rock 'n' Roll`, `${PF}\\Rock 'n' Roll`],
    ["the auditor's probe path (accepted as a NAME, refused as CODE)", `${PF}\\ExSIEM'; Write-Output X; #`, `${PF}\\ExSIEM'; Write-Output X; #`],
  ];
  const REFUSE: Array<[string, string, RegExp]> = [
    ["a directory outside Program Files", "C:\\ExSIEM", /not inside a protected Program Files/],
    ["a world-writable staging area", "C:\\Windows\\Temp\\ExSIEM", /not inside a protected Program Files/],
    ["a user profile", "C:\\Users\\bob\\AppData\\Local\\ExSIEM", /not inside a protected Program Files/],
    ["Program Files ITSELF", PF, /not inside a protected Program Files/],
    ["a drive root", "C:\\", /drive root|not inside a protected/],
    ["a traversal back out of Program Files", `${PF}\\..\\Users\\bob\\ExSIEM`, /not inside a protected Program Files/],
    ["a sibling whose name merely starts the same", "C:\\Program FilesEvil\\ExSIEM", /not inside a protected Program Files/],
    ["a UNC share", "\\\\attacker\\share\\ExSIEM", /absolute path on a local drive/],
    ["a relative path", "ExSIEM Agent", /absolute path on a local drive/],
    ["a rooted path with no drive", "\\ExSIEM Agent", /absolute path on a local drive/],
    ["an embedded double quote", `${PF}\\ExSIEM" --url "http://evil`, /character Windows does not allow/],
    ["an embedded NUL", `${PF}\\ExSIEM\u0000evil`, /character Windows does not allow/],
    ["a wildcard", `${PF}\\ExSIEM*`, /character Windows does not allow/],
    ["nothing at all", "", /empty/],
    ["whitespace", "   ", /empty/],
  ];

  for (const [name, check] of [["SEA", sea.checkWindowsInstallDir], ["MSI", msi.checkWindowsInstallDir]] as const) {
    for (const [label, given, canonical] of ACCEPT) {
      const v = check(given, WINENV);
      ok(v.ok && v.dir === canonical,
        `${name}: ${label} is accepted, canonical ${JSON.stringify(v.dir ?? v.reason)}`);
      ok(v.ok && v.trustedRoot === true, `${name}: ${label} — …and is recorded as a trusted root`);
    }
    for (const [label, given, why] of REFUSE) {
      const v = check(given, WINENV);
      ok(!v.ok && why.test(String(v.reason)),
        `${name}: ${label} is refused — ${String(v.reason ?? "ACCEPTED").split("\n")[0].slice(0, 110)}`);
    }
    // The escape hatch: it moves the install off the trusted root and nothing
    // else. An undocumented, silently-permissive default is the defect.
    ok(check("C:\\ExSIEM", WINENV).ok === false, `${name}: the escape hatch is OFF by default`);
    const hatched = check("C:\\ExSIEM", { ...WINENV, EXSIEM_ALLOW_UNTRUSTED_INSTALL_DIR: "1" });
    ok(hatched.ok && hatched.dir === "C:\\ExSIEM" && hatched.trustedRoot === false,
      `${name}: EXSIEM_ALLOW_UNTRUSTED_INSTALL_DIR=1 accepts it and MARKS it untrusted`);
    ok(check("\\\\attacker\\share\\ExSIEM", { ...WINENV, EXSIEM_ALLOW_UNTRUSTED_INSTALL_DIR: "1" }).ok === false,
      `${name}: …and the hatch does not excuse a UNC path`);
    ok(check(`${PF}\\ExSIEM"x`, { ...WINENV, EXSIEM_ALLOW_UNTRUSTED_INSTALL_DIR: "1" }).ok === false,
      `${name}: …nor an illegal character`);
    ok((name === "SEA" ? sea : msi).INSTALL_DIR_ESCAPE_HATCH === "EXSIEM_ALLOW_UNTRUSTED_INSTALL_DIR",
      `${name}: the hatch has one name, exported, so the documentation and the code cannot drift`);

    // The roots come from the environment, not from a literal, so a host with
    // Program Files on another volume is not quietly refused.
    ok(check("D:\\Apps\\ExSIEM Agent", { ProgramFiles: "D:\\Apps" }).ok === true,
      `${name}: a relocated Program Files (ProgramFiles=D:\\Apps) is honoured`);
    ok(check("C:\\Program Files\\ExSIEM Agent", { ProgramFiles: "D:\\Apps" }).ok === false,
      `${name}: …and the literal C:\\Program Files is NOT trusted when the environment says otherwise`);
    const roots = (name === "SEA" ? sea : msi).trustedInstallRoots({});
    ok(roots.length === 1 && roots[0] === "C:\\Program Files",
      `${name}: a stripped environment falls back to C:\\Program Files rather than trusting everything (${roots.join(", ")})`);
  }

  // The two installers must agree on every vector: two policies is how the two
  // installers came to disagree about this directory in the first place.
  for (const [, given] of [...ACCEPT.map(([a, b]) => [a, b] as const), ...REFUSE.map(([a, b]) => [a, b] as const)]) {
    const a = sea.checkWindowsInstallDir(given, WINENV);
    const b = msi.checkWindowsInstallDir(given, WINENV);
    ok(a.ok === b.ok && a.dir === b.dir,
      `both installers judge ${JSON.stringify(given.slice(0, 48))} the same way (${a.ok ? a.dir : "refused"})`);
  }
}

// ───────────────────────── 5. an existing directory: the PowerShell installer's rule
console.log("\n5. adopting a directory that already exists uses Initialize-SecureInstallDir's rule");
{
  const inspect = (o: Partial<{ owner: string; name: string; reparse: string; me: string; inAdmins: string }>) =>
    `owner=${o.owner ?? ""}|name=${o.name ?? ""}|reparse=${o.reparse ?? "False"}|me=${o.me ?? "S-1-5-21-1-2-3-1001"}|inAdmins=${o.inAdmins ?? "False"}`;

  for (const [name, verdict] of [["SEA", sea.installDirOwnerVerdict], ["MSI", msi.installDirOwnerVerdict]] as const) {
    ok(verdict(inspect({ owner: "S-1-5-18", name: "NT AUTHORITY\\SYSTEM" })).ok,
      `${name}: a SYSTEM-owned directory is adopted`);
    ok(verdict(inspect({ owner: "S-1-5-32-544", name: "BUILTIN\\Administrators" })).ok,
      `${name}: an Administrators-owned directory is adopted`);
    ok(verdict(inspect({ owner: "S-1-5-21-1-2-3-1001", name: "CORP\\admin", me: "S-1-5-21-1-2-3-1001" })).ok,
      `${name}: the elevated operator's own directory is adopted — a re-run or upgrade is not blocked`);
    ok(verdict(inspect({ owner: "S-1-5-21-1-2-3-1500", name: "CORP\\otheradmin", inAdmins: "True" })).ok,
      `${name}: any member of the local Administrators group is adopted`);
    const hostile = verdict(inspect({ owner: "S-1-5-21-1-2-3-1042", name: "CORP\\bob" }));
    ok(!hostile.ok && /not SYSTEM, an administrator, or you/.test(String(hostile.reason)),
      `${name}: a directory an unprivileged user pre-created is REFUSED — ${String(hostile.reason).slice(0, 90)}`);
    const linked = verdict(inspect({ owner: "S-1-5-18", reparse: "True" }));
    ok(!linked.ok && /reparse point/.test(String(linked.reason)),
      `${name}: a reparse point is refused even when its target's owner is SYSTEM`);
    ok(!verdict(inspect({ owner: "" })).ok, `${name}: an owner that could not be read is refused, not assumed`);
    ok(!verdict("").ok && !verdict(undefined).ok,
      `${name}: unreadable output is refused rather than defaulted to trusted`);
    // The reparse-point test must come FIRST: an untrusted target's owner is
    // the wrong question to be answering.
    ok(!verdict(inspect({ owner: "S-1-5-18", reparse: "True", inAdmins: "True" })).ok,
      `${name}: …and no amount of trusted ownership excuses the reparse point`);
  }

  // The SIDs and the group check are READ FROM the generated PowerShell
  // installer, so the two cannot drift into two different policies.
  for (const sid of ["S-1-5-18", "S-1-5-32-544"]) {
    ok(ps1.includes(sid), `the generated installer names ${sid}`);
    ok(seaSrc.includes(sid) && msiSrc.includes(sid), `…and so do both of the installers this fix touched`);
  }
  for (const [name, src] of [["SEA", seaSrc], ["MSI", msiSrc]] as const) {
    ok(/Get-LocalGroupMember -SID 'S-1-5-32-544'/.test(src) && /Get-LocalGroupMember -SID \$adminSid/.test(ps1),
      `${name}: the Administrators-group membership check is the one the PowerShell installer makes`);
    ok(/WindowsIdentity\]::GetCurrent\(\)\)\.User\.Value/.test(src),
      `${name}: …and so is trusting the elevated operator's own SID`);
    ok(/\/inheritance:r/.test(src) && /\(OI\)\(CI\)F/.test(src),
      `${name}: the directory DACL is inheritance-free and (OI)(CI)F, as the PowerShell installer applies`);
    ok(/S-1-5-32-545/.test(src), `${name}: …and BUILTIN\\Users is named as a principal to REFUSE on read-back`);
  }
  // Both ACE readers, on the entries icacls actually prints.
  for (const [name, mod] of [["SEA", sea], ["MSI", msi]] as const) {
    ok(mod.aceIsSystemOrAdministrators("NT AUTHORITY\\SYSTEM:(OI)(CI)(F)"), `${name}: a SYSTEM ACE is allowed`);
    ok(mod.aceIsSystemOrAdministrators("BUILTIN\\Administrators:(OI)(CI)(F)"), `${name}: an Administrators ACE is allowed`);
    ok(mod.aceIsSystemOrAdministrators("*S-1-5-18:(OI)(CI)(F)"), `${name}: …by SID too, for a non-English Windows`);
    ok(!mod.aceIsSystemOrAdministrators("BUILTIN\\Users:(OI)(CI)(RX)"), `${name}: a Users ACE is not`);
    ok(!mod.aceIsSystemOrAdministrators("Everyone:(OI)(CI)(F)"), `${name}: nor Everyone`);
    ok(!mod.aceIsSystemOrAdministrators("NT AUTHORITY\\Authenticated Users:(M)"), `${name}: nor Authenticated Users`);
    ok(!mod.aceIsSystemOrAdministrators("*S-1-5-32-545:(RX)"), `${name}: nor the Users group by SID`);
  }
}

// ───────────────────────── 6. the generated PowerShell installer gained the same two checks
console.log("\n6. the PowerShell installer refuses a junction and READS ITS DACL BACK");
{
  const iReparse = ps1.indexOf("is a reparse point");
  const iOwner = ps1.indexOf("$owner = (Get-Acl $path).Owner");
  const iNew = ps1.indexOf("New-Item -ItemType Directory -Force -Path $path");
  const iGrant = ps1.indexOf("icacls $path /inheritance:r");
  const iRead = ps1.indexOf("$aces = @(& icacls $path");
  ok(iReparse > 0, "a reparse point on the way to the install directory is refused");
  ok(/System\.IO\.FileAttributes\]::ReparsePoint/.test(ps1),
    "…detected by the ReparsePoint attribute, which covers a junction as well as a symbolic link");
  ok(/Split-Path -Parent \$probe/.test(ps1),
    "…walking every PARENT, because a junction above the leaf redirects the whole subtree");
  ok(iReparse > 0 && iOwner > iReparse && iNew > iReparse,
    `…before the owner is read and before the directory is created (${iReparse}, ${iOwner}, ${iNew})`);
  ok(iRead > iGrant && iGrant > 0, `the DACL is read back AFTER it is applied (${iGrant}, ${iRead})`);
  ok(/reported no access-control entries at all after hardening/.test(ps1),
    "…an empty read-back is fatal rather than 'nothing to object to'");
  ok(/is still accessible to[\s\S]{0,120}after hardening/.test(ps1),
    "…a surviving Users/Everyone ACE is fatal");
  ok(/still carries an INHERITED entry/.test(ps1),
    "…and so is an inherited entry: /inheritance:r returning 0 is not the same as it having taken");
  ok(/StartsWith\(\$path, \[System\.Security\.Principal|StartsWith\(\$path, \[System\.StringComparison\]::OrdinalIgnoreCase\)/.test(ps1),
    "…with the path icacls prefixes stripped first, or a temp directory under C:\\Users would fail a correct DACL");
}

// ───────────────────────── 7. ORDER: judged and hardened before the first write
console.log("\n7. nothing is written until the directory has been judged and hardened");
{
  const iDirFor = seaSrc.indexOf("const dir = installDirFor(process.env);");
  const iPrepare = seaSrc.indexOf("prepareInstallDir(dir);");
  const iCopy = seaSrc.indexOf("fs.copyFileSync(process.execPath, target)");
  const iConfig = seaSrc.indexOf("writeConfig(dir, config);");
  const iTask = seaSrc.indexOf("taskState = registerTask(dir)");
  ok(iDirFor > 0, "SEA: install() resolves the directory through installDirFor");
  ok(!/fs\.mkdirSync\(dir, \{ recursive: true \}\);\s*\n\s*\n\s*\/\/ Copy THIS executable/.test(seaSrc),
    "SEA: …and the bare recursive mkdir that preceded the copy is gone");
  for (const [label, at] of [["the copy", iCopy], ["the credential", iConfig], ["the SYSTEM task", iTask]] as const) {
    ok(at > 0 && at > iPrepare && iPrepare > iDirFor,
      `SEA: the directory is judged, then hardened, then ${label} (${iDirFor}, ${iPrepare}, ${at})`);
  }
  ok(seaSrc.indexOf("const dir = installDirFor(process.env);\n      prepareInstallDir(dir);\n      const state = registerTask(dir);") > 0,
    "SEA: --register-task (what the watchdog re-runs) judges AND re-verifies the directory — it is a SYSTEM task registration like any other");
  ok(/const state = registerTask\(dir\);/.test(seaSrc),
    "SEA: …and still calls the SAME registerTask() the install uses");
  const mRegisterOnly = msiSrc.indexOf('if (args["register-task"]) {');
  ok(mRegisterOnly > 0 && msiSrc.indexOf("prepareInstallDir(installDir);", mRegisterOnly) < msiSrc.indexOf("registerTask(installDir);", mRegisterOnly),
    "MSI: --register-task re-verifies the directory before pointing a SYSTEM task at it");

  const mPrepare = msiSrc.indexOf("prepareInstallDir(installDir);");
  // The config is built, the server's CA (if any) is written beside it, then
  // the credential file — all after the directory was judged and hardened.
  const mWrite = msiSrc.indexOf("writeConfig(installDir, config);");
  const mCheck = msiSrc.indexOf("const verdict = checkWindowsInstallDir(given, process.env);");
  ok(mCheck > 0 && mPrepare > mCheck && mWrite > mPrepare,
    `MSI: main() judges INSTALLFOLDER, hardens it, then writes the credential (${mCheck}, ${mPrepare}, ${mWrite})`);
  ok(/refusing to install: \$\{verdict\.reason\}/.test(msiSrc) && /process\.exit\(1\)/.test(msiSrc),
    "MSI: a refusal exits non-zero, which FAILS the MSI — a silent partial install across a fleet is worse");
}

// ───────────────────────── 8. the .wxs hands the path over intact
console.log("\n8. the MSI passes INSTALLFOLDER without the trailing-backslash quote trap");
{
  const setProps = [...wxs.matchAll(/<SetProperty Id="(WriteAgentConfig|RegisterAgentTask)"[\s\S]*?Value="([^"]*)"/g)];
  ok(setProps.length === 2, `both elevated custom actions were located (${setProps.length})`);
  for (const [, id, value] of setProps) {
    ok(/--install-dir &quot;\[INSTALLFOLDER\]\.&quot;/.test(value),
      `${id}: --install-dir is "[INSTALLFOLDER]." — MSI substitutes a directory WITH its trailing backslash, and a bare "[INSTALLFOLDER]" ends in \\" which CommandLineToArgvW reads as an escaped quote`);
    ok(!/--install-dir &quot;\[INSTALLFOLDER\]&quot;/.test(value),
      `${id}: …and the bare form is gone`);
  }
  ok(msi.checkWindowsInstallDir(`${PF}\\ExSIEM Agent\\.`, WINENV).dir === `${PF}\\ExSIEM Agent`,
    "…and msi-configure.js canonicalises the `\\.` the .wxs appends");
  ok(/INSTALLFOLDER[\s\S]{0,400}reparse point or an untrusted owner/.test(wxs),
    "the .wxs says why it is shaped this way, beside the thing it protects");
}

// ───────────────────────── 9. the reparse-point walk, on real links
console.log("\n9. a link anywhere on the path is found, and the walk is what finds it");
{
  // Node reports both of the Windows reparse tags that matter —
  // IO_REPARSE_TAG_SYMLINK and IO_REPARSE_TAG_MOUNT_POINT (a junction) — on
  // lstat's symbolic-link bit, the same bit a POSIX symlink sets. So the
  // TRAVERSAL is exercisable here even though a junction is not: what the
  // Windows lane adds is a real junction and a real owner, not this loop.
  const { mkdtempSync, mkdirSync, symlinkSync, rmSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const work = mkdtempSync(join(tmpdir(), "exsiem-reparse-"));
  try {
    const real = join(work, "real");
    mkdirSync(join(real, "inner"), { recursive: true });
    const link = join(work, "link");
    symlinkSync(real, link, "dir");

    for (const [name, mod] of [["SEA", sea], ["MSI", msi]] as const) {
      ok(mod.reparsePointOn(join(work, "real", "inner")) === null,
        `${name}: an ordinary directory tree reports no link`);
      ok(mod.reparsePointOn(link) === link, `${name}: the link itself is found (${mod.reparsePointOn(link)})`);
      ok(mod.reparsePointOn(join(link, "ExSIEM Agent")) === link,
        `${name}: a link on a PARENT is found — it redirects the whole subtree, which is the shape that matters`);
      ok(mod.reparsePointOn(join(link, "a", "b", "c")) === link,
        `${name}: …however deep below it the install directory would be`);
      ok(mod.reparsePointOn(join(work, "does-not-exist-yet", "ExSIEM Agent")) === null,
        `${name}: a directory that is simply not there yet is not a link`);
    }
    writeFileSync(join(work, "afile"), "x");
    ok(sea.reparsePointOn(join(work, "afile")) === null, "a plain file is not a link either");
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

console.log(`\n${failed === 0 ? "✅" : "❌"} windows-installer-boundary: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log("   - " + f); process.exit(1); }

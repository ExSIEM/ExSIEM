#!/usr/bin/env node
/**
 * MSI custom-action helper for the ExSIEM Windows agent.
 *
 * Invoked twice by ExSIEMAgent.wxs during a deferred, elevated install:
 *   node msi-configure.js --install-dir <dir> --url <url> --enroll-token <tok> [--server-signing-key <base64>]
 *                         [--server-ca <base64 DER,...>] [--server-fingerprint <sha256 hex>]
 *   node msi-configure.js --install-dir <dir> --register-task
 *
 * It exists as a Node script rather than inline PowerShell in the MSI because
 * the MSI already ships a pinned Node runtime, and because the config-writing
 * half is then plain, testable logic rather than a quoted string inside XML
 * inside a custom action. tests/msi-configure.test.ts exercises buildAgentConfig
 * and parseArgs directly.
 *
 * Zero dependencies — Node core only, matching the agent's own constraint.
 *
 * #StumpIndustriesLLC;)
 */

const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");

// ── PowerShell: the PROGRAM and the DATA stay apart ─────────────────────────
//
// registerTask used to build its script by interpolating the install directory
// into single-quoted PowerShell and hand the result to `powershell.exe
// -Command`. `'` is legal in a Windows directory name and closes that literal:
// an audit reproduced it without executing anything, from the legal path
// `C:\Program Files\ExSIEM'; Write-Output EXSIEM_INDEPENDENT_PROBE; #`, and the
// probe's command came out as code in a DEFERRED, ELEVATED custom action whose
// INSTALLFOLDER an msiexec command line, a transform or a GPO can choose.
//
// So the script below is a module-level CONSTANT and every value it needs
// arrives as an environment variable read with `$env:`, which yields a string
// and never re-parses it. The script travels as UTF-16LE base64 through
// `-EncodedCommand`, the transport agent/exsiem-winsys.js already uses, so no
// quoting rule of cmd.exe or PowerShell can rewrite it on the way in.
//
// Restated here rather than imported, for the same reason creatorSidToStrip is
// below: this script runs inside the installer, before and without the agent's
// modules being loadable from a known path, and stays dependency-free.
// tests/windows-installer-boundary.test.ts keeps the two copies in step.

function encodePowerShell(script) {
  return Buffer.from(String(script), "utf16le").toString("base64");
}

function powerShellArgs(script) {
  return ["-NonInteractive", "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodePowerShell(script)];
}

/** Checked, not assumed: no caller-controlled value may reach the program text. */
function assertNoDataInScript(script, data) {
  for (const [name, value] of Object.entries(data || {})) {
    const v = String(value == null ? "" : value);
    if (v.length >= 4 && String(script).includes(v)) {
      throw new Error(
        `refusing to run PowerShell whose program text contains ${name} (${JSON.stringify(v.slice(0, 120))}). ` +
        "Values are passed as environment data and read with $env:, never interpolated into the script.",
      );
    }
  }
}

function ps(script, data, opts) {
  const vars = data || {};
  assertNoDataInScript(script, vars);
  return execFileSync("powershell.exe", powerShellArgs(script), {
    windowsHide: true,
    env: { ...process.env, ...vars },
    ...(opts || { stdio: "ignore" }),
  });
}

// ── The install directory is a TRUST BOUNDARY ───────────────────────────────
//
// This script writes a live credential into INSTALLFOLDER and registers
// node.exe plus exsiem-agent.js from it as a SYSTEM task at startup. Whoever
// can write there chooses what runs as SYSTEM on the next boot. The MSI's own
// default is [ProgramFiles64Folder]\ExSIEM Agent, which is safe; an
// INSTALLFOLDER supplied on the msiexec line, in a transform or by a
// deployment tool is not, and it crosses the elevation boundary into this
// deferred custom action.
//
// The rules are the ones server/agentInstaller.ts's Initialize-SecureInstallDir
// applies to the PowerShell installer's directory — the owner test, the
// inheritance-free SYSTEM+Administrators DACL, the read-back and the
// reparse-point refusal — plus the trusted-root check, which that installer
// does not need because its install path is fixed.

const SID_SYSTEM = "S-1-5-18";             // NT AUTHORITY\SYSTEM
const SID_ADMINISTRATORS = "S-1-5-32-544"; // BUILTIN\Administrators
const TRUSTED_INSTALL_ROOT_VARS = ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"];
const INSTALL_DIR_ESCAPE_HATCH = "EXSIEM_ALLOW_UNTRUSTED_INSTALL_DIR";
const ILLEGAL_PATH_CHARS = /["<>|?*\u0000-\u001f]/;

function trustedInstallRoots(env) {
  const e = env || {};
  const roots = [];
  for (const name of TRUSTED_INSTALL_ROOT_VARS) {
    const v = String(e[name] || "").trim();
    if (v && !roots.some((r) => r.toLowerCase() === v.toLowerCase())) roots.push(v);
  }
  if (!roots.length) roots.push("C:\\Program Files");
  return roots;
}

function isUnderRoot(root, candidate) {
  const r = String(root || "").trim();
  if (!r) return false;
  const rr = path.win32.resolve(r).replace(/[\\/]+$/, "").toLowerCase() + "\\";
  const c = String(candidate || "").replace(/[\\/]+$/, "").toLowerCase();
  return c.length > rr.length && c.startsWith(rr);
}

/**
 * Canonicalise and judge INSTALLFOLDER, with no filesystem access, so the
 * policy is a pure function a gate can attack on any platform.
 *
 * MSI hands a directory property over WITH a trailing backslash, and the .wxs
 * therefore passes `"[INSTALLFOLDER]."` — a bare `"[INSTALLFOLDER]"` ends in
 * `\"`, which CommandLineToArgvW reads as an ESCAPED QUOTE and which swallowed
 * the following arguments into this one. resolve() folds the `\.` away.
 */
function checkWindowsInstallDir(rawDir, env) {
  const e = env || {};
  const given = String(rawDir == null ? "" : rawDir).trim();
  if (!given) return { ok: false, reason: "--install-dir is empty" };
  if (ILLEGAL_PATH_CHARS.test(given)) {
    return {
      ok: false,
      reason: `--install-dir contains a character Windows does not allow in a path ` +
        `(${JSON.stringify(given.slice(0, 120))}) — refusing it rather than escaping it`,
    };
  }
  if (!/^[A-Za-z]:[\\/]/.test(given)) {
    return {
      ok: false,
      reason: `--install-dir must be an absolute path on a local drive, e.g. C:\\Program Files\\ExSIEM Agent ` +
        `(got ${JSON.stringify(given.slice(0, 120))}). A UNC path, a mapped drive or a relative path is refused: ` +
        "the SYSTEM task would launch its executable from somewhere this machine does not own.",
    };
  }
  const dir = path.win32.resolve(given).replace(/[\\/]+$/, "");
  if (!/^[A-Za-z]:\\./.test(dir)) {
    return { ok: false, reason: `--install-dir resolves to a drive root (${dir}) — the agent is never installed there` };
  }
  const roots = trustedInstallRoots(e);
  if (roots.some((r) => isUnderRoot(r, dir))) return { ok: true, dir, trustedRoot: true };
  if (String(e[INSTALL_DIR_ESCAPE_HATCH] || "").trim()) return { ok: true, dir, trustedRoot: false };
  return {
    ok: false,
    reason:
      `${dir} is not inside a protected Program Files directory (${roots.join(", ")}). ` +
      "This installer writes a live credential there and registers what is in it as a SYSTEM task, so a " +
      "directory an unprivileged account can write to is a direct path to SYSTEM. " +
      `Install to a Program Files subdirectory, or set ${INSTALL_DIR_ESCAPE_HATCH}=1 to accept the risk ` +
      "(the owner check and the SYSTEM/Administrators-only DACL still apply).",
  };
}

/** Every existing component of `dir`, root first. */
function pathChain(dir) {
  // The NATIVE path module, not path.win32: this walks a real filesystem, which
  // on Windows is win32 and everywhere else is posix. Canonicalising the policy
  // is a different job and uses path.win32 explicitly, so it can be judged on
  // any host; this one has to agree with the host it is standing on, and a
  // win32 dirname() applied to /tmp/x walks nothing at all.
  const out = [];
  let cur = path.resolve(String(dir));
  for (;;) {
    out.unshift(cur);
    const up = path.dirname(cur);
    if (!up || up === cur) break;
    cur = up;
  }
  return out;
}

/** A junction or symlink anywhere on the way to `dir`, or null. Node maps both
 *  reparse tags onto lstat's symbolic-link bit; the leaf additionally gets the
 *  FileAttributes::ReparsePoint test in PS_INSPECT_DIR. Not a realpath
 *  comparison: an 8.3 short name in a legal path would fail one. */
function reparsePointOn(dir) {
  for (const p of pathChain(dir)) {
    let st;
    try { st = fs.lstatSync(p); } catch { continue; }
    if (st.isSymbolicLink()) return p;
  }
  return null;
}

const PS_INSPECT_DIR = [
  "$ErrorActionPreference = 'Stop'",
  "$p = $env:EXSIEM_PS_DIR",
  "$item = Get-Item -LiteralPath $p -Force",
  "$reparse = ([int]($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)",
  "$owner = (Get-Acl -LiteralPath $p).Owner",
  "$sid = $owner",
  "try { $sid = (New-Object System.Security.Principal.NTAccount($owner)).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { }",
  "$me = ([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.Value",
  "$inAdmins = $false",
  "try { foreach ($m in (Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)) { if ($m.SID.Value -eq $sid) { $inAdmins = $true } } } catch { }",
  "\"owner=$sid|name=$owner|reparse=$reparse|me=$me|inAdmins=$inAdmins\"",
].join("\n");

/** Initialize-SecureInstallDir's trust rule, applied to a directory that exists. */
function installDirOwnerVerdict(inspectOutput) {
  const text = String(inspectOutput || "");
  // Anchored on a field boundary: an unanchored `me=` also matches inside
  // `name=`, which silently answered CORP\\admin to "who is running this?".
  const field = (k) => (new RegExp(`(?:^|\\|)${k}=([^|\\r\\n]*)`).exec(text) || [])[1] || "";
  const owner = field("owner").trim();
  const name = field("name").trim();
  const me = field("me").trim();
  const reparse = /^true$/i.test(field("reparse").trim());
  const inAdmins = /^true$/i.test(field("inAdmins").trim());
  if (reparse) return { ok: false, reason: "it is a reparse point (a junction or a symbolic link)" };
  if (!owner) return { ok: false, reason: "its owner could not be read" };
  if (owner === SID_SYSTEM || owner === SID_ADMINISTRATORS || (me && owner === me) || inAdmins) {
    return { ok: true, owner, name };
  }
  return {
    ok: false,
    reason: `it is owned by '${name || owner}', which is not SYSTEM, an administrator, or you. ` +
      "An unprivileged user may have pre-created it to capture the SYSTEM agent.",
  };
}

function aceIsSystemOrAdministrators(entry) {
  const e = String(entry || "");
  return /SYSTEM|S-1-5-18|Administrators|S-1-5-32-544/i.test(e)
    && !/Users|Everyone|Authenticated|INTERACTIVE|S-1-1-0|S-1-5-11|S-1-5-32-545/i.test(e);
}

function icaclsEntries(target) {
  const out = execFileSync("icacls.exe", [target], { encoding: "utf8", windowsHide: true });
  const entries = [];
  for (const raw of String(out).split(/\r?\n/)) {
    let line = raw.trim();
    if (!line.includes(":(")) continue;
    if (line.toLowerCase().startsWith(String(target).toLowerCase())) line = line.slice(String(target).length).trim();
    entries.push(line);
  }
  return entries;
}

/**
 * Refuse a redirected or untrusted INSTALLFOLDER, then apply the
 * inheritance-free SYSTEM+Administrators-only DACL and READ IT BACK — applying
 * one and verifying one are different claims, and only the second is worth
 * making about the directory a SYSTEM task launches from.
 */
function prepareInstallDir(dir) {
  if (process.platform !== "win32") {
    fs.mkdirSync(dir, { recursive: true });
    return [];
  }
  const junction = reparsePointOn(dir);
  if (junction) {
    throw new Error(
      `${junction} on the way to ${dir} is a reparse point (junction or symbolic link). ` +
      "A redirected install directory decides what the SYSTEM task launches.",
    );
  }
  if (fs.existsSync(dir)) {
    let seen = "";
    try { seen = String(ps(PS_INSPECT_DIR, { EXSIEM_PS_DIR: dir }, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }) || "").trim(); }
    catch (e) { throw new Error(`could not read the owner of ${dir} (${e.message})`); }
    const verdict = installDirOwnerVerdict(seen);
    if (!verdict.ok) throw new Error(`${dir} already exists and ${verdict.reason}`);
  } else {
    fs.mkdirSync(dir, { recursive: true });
  }

  execFileSync("icacls.exe", [
    dir, "/inheritance:r",
    "/grant:r", `*${SID_SYSTEM}:(OI)(CI)F`,
    "/grant:r", `*${SID_ADMINISTRATORS}:(OI)(CI)F`,
  ], { stdio: "ignore", windowsHide: true });
  let mine = null;
  try {
    mine = creatorSidToStrip(ps("([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.Value",
      {}, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }));
  } catch (e) {
    console.error(`warning: could not read this account's SID (${e.message}); ${dir} may still carry an ACE for it`);
  }
  if (mine) execFileSync("icacls.exe", [dir, "/remove:g", `*${mine}`], { stdio: "ignore", windowsHide: true });

  const entries = icaclsEntries(dir);
  if (!entries.length) throw new Error(`${dir} reported no access-control entries at all`);
  const wrong = entries.filter((x) => !aceIsSystemOrAdministrators(x));
  if (wrong.length) {
    throw new Error(
      `${dir} is still accessible to ${wrong.join(" | ")} after hardening. ` +
      "Only SYSTEM and Administrators may modify the directory a SYSTEM task launches from.",
    );
  }
  const inherited = entries.filter((x) => /\(I\)/.test(x));
  if (inherited.length) {
    throw new Error(`${dir} still carries INHERITED entries (${inherited.join(" | ")}) — /inheritance:r did not take.`);
  }
  return entries;
}

/** Parse `--flag value` pairs. Unknown flags are ignored rather than fatal: an
 *  MSI passes every property it was given, including empty ones. */
function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith("--")) continue;
    const key = a.slice(2);
    const next = argv[i + 1];
    if (next === undefined || next.startsWith("--")) {
      out[key] = true;
    } else {
      out[key] = next;
      i++;
    }
  }
  return out;
}

// The shape check the agent (exsiem-selfupdate.js isEd25519PublicKey) and the
// server (agentSigning.ts isEd25519PublicKeyBase64) both apply: canonical
// base64 of a 44-byte SPKI DER with the Ed25519 OID. Restated here because
// this script runs inside the installer, before and without the agent's
// modules being loadable from a known path, and stays dependency-free.
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
function isEd25519PublicKeyBase64(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9+/]+=*$/.test(value)) return false;
  const der = Buffer.from(value, "base64");
  return der.length === 44
    && der.subarray(0, ED25519_SPKI_PREFIX.length).equals(ED25519_SPKI_PREFIX)
    && der.toString("base64") === value;
}

/**
 * Build the agent-config.json contents.
 *
 * Exactly one credential, never both and never neither. An MSI hands over every
 * declared property whether or not the operator set it, so an unset one arrives
 * as the empty string rather than as undefined — treating "" as "supplied" is
 * how an agent ends up installed with a credential of "" and fails on first
 * boot with a message about a missing key that IS technically present.
 */
function buildAgentConfig({ url, enrollToken, apiKey, serverSigningKey, serverFingerprint }) {
  const u = String(url ?? "").trim().replace(/\/+$/, "");
  const tok = String(enrollToken ?? "").trim();
  const key = String(apiKey ?? "").trim();
  const signingKey = String(serverSigningKey ?? "").trim();
  const pin = String(serverFingerprint ?? "").trim().toLowerCase().replace(/^sha256:/, "").replace(/:/g, "");

  if (!u) throw new Error("EXSIEM_URL is required");
  if (!/^https?:\/\//i.test(u)) throw new Error(`EXSIEM_URL must be http(s): got ${JSON.stringify(u)}`);
  if (tok && key) throw new Error("Supply EXSIEM_ENROLL_TOKEN or EXSIEM_API_KEY, not both");
  if (!tok && !key) throw new Error("EXSIEM_ENROLL_TOKEN or EXSIEM_API_KEY is required");
  // Unset arrives as "" (see above) and means "pin on first contact", as
  // before. A value that is set but not an Ed25519 key fails the install:
  // the agent would start, refuse every manifest and action under a key it
  // cannot use, and say so only in its own log on each endpoint.
  if (signingKey && !isEd25519PublicKeyBase64(signingKey)) {
    throw new Error("EXSIEM_SERVER_SIGNING_KEY is not a base64 Ed25519 public key (expected the server's serverSigningKey from GET /api/agents/signing-key)");
  }

  if (pin && !/^[0-9a-f]{64}$/.test(pin)) {
    throw new Error("EXSIEM_SERVER_FINGERPRINT is not a sha256 fingerprint (64 hex characters)");
  }
  const https = u.toLowerCase().startsWith("https://");

  return {
    url: u,
    ...(tok ? { enrollToken: tok } : { apiKey: key }),
    // Plain http is only ever a lab choice; do not silently downgrade
    // verification for an https deployment. A PINNED server turns CA
    // verification off in favour of the pin: the agent's applyServerTls reads
    // tlsVerify before the fingerprint, so leaving it true would ignore the pin
    // and fail on the self-signed certificate it exists for.
    tlsVerify: https && !pin,
    ...(https && pin ? { serverFingerprint: pin } : {}),
    ...(signingKey ? { serverSigningKey: signingKey } : {}),
  };
}

/**
 * The CA file for EXSIEM_SERVER_CA: the server's certificate(s), base64 DER
 * and comma-separated (the form an MSI property carries without quoting
 * rules), as PEM — followed by the roots compiled into this Node, so an agent
 * installed against a self-signed server keeps working if that server later
 * moves to a public certificate. "" when the property is unset. A value that
 * is set but holds no certificate fails the install: an agent installed with
 * a CA file it cannot use refuses its server, and says so only in its own log.
 */
function serverCaBundle(serverCa) {
  const raw = String(serverCa ?? "").trim();
  if (!raw) return "";
  const { X509Certificate } = require("crypto");
  const pems = [];
  for (const part of raw.split(",")) {
    const b64 = part.trim();
    if (!b64) continue;
    if (!/^[A-Za-z0-9+/]+=*$/.test(b64)) throw new Error("EXSIEM_SERVER_CA is not base64 DER certificates separated by commas");
    let cert;
    try { cert = new X509Certificate(Buffer.from(b64, "base64")); } catch {
      throw new Error("EXSIEM_SERVER_CA holds something that is not an X.509 certificate");
    }
    pems.push(cert.toString().trim());
  }
  if (pems.length === 0) throw new Error("EXSIEM_SERVER_CA holds no certificate");
  let roots = [];
  try { roots = require("tls").rootCertificates; } catch { /* the anchor alone */ }
  return [...pems, ...roots].join("\n") + "\n";
}

/**
 * Write the config with a SYSTEM+Administrators-only ACL.
 *
 * The file holds a live credential — on a fleet install, a shared enrollment
 * token that could enrol attacker machines into the tenant until it expires. The
 * PowerShell installer hardens this same file, and the Linux/macOS/.deb paths
 * chmod 600 it; an MSI that skipped the step would make the fleet token readable
 * by every local user on every endpoint it touched.
 *
 * BOM-less UTF-8 on purpose: JSON.parse refuses a byte-order mark, and a BOM
 * here is what made Windows agents exit "EXSIEM_URL is required" on next boot.
 */
/** The SID of the account running this process — PowerShell's
 *  `[WindowsIdentity]::GetCurrent().User.Value` (whoami exits non-zero inside
 *  the single executable; the first Windows lane run showed it), a bare SID
 *  or whoami's CSV are all read — or null when it is SYSTEM (S-1-5-18), the
 *  Administrators group, or the output cannot be read. Windows gives the CREATOR
 *  of a file an explicit ACE of its own at creation — the parent's CREATOR OWNER
 *  entry, materialised — and `icacls /inheritance:r` leaves it, because it is not
 *  inherited: after the grants the installing account still had (F) on the
 *  credential file. This names the one ACE to strip, by SID, on any language of
 *  Windows. */
function creatorSidToStrip(identityText) {
  const m = /(?:^|["\s,])(S-1-[0-9-]+)"?\s*$/m.exec(String(identityText || "").trim());
  if (!m) return null;
  return m[1] === "S-1-5-18" || m[1] === "S-1-5-32-544" ? null : m[1];
}

function writeConfig(installDir, config) {
  const target = path.join(installDir, "agent-config.json");
  fs.writeFileSync(target, JSON.stringify(config, null, 2), { encoding: "utf8" });

  if (process.platform === "win32") {
    // /inheritance:r drops the inherited drive-root DACL that would otherwise
    // grant BUILTIN\Users read access to the credential.
    execFileSync("icacls.exe", [
      target, "/inheritance:r",
      "/grant:r", "*S-1-5-18:(F)",     // NT AUTHORITY\SYSTEM
      "/grant:r", "*S-1-5-32-544:(F)", // BUILTIN\Administrators
    ], { stdio: "ignore" });
    // …and the installing account's own, materialised-at-creation ACE, which
    // /inheritance:r does not touch (see creatorSidToStrip).
    let mine = null;
    try {
      mine = creatorSidToStrip(ps("[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value",
        {}, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }));
    } catch (e) {
      console.error(`warning: could not read this account's SID (${e.message}); agent-config.json may still carry an ACE for it`);
    }
    if (mine) execFileSync("icacls.exe", [target, "/remove:g", `*${mine}`], { stdio: "ignore" });
  } else {
    fs.chmodSync(target, 0o600);
  }
  return target;
}

/**
 * Register the startup scheduled task.
 *
 * The settings mirror the PowerShell installer exactly, and each one is load
 * bearing on a laptop fleet:
 *   ExecutionTimeLimit 0        — Windows otherwise STOPS the task after 72h.
 *   AllowStartIfOnBatteries     — default task settings refuse to start on battery.
 *   DontStopIfGoingOnBatteries  — and kill a running task when unplugged.
 *   RestartCount/Interval       — recover from a crash without waiting for a reboot.
 */
const TASK_NAME = "ExSIEM Agent";

// Constant program text. The executable, its argument, the working directory
// and the task name arrive as environment data and are read with `$env:`; each
// is then an ordinary string Register-ScheduledTask receives as a parameter
// value and never re-parses. See the note at the top of this file.
const PS_REGISTER_TASK = [
  "$ErrorActionPreference = 'Stop'",
  "$exe = $env:EXSIEM_PS_EXE",
  "$arg = $env:EXSIEM_PS_ARG",
  "$dir = $env:EXSIEM_PS_DIR",
  "$name = $env:EXSIEM_PS_TASK",
  "$action = New-ScheduledTaskAction -Execute $exe -Argument $arg -WorkingDirectory $dir",
  "$trigger = New-ScheduledTaskTrigger -AtStartup",
  "$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest",
  "$settings = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) " +
    "-ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew",
  "Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger " +
    "-Principal $principal -Settings $settings -Force | Out-Null",
  "Start-ScheduledTask -TaskName $name",
].join("\n");

/** What registerTask() will run: the constant script, and the data beside it. */
function registerTaskPlan(installDir) {
  return {
    script: PS_REGISTER_TASK,
    data: {
      EXSIEM_PS_EXE: path.join(installDir, "node", "node.exe"),
      // The stable bootstrap (exsiem-boot.js, AGT-07) when the MSI ships it: it
      // rolls back an upgraded runtime that cannot even load. An MSI built
      // before it was staged runs the runtime directly, as before.
      // QUOTED: Task Scheduler hands Arguments to the program verbatim, and
      // the install directory is always under Program Files — a path with a
      // space — so node.exe was given `C:\Program` as its script. The quotes
      // cannot be broken out of: checkWindowsInstallDir refuses a directory
      // containing `"`. (exsiem-selfupdate.js adoptBootstrap writes the same
      // quoted form, and accepts this one.)
      EXSIEM_PS_ARG: fs.existsSync(path.join(installDir, "exsiem-boot.js")) ? `"${path.join(installDir, "exsiem-boot.js")}"` : `"${path.join(installDir, "exsiem-agent.js")}"`,
      EXSIEM_PS_DIR: String(installDir),
      EXSIEM_PS_TASK: TASK_NAME,
    },
  };
}

function registerTask(installDir) {
  const plan = registerTaskPlan(installDir);
  ps(plan.script, plan.data);
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const given = String(args["install-dir"] ?? "").trim();
  if (!given) {
    console.error("--install-dir is required");
    process.exit(1);
  }
  // JUDGED BEFORE ANY WRITE, and before the task registration that points
  // SYSTEM at whatever is in it. On a non-Windows host (the config-builder
  // gate) the policy does not apply and the path is used as given.
  //
  // HONEST ABOUT WHERE THIS SITS IN THE SEQUENCE. ExSIEMAgent.wxs runs this
  // action After="InstallFiles", so by the time it can refuse, MSI has already
  // laid the payload down. What it still protects is everything that makes
  // that payload dangerous: the live credential is written after this check,
  // and the SYSTEM task is registered after it. A non-zero exit from a
  // Return="check" deferred action fails the install, and MSI rolls the
  // installed files back. Moving the check before InstallFiles would need a
  // custom action that does not run node.exe from INSTALLFOLDER, since
  // node.exe is not there yet.
  let installDir = given;
  if (process.platform === "win32") {
    const verdict = checkWindowsInstallDir(given, process.env);
    if (!verdict.ok) {
      console.error(`[msi-configure] refusing to install: ${verdict.reason}`);
      process.exit(1);
    }
    installDir = verdict.dir;
  }
  try {
    if (args["register-task"]) {
      // Re-verified here too, not only in the config action: this call is what
      // points a SYSTEM task at a directory, and it must not do so at one that
      // has stopped being SYSTEM/Administrators-only since. prepareInstallDir
      // is idempotent.
      prepareInstallDir(installDir);
      registerTask(installDir);
    } else {
      prepareInstallDir(installDir);
      const config = buildAgentConfig({
        url: args["url"],
        enrollToken: args["enroll-token"],
        apiKey: args["api-key"],
        serverSigningKey: args["server-signing-key"],
        serverFingerprint: typeof args["server-fingerprint"] === "string" ? args["server-fingerprint"] : "",
      });
      // The server's certificate, beside the config, inside the directory
      // prepareInstallDir just locked to SYSTEM+Administrators: a CA here
      // decides who the agent believes is its server.
      const caText = config.url.toLowerCase().startsWith("https://")
        ? serverCaBundle(typeof args["server-ca"] === "string" ? args["server-ca"] : "") : "";
      const caPath = path.join(installDir, "server-ca.pem");
      if (caText) {
        fs.writeFileSync(caPath, caText, { encoding: "utf8" });
        config.serverCaPath = caPath;
      } else {
        try { fs.unlinkSync(caPath); } catch { /* none from an earlier install */ }
      }
      writeConfig(installDir, config);
    }
  } catch (e) {
    // A non-zero exit fails the MSI, which is what should happen: a silent
    // partial install across a fleet is far worse than a visible failure in the
    // deployment report.
    console.error(`[msi-configure] ${e.message}`);
    process.exit(1);
  }
}

if (require.main === module) main();

module.exports = {
  parseArgs, buildAgentConfig, serverCaBundle, creatorSidToStrip, writeConfig, registerTask, isEd25519PublicKeyBase64,
  // The elevated-custom-action boundary, exported so a gate can attack it as a
  // pure function on any platform (tests/windows-installer-boundary.test.ts).
  checkWindowsInstallDir, installDirOwnerVerdict, trustedInstallRoots, registerTaskPlan,
  encodePowerShell, powerShellArgs, assertNoDataInScript, aceIsSystemOrAdministrators,
  reparsePointOn, prepareInstallDir, INSTALL_DIR_ESCAPE_HATCH, PS_REGISTER_TASK, PS_INSPECT_DIR, TASK_NAME,
};

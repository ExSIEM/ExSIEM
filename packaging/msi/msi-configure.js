#!/usr/bin/env node
/**
 * MSI custom-action helper for the ExSIEM Windows agent.
 *
 * Invoked twice by ExSIEMAgent.wxs during a deferred, elevated install:
 *   node msi-configure.js --install-dir <dir> --url <url> --enroll-token <tok> [--server-signing-key <base64>]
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
function buildAgentConfig({ url, enrollToken, apiKey, serverSigningKey }) {
  const u = String(url ?? "").trim().replace(/\/+$/, "");
  const tok = String(enrollToken ?? "").trim();
  const key = String(apiKey ?? "").trim();
  const signingKey = String(serverSigningKey ?? "").trim();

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

  return {
    url: u,
    ...(tok ? { enrollToken: tok } : { apiKey: key }),
    // Plain http is only ever a lab choice; do not silently downgrade
    // verification for an https deployment.
    tlsVerify: u.toLowerCase().startsWith("https://"),
    ...(signingKey ? { serverSigningKey: signingKey } : {}),
  };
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
      mine = creatorSidToStrip(execFileSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command",
        "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value"], { encoding: "utf8", windowsHide: true }));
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
function registerTask(installDir) {
  const nodeExe = path.join(installDir, "node", "node.exe");
  const agentJs = path.join(installDir, "exsiem-agent.js");
  const ps = [
    `$action = New-ScheduledTaskAction -Execute '${nodeExe}' -Argument '${agentJs}' -WorkingDirectory '${installDir}'`,
    `$trigger = New-ScheduledTaskTrigger -AtStartup`,
    `$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest`,
    `$settings = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) ` +
      `-ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew`,
    `Register-ScheduledTask -TaskName 'ExSIEM Agent' -Action $action -Trigger $trigger ` +
      `-Principal $principal -Settings $settings -Force | Out-Null`,
    `Start-ScheduledTask -TaskName 'ExSIEM Agent'`,
  ].join("; ");
  execFileSync("powershell.exe", ["-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps], { stdio: "ignore" });
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const installDir = String(args["install-dir"] ?? "").trim();
  if (!installDir) {
    console.error("--install-dir is required");
    process.exit(1);
  }
  try {
    if (args["register-task"]) {
      registerTask(installDir);
    } else {
      writeConfig(installDir, buildAgentConfig({
        url: args["url"],
        enrollToken: args["enroll-token"],
        apiKey: args["api-key"],
        serverSigningKey: args["server-signing-key"],
      }));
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

module.exports = { parseArgs, buildAgentConfig, creatorSidToStrip, writeConfig, registerTask, isEd25519PublicKeyBase64 };

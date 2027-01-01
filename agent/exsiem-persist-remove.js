/**
 * Removing an autorun an attacker planted — the response half of
 * exsiem-persist.js, which until now could only watch one appear.
 *
 * An analyst who saw "Persistence added autorun: run-key HKLM\…\Run — evil.exe"
 * had nothing to press. They could kill the process and quarantine the binary,
 * and the machine would start it again at the next boot, because the autorun
 * entry outlives both.
 *
 * TWO RULES SHAPE EVERYTHING HERE.
 *
 * 1. THE CONSOLE NEVER NAMES A PATH. The action carries `{surface, id}` — the
 *    exact identifier the agent itself reported — and the agent re-enumerates
 *    its own persistence surfaces and removes ONLY an entry it can still see
 *    with that exact surface and id. A console that could hand an endpoint a
 *    free path would be a console that can delete `/etc/crontab` or
 *    `HKLM\…\Winlogon\Userinit` on every host it manages, which is a fleet
 *    bricked from one compromised session. An id that no longer matches
 *    anything is reported as not present; it is never guessed at.
 *
 * 2. DISABLE WHERE DISABLING EXISTS; BACK UP WHERE IT DOES NOT. A systemd unit
 *    and a scheduled task are DISABLED, not deleted — the unit file and the task
 *    definition stay for whoever has to work out what happened, and re-enabling
 *    is one command. Where there is nothing to disable (a registry value, a line
 *    in a crontab) the previous state is written to the quarantine directory
 *    BEFORE the change, so there is always a way back. Every quarantine engine
 *    eventually quarantines something it should not have; this one is not
 *    special.
 *
 * REFUSED SURFACES are refused on purpose, not by omission:
 *   • winlogon  — Winlogon\Shell and Userinit are how Windows starts a session.
 *                 Deleting one does not remove malware, it makes the host
 *                 impossible to log in to. Collect the value and fix it with a
 *                 human present.
 *   • service   — a Windows service name is one typo away from a boot-critical
 *                 one, and this action arrives from a console, in bulk.
 *   • shell-profile / rc-local — the record's `command` is a hash of the WHOLE
 *                 file, so there is no single entry to take out; removing the
 *                 autorun would mean truncating a file with legitimate content
 *                 in it. Quarantine the file with quarantine_file instead, which
 *                 is reversible and says what it did.
 *   • login-item — macOS login items live in an opaque per-user store with no
 *                 safe scripted removal; osascript deletion here has silently
 *                 removed the wrong item often enough not to be worth it.
 *   • systemd units the distribution ships, or that the host boots, logs in,
 *                 talks to the network or reports with. The persistence monitor
 *                 enumerates /lib/systemd/system and /usr/lib/systemd/system
 *                 too, so without this a remove_persistence of sshd.service or
 *                 systemd-networkd.service was `systemctl disable --now` of it,
 *                 fleet-wide, from one console — the exact thing the Windows
 *                 `service` refusal above exists to prevent. A unit whose file
 *                 lives in a vendor directory is refused (an attacker's autorun
 *                 lives under /etc/systemd/system; a vendor unit an attacker
 *                 EDITED needs a human at the machine), and so is any unit
 *                 whose name matches PROTECTED_UNIT_PATTERNS wherever it lives.
 *
 * Zero npm dependencies (Node core plus the sibling exsiem-persist.js, whose
 * crontab parser minted the record being matched), and every impurity is
 * injectable so the decision logic is testable without a live OS — the same
 * pattern as exsiem-persist.js and exsiem-files.js.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const nodeFs = require("fs");
const nodePath = require("path");
const { execFileSync } = require("child_process");

/** Unit files here are the distribution's, not an attacker's. */
const VENDOR_UNIT_DIRS = ["/lib/systemd/", "/usr/lib/systemd/", "/usr/local/lib/systemd/", "/run/systemd/"];

/**
 * Units this will not disable by name, wherever the file lives: what the host
 * boots with, logs in with, reaches the network with, keeps time and logs
 * with, and the agent itself. Matched case-insensitively against the unit
 * name without its .service/.timer suffix; an instance (getty@tty1) matches
 * through its template name.
 */
const PROTECTED_UNIT_PATTERNS = [
  /^sshd?(@|$)/, /^systemd-/, /^dbus/, /^network/, /^networkmanager/, /^wpa_supplicant/, /^dhcpcd/, /^dhclient/,
  /^cron/, /^anacron/, /^exsiem/, /^rsyslog/, /^syslog/, /^journal/, /^auditd?$/,
  /^getty(@|$)/, /^serial-getty(@|$)/, /^console-getty/, /^user(@|$)/, /^user-runtime-dir(@|$)/,
  /^polkit/, /^udev/, /^chronyd?$/, /^ntpd?$/, /^ntpsec/, /^timesyncd/,
  /^firewalld$/, /^ip6?tables$/, /^nftables$/, /^ufw$/,
  /^lvm2-/, /^dm-event/, /^multipathd/, /^mdmonitor/,
  /^sssd/, /^winbind/, /^nslcd/, /^gdm/, /^sddm/, /^lightdm/,
  /^init$/, /^rescue$/, /^emergency$/,
];

/**
 * Why `unit` (with its file at `unitPath`) must not be disabled, or null when
 * it may be. Pure apart from an optional realpath through `fs`, which catches a
 * unit file under /etc/systemd/system that is a symlink to a vendor one.
 */
function unitRefusalReason(unit, unitPath, fs) {
  const name = String(unit || "").replace(/\.(service|timer)$/i, "").toLowerCase();
  if (!name) return "could not work out the unit name from the record";
  const template = name.replace(/@.*$/, "@");
  for (const re of PROTECTED_UNIT_PATTERNS) {
    if (re.test(name) || re.test(template)) {
      return `${unit} is a unit this host boots, logs in, reaches the network or reports with (matches ${re}) — disabling it from a console stops it on every host at once; stop it with a human at the machine`;
    }
  }
  const candidates = [String(unitPath || "")];
  if (fs && typeof fs.realpathSync === "function" && unitPath) {
    try { candidates.push(String(fs.realpathSync(unitPath))); } catch { /* not there, or not resolvable — the lexical path still counts */ }
  }
  for (const p of candidates) {
    const norm = nodePath.posix.normalize(p.replace(/\\/g, "/"));
    for (const dir of VENDOR_UNIT_DIRS) {
      if (norm.startsWith(dir)) {
        return `${unit}'s unit file is ${p}, under the vendor directory ${dir.slice(0, -1)} — that is a unit the distribution ships, not one an attacker planted (those live under /etc/systemd/system); if it was edited, it needs a human at the machine`;
      }
    }
  }
  return null;
}

/** Surfaces this module will act on, and how. Anything not named here is
 *  refused with a reason — see the header. */
const REMOVABLE_SURFACES = {
  // Linux
  "cron": "line",                    // one line inside a crontab file
  "cron-script": "quarantine",       // a whole file in cron.daily/… — move it aside
  "systemd-service": "disable-unit",
  "systemd-timer": "disable-unit",
  // Windows
  "run-key": "reg-value",
  "startup-folder": "quarantine",
  "scheduled-task": "disable-task",
  "ifeo": "reg-value",
  "wmi-subscription": "remove-cim-binding", // the binding is what fires; filter and consumer stay, inert
  // macOS
  "launch-item": "quarantine",
};

const REFUSED_SURFACES = {
  "winlogon": "Winlogon Shell/Userinit is how Windows starts a session — removing it does not remove malware, it makes the host impossible to log in to. Collect the value and fix it with a human at the machine.",
  "service": "a Windows service name is one typo away from a boot-critical one, and this command arrives from a console in bulk. Stop the service and quarantine its image instead.",
  "shell-profile": "the record covers a whole profile file, not one entry — there is nothing here to remove without truncating a file that has legitimate content. Use quarantine_file on the file itself.",
  "rc-local": "the record covers the whole rc.local script, not one entry. Use quarantine_file on the file itself.",
  "login-item": "macOS login items have no safe scripted removal — deletion by name removes the wrong item often enough not to offer it.",
  "wmi-consumer": "an unbound WMI consumer runs nothing — what fires is the binding, and every binding is a wmi-subscription record that can be removed from the console. Deleting the consumer by name while its filter waits is the cleanup an attacker's re-arm script expects; remove the binding, then clear the consumer and filter by hand (Remove-CimInstance) with the host in view.",
};

/** A WMI filter or consumer name is pasted into a PowerShell command line, so
 *  it is whitelisted, not escaped: a name outside this pattern is refused. */
const WMI_NAME_RE = /^[A-Za-z0-9 _.\-]{1,128}$/;

/** The PowerShell that removes exactly the __FilterToConsumerBinding joining
 *  `filter` to `consumer` — nothing else in root/subscription. Exit 3 when no
 *  such binding exists any more, so the caller can say "nothing was changed". */
function wmiRemoveBindingScript(filter, consumer) {
  const q = (s) => `'${String(s).replace(/'/g, "''")}'`;
  return `$ns='root/subscription'; $f=${q(filter)}; $c=${q(consumer)}; ` +
    "$b=@(Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding -ErrorAction Stop | Where-Object { ([string]$_.Filter.Name) -eq $f -and ([string]$_.Consumer.Name) -eq $c }); " +
    "if ($b.Count -eq 0) { Write-Output 'NOBINDING'; exit 3 }; " +
    "$b | ForEach-Object { Remove-CimInstance -InputObject $_ -ErrorAction Stop; Write-Output ('REMOVED ' + $f + ' -> ' + $c) }";
}

/** Where the undo record for a non-file removal is written. Shares the
 *  quarantine directory with exsiem-files.js so there is one place to look. */
function persistBackupDir(installDir) {
  return nodePath.join(installDir, "quarantine", "persistence");
}

function nowStamp() {
  return new Date().toISOString().replace(/[:.]/g, "-");
}

/**
 * Decide what to do about `{surface, id}` WITHOUT touching anything.
 *
 * Split out from the doing so the whole decision — refused surface, unknown
 * surface, id that no longer matches, ambiguous match — is testable with a
 * plain array of records and no operating system involved.
 *
 * `records` is what exsiem-persist.js's enumerate() returned just now.
 */
function planRemoval(records, surface, id) {
  if (typeof surface !== "string" || !surface) return { ok: false, reason: "no surface given" };
  if (typeof id !== "string" || !id) return { ok: false, reason: "no id given" };

  if (REFUSED_SURFACES[surface]) {
    return { ok: false, refused: true, reason: `${surface} autoruns are not removable from the console: ${REFUSED_SURFACES[surface]}` };
  }
  const how = REMOVABLE_SURFACES[surface];
  if (!how) return { ok: false, reason: `unknown persistence surface "${surface}"` };

  // EXACT match on both fields. Not a prefix, not a case-insensitive compare,
  // not "the closest one": the id is a value this agent minted itself, so an
  // inexact match means the machine changed underneath the command and the
  // right answer is to do nothing and say so.
  const matches = (records || []).filter((r) => r && r.surface === surface && r.id === id);
  if (matches.length === 0) {
    return { ok: false, reason: `no ${surface} autorun with that id is present on this host any more — nothing was changed` };
  }
  if (matches.length > 1) {
    // Ids are meant to be unique per surface. If they are not, removing "one of
    // them" is a coin flip on a privileged change.
    return { ok: false, reason: `${matches.length} ${surface} autoruns share that id — refusing to guess which one was meant` };
  }
  return { ok: true, how, record: matches[0] };
}

/**
 * Put the edited text in place of `filePath`, whole, or leave the file alone.
 *
 * The rewrite re-read the file, compared it, and then wrote over it in place
 * with writeFileSync: a `crontab -e` or a package script saving between that
 * comparison and the write was overwritten, and a crash mid-write left a
 * truncated crontab. Now the new text is written to a hidden file beside it
 * (cron ignores dot-files), given the original's owner and mode, and renamed
 * over it — after one last look: the same inode as at the start, still not a
 * link, and still the text that was read. What remains is the instant between
 * that look and the rename; nothing cron's own tools honour can lock it away.
 *
 * Returns { ok } or { ok: false, reason }.
 */
function publishEdited(fs, path, filePath, before, text, startStat) {
  const changed = { ok: false, reason: `${filePath} was changed by something else while this ran` };
  if (!startStat || typeof fs.renameSync !== "function" || typeof fs.openSync !== "function") {
    // A filesystem stand-in with no rename: the previous compare-then-write.
    if (fs.readFileSync(filePath, "utf8") !== before) return changed;
    fs.writeFileSync(filePath, text, { mode: 0o600 });
    return { ok: true };
  }
  const tmp = path.join(path.dirname(filePath), `.${path.basename(filePath)}.exsiem-${process.pid}`);
  let fd = null;
  try {
    fd = fs.openSync(tmp, "wx", startStat.mode & 0o7777);
    const buf = Buffer.from(text, "utf8");
    for (let off = 0; off < buf.length;) {
      const n = fs.writeSync(fd, buf, off, buf.length - off);
      if (!(n > 0)) throw new Error("the disk accepted no more of the file");
      off += n;
    }
    try { fs.fchownSync(fd, startStat.uid, startStat.gid); } catch (e) { if (process.platform !== "win32") throw e; }
    fs.fchmodSync(fd, startStat.mode & 0o7777);
    fs.fsyncSync(fd);
    fs.closeSync(fd); fd = null;
    const now = fs.lstatSync(filePath);
    if (now.isSymbolicLink() || !now.isFile() || now.ino !== startStat.ino || now.dev !== startStat.dev) {
      fs.unlinkSync(tmp);
      return { ok: false, reason: `${filePath} was replaced by something else while this ran` };
    }
    if (fs.readFileSync(filePath, "utf8") !== before) { fs.unlinkSync(tmp); return changed; }
    fs.renameSync(tmp, filePath);
    return { ok: true };
  } catch (e) {
    if (fd !== null) { try { fs.closeSync(fd); } catch { /* already closed */ } }
    try { fs.unlinkSync(tmp); } catch { /* never created */ }
    return { ok: false, reason: `the edited ${filePath} could not be written (${e && e.message ? e.message : String(e)})` };
  }
}

/**
 * Remove one autorun. Returns { status, result } in the same shape the action
 * channel expects, and never throws.
 *
 * deps: { fs, path, exec, platform, installDir, enumerate }
 *   exec(file, args) -> { stdout, code }  (execFileSync by default)
 *   enumerate()      -> the persistence records as seen RIGHT NOW
 *   quarantine(path) -> the exsiem-files.js quarantineFile, injected so the two
 *                       modules share one quarantine directory and one undo path
 */
function removePersistence(params, deps) {
  const fs = deps.fs || nodeFs;
  const path = deps.path || nodePath;
  const installDir = deps.installDir;
  const exec = deps.exec || defaultExec;
  const fail = (message, extra) => ({ status: "failed", result: { message, stdout: "", stderr: "", exitCode: null, commands: [], ...(extra || {}) } });

  let records;
  try {
    records = deps.enumerate();
  } catch (e) {
    return fail(`could not enumerate this host's autoruns, so nothing was removed: ${e.message}`);
  }

  const plan = planRemoval(records, params && params.surface, params && params.id);
  if (!plan.ok) return fail(plan.reason, plan.refused ? { refused: true } : undefined);

  const rec = plan.record;
  const commands = [];
  try {
    switch (plan.how) {
      case "quarantine": {
        // A whole file IS the autorun. Move it where it cannot run, keeping the
        // hash and the original path — restore_file puts it back.
        if (!deps.quarantine) return fail("this build cannot quarantine files, so the autorun was left in place");
        const q = deps.quarantine(rec.path, { fs, path, installDir, reason: `persistence ${rec.surface}` });
        if (!q || q.ok === false) return fail(`could not move the autorun aside: ${(q && q.error) || "unknown error"}`);
        return done(`quarantined the ${rec.surface} autorun ${rec.path}`, { quarantinePath: q.quarantinePath, sha256: q.sha256, reversible: "restore_file" });
      }

      case "line": {
        // One line inside a file that has other, legitimate lines in it.
        const filePath = rec.path;
        // Which file this is, before it is read: the rewrite refuses a link
        // (it would replace the link, or write through it to another file) and
        // a file that is no longer this one when the new text is published.
        const startStat = typeof fs.lstatSync === "function" ? fs.lstatSync(filePath) : null;
        if (startStat && (startStat.isSymbolicLink() || !startStat.isFile())) return fail(`${filePath} is ${startStat.isSymbolicLink() ? "a symbolic link" : "not a regular file"} — refusing to rewrite it; nothing was changed`);
        const before = fs.readFileSync(filePath, "utf8");
        const lines = before.split(/\r?\n/);
        // The id names the entry by a digest of its text (exsiem-persist.js
        // cronEntryIds), never by position, so the record found for it IS the
        // entry that was asked about. The line is then found by its COMMAND
        // text, and only when exactly one line still carries it.
        //
        // The record's command is NOT the raw line: the monitor's parser
        // collapsed whitespace and, for a system crontab, dropped the user
        // column ("* * * * *\troot\t/tmp/evil" became "* * * * * /tmp/evil").
        // So each line is put through the SAME parser, with the same
        // has-a-user-column decision the collector made for this file, and
        // compared whole. A raw `includes()` never matched /etc/crontab or
        // /etc/cron.d/* at all and reported "no longer in the file" while the
        // autorun was still there.
        const needle = String(rec.command || "").trim().split(/\s+/).join(" ");
        if (!needle) return fail("the autorun record carries no command text to match, so nothing was removed");
        const parseLine = deps.parseCrontab || require("./exsiem-persist").parseCrontab;
        const hasUser = cronFileHasUserColumn(filePath);
        const hits = [];
        lines.forEach((l, i) => {
          const [e] = parseLine(l, { hasUser });
          if (e && `${e.schedule} ${e.command}` === needle) hits.push([l, i]);
        });
        if (hits.length === 0) return fail(`the line is no longer in ${filePath} — nothing was changed`);
        if (hits.length > 1) return fail(`${hits.length} lines in ${filePath} carry that command — refusing to guess which one was meant`);
        // Now, and only now, back up the WHOLE file: rewriting a crontab is
        // exactly the operation where "I only removed one line" turns out to
        // be wrong. (Backing up before the match filled the quarantine
        // directory with a copy per failed attempt.)
        const backup = writeBackup(fs, path, installDir, `${rec.surface}-${safeName(filePath)}`, before);
        const [, idx] = hits[0];
        lines.splice(idx, 1);
        // Nothing locks a crontab against `crontab -e` or a package script.
        // If it changed while this ran, writing would undo that change: stop.
        const published = publishEdited(fs, path, filePath, before, lines.join("\n"), startStat);
        if (!published.ok) return fail(`${published.reason} — nothing was changed; try again`, { backupPath: backup });
        return done(`removed the ${rec.surface} entry from ${filePath}`, { backupPath: backup, removedLine: hits[0][0].slice(0, 500), reversible: "the whole file was backed up before the edit" });
      }

      case "disable-unit": {
        // Disabled, NOT deleted. The unit file stays for whoever investigates,
        // and `systemctl enable --now <unit>` is the undo.
        const unit = rec.id.split("|").slice(1).join("|");
        if (!unit) return fail("could not work out the unit name from the record");
        // Not a vendor unit, not one the host cannot boot/log in/report
        // without — an explicit refusal with the reason, never a quiet no-op.
        const why = unitRefusalReason(unit, rec.path, fs);
        if (why) return fail(`refusing to disable ${unit}: ${why}`, { refused: true, unit });
        const r = exec("systemctl", ["disable", "--now", unit]);
        commands.push(`systemctl disable --now ${unit}`);
        if (r.code !== 0) return fail(`systemctl disable failed (exit ${r.code}): ${r.stdout}`, { commands });
        return done(`disabled ${unit} — the unit file was left in place for investigation`, { unit, commands, reversible: `systemctl enable --now ${unit}` });
      }

      case "disable-task": {
        const task = rec.id.split("|").slice(1).join("|");
        if (!task) return fail("could not work out the task name from the record");
        const r = exec("schtasks", ["/Change", "/TN", task, "/DISABLE"]);
        commands.push(`schtasks /Change /TN "${task}" /DISABLE`);
        if (r.code !== 0) return fail(`schtasks disable failed (exit ${r.code}): ${r.stdout}`, { commands });
        return done(`disabled the scheduled task ${task} — the definition was left in place for investigation`, { task, commands, reversible: `schtasks /Change /TN "${task}" /ENABLE` });
      }

      case "reg-value": {
        // A registry value has nothing to disable, so the value is written to
        // the quarantine directory before it is deleted.
        const parts = rec.id.split("|");
        const key = rec.surface === "ifeo" ? rec.path : parts.slice(1, -1).join("|");
        const value = rec.surface === "ifeo" ? "Debugger" : parts[parts.length - 1];
        if (!key || !value) return fail("could not work out the registry key and value from the record");
        const backup = writeBackup(fs, path, installDir, `${rec.surface}-${safeName(key + "-" + value)}`,
          JSON.stringify({ key, value, command: rec.command, surface: rec.surface, id: rec.id, capturedAt: new Date().toISOString() }, null, 2));
        const r = exec("reg", ["delete", key, "/v", value, "/f"]);
        commands.push(`reg delete "${key}" /v "${value}" /f`);
        if (r.code !== 0) return fail(`reg delete failed (exit ${r.code}): ${r.stdout}`, { commands });
        return done(`removed the ${rec.surface} value ${value} from ${key}`, { key, value, backupPath: backup, commands, reversible: `reg add "${key}" /v "${value}" /t REG_SZ /d <the command in ${backup}>` });
      }

      case "remove-cim-binding": {
        // The record id is wmi-subscription|<filter name>|<consumer name>. Only
        // the binding goes: the __EventFilter and the consumer stay in place for
        // investigation, inert without a binding, and the monitor reports the
        // consumer as staged from the next scan.
        const parts = rec.id.split("|");
        const filter = parts[1] || "";
        const consumer = parts.slice(2).join("|");
        if (!filter || !consumer) return fail("could not work out the filter and consumer names from the record");
        if (!WMI_NAME_RE.test(filter) || !WMI_NAME_RE.test(consumer)) {
          return fail(`the WMI filter or consumer name carries characters this action does not pass to PowerShell (${filter} -> ${consumer}); remove the binding by hand with Remove-CimInstance`);
        }
        const backup = writeBackup(fs, path, installDir, `wmi-subscription-${safeName(filter + "-" + consumer)}`,
          JSON.stringify({ filter, consumer, command: rec.command, surface: rec.surface, id: rec.id, capturedAt: new Date().toISOString() }, null, 2));
        const r = exec("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", wmiRemoveBindingScript(filter, consumer)]);
        commands.push(`powershell -NoProfile -NonInteractive -Command <Remove-CimInstance the __FilterToConsumerBinding ${filter} -> ${consumer}>`);
        if (r.code === 3) return fail(`no __FilterToConsumerBinding joins filter ${filter} to consumer ${consumer} any more — nothing was changed`, { commands });
        if (r.code !== 0) return fail(`Remove-CimInstance failed (exit ${r.code}): ${r.stdout}`, { commands });
        return done(`removed the WMI binding ${filter} -> ${consumer}; the filter and consumer were left in place, inert without a binding, and the consumer is reported as staged from the next scan`,
          { filter, consumer, backupPath: backup, commands, reversible: `New-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -Property @{ Filter = <the __EventFilter named ${filter}>; Consumer = <the consumer named ${consumer}> } — both objects are still present` });
      }

      default:
        return fail(`no removal is implemented for ${plan.how}`);
    }
  } catch (e) {
    return fail(`removing the autorun failed: ${e.message}`, { commands });
  }

  function done(message, extra) {
    return { status: "completed", result: {
      message, stdout: "", stderr: "", exitCode: 0, commands,
      surface: rec.surface, id: rec.id, techniqueId: rec.techniqueId || null,
      ...(extra || {}),
    } };
  }
}

function safeName(s) {
  return String(s).replace(/[^A-Za-z0-9._-]+/g, "_").slice(-120);
}

/**
 * The same decision exsiem-persist.js's collector makes: /etc/crontab and
 * /etc/cron.d/* carry a user column between the schedule and the command; a
 * per-user spool file (/var/spool/cron/...) does not.
 */
function cronFileHasUserColumn(filePath) {
  const p = String(filePath || "");
  return p === "/etc/crontab" || p.startsWith("/etc/cron.d/");
}

function writeBackup(fs, path, installDir, name, body) {
  const dir = persistBackupDir(installDir);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const p = path.join(dir, `${nowStamp()}-${safeName(name)}.bak`);
  fs.writeFileSync(p, body, { mode: 0o600 });
  return p;
}

function defaultExec(file, args) {
  try {
    const stdout = execFileSync(file, args, { encoding: "utf8", timeout: 30_000, windowsHide: true });
    return { stdout: String(stdout || ""), code: 0 };
  } catch (e) {
    return { stdout: String((e && (e.stdout || e.message)) || ""), code: e && Number.isInteger(e.status) ? e.status : 1 };
  }
}

/**
 * Reboot the host.
 *
 * `delaySecs` is bounded and defaulted to a minute rather than zero: somebody is
 * often sitting at the machine, and an unannounced instant reboot from a console
 * loses their work. It is a REQUEST to the OS — this returns as soon as the
 * reboot is scheduled, because a process that waited for the reboot it asked for
 * would never report anything.
 */
function restartHost(params, deps) {
  const platform = deps.platform || process.platform;
  const exec = deps.exec || defaultExec;
  const raw = params && params.delaySecs;
  const delaySecs = Number.isInteger(raw) ? Math.min(Math.max(raw, 0), 3600) : 60;
  const commands = [];
  let r;
  if (platform === "win32") {
    // shutdown /r /t <secs>. /f forces applications closed once the timer runs
    // out; without it a single dialog box holds the reboot forever and the
    // console is told the host restarted when it did not.
    r = exec("shutdown", ["/r", "/t", String(delaySecs), "/f", "/c", "ExSIEM: restart requested from the console"]);
    commands.push(`shutdown /r /t ${delaySecs} /f`);
  } else if (platform === "darwin") {
    // macOS shutdown takes minutes, and `+0` means now.
    const mins = Math.ceil(delaySecs / 60);
    r = exec("shutdown", ["-r", delaySecs === 0 ? "now" : `+${mins}`]);
    commands.push(`shutdown -r ${delaySecs === 0 ? "now" : `+${mins}`}`);
  } else {
    const mins = Math.ceil(delaySecs / 60);
    r = exec("shutdown", ["-r", delaySecs === 0 ? "now" : `+${mins}`, "ExSIEM: restart requested from the console"]);
    commands.push(`shutdown -r ${delaySecs === 0 ? "now" : `+${mins}`}`);
  }
  if (r.code !== 0) {
    return { status: "failed", result: { message: `could not schedule a restart (exit ${r.code}): ${r.stdout}`, stdout: r.stdout, stderr: "", exitCode: r.code, commands } };
  }
  return { status: "completed", result: {
    message: delaySecs === 0 ? "restarting now" : `restart scheduled in ${delaySecs}s`,
    delaySecs, stdout: r.stdout, stderr: "", exitCode: 0, commands,
  } };
}

module.exports = {
  removePersistence,
  restartHost,
  planRemoval,
  persistBackupDir,
  unitRefusalReason,
  cronFileHasUserColumn,
  REMOVABLE_SURFACES,
  REFUSED_SURFACES,
  WMI_NAME_RE,
  wmiRemoveBindingScript,
  PROTECTED_UNIT_PATTERNS,
  VENDOR_UNIT_DIRS,
};

/**
 * ExSIEM Endpoint Agent — file collection, quarantine and restore.
 *
 * WHY. An analyst could kill a process and never obtain the binary that started
 * it, and could not take a file out of harm's way from the console. Killing a
 * process without touching what spawned it is a temporary result: the file is
 * still there, and so is whatever runs it next.
 *
 * THREE OPERATIONS, and the third is not optional:
 *   collect     read it, hash it, hand it to the caller to upload. Changes
 *               nothing on the endpoint.
 *   quarantine  MOVE it somewhere it cannot execute, remembering where it came
 *               from and what it hashed to.
 *   restore     put it back. Every quarantine engine ever built has eventually
 *               quarantined something it should not have, so recovery is part of
 *               the feature, not a follow-up.
 *
 * THE GUARDRAILS ARE HERE, not only on the server, and they are stricter here.
 * The server can check that a path is well-formed; only the endpoint knows what
 * is ON that path and what removing it would do. So this refuses to quarantine
 * anything the operating system needs to boot, anything belonging to the agent
 * itself, and anything that is not a regular file. An operator with a console
 * and a typo must not be able to render a fleet unbootable.
 *
 * Every external effect is injected, so the whole thing is unit-testable with no
 * live filesystem. Zero dependencies.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const nodeFs = require("fs");
const nodePath = require("path");
const crypto = require("crypto");

/** Biggest file we will read into a collection. Bigger than this needs a plan. */
const MAX_COLLECT_BYTES = 64 * 1024 * 1024;

/**
 * Paths that must never be quarantined, whatever the console says.
 *
 * Not an anti-malware judgement — a bootability one. Everything here is
 * something the machine needs to start, or something the agent needs to keep
 * reporting after the operation. Prefix-matched case-insensitively on Windows
 * AND on macOS (whose default filesystem is case-insensitive, so /System and
 * /system are the same directory; a case-sensitive compare never matched a
 * real macOS path against this lower-case list). Linux is case-sensitive and
 * compared as such.
 *
 * Linux: /lib64 and /usr/lib64 are where RHEL, Fedora and SUSE keep glibc and
 * the dynamic loader; /lib32, /libx32, /usr/lib32, /usr/libx32 are Debian's
 * multilib counterparts; /usr/libexec holds the helpers login and sshd need on
 * Fedora/RHEL (sshd-session, sudo, polkit) and on Debian 11+.
 */
const PROTECTED_PREFIXES = {
  win32: [
    "c:\\windows\\system32", "c:\\windows\\syswow64", "c:\\windows\\winsxs",
    "c:\\windows\\boot", "c:\\bootmgr", "c:\\program files\\exsiem agent",
  ],
  darwin: ["/system", "/usr/lib", "/usr/libexec", "/usr/bin", "/usr/sbin", "/bin", "/sbin", "/opt/exsiem-agent", "/library/launchdaemons"],
  linux: [
    "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64", "/usr/lib32", "/usr/libx32", "/usr/libexec",
    "/lib", "/lib64", "/lib32", "/libx32", "/boot", "/etc/systemd", "/opt/exsiem-agent",
  ],
};

function normalizeForCompare(platform, p) {
  const s = String(p || "");
  if (platform === "win32") return s.replace(/\//g, "\\").toLowerCase();
  if (platform === "darwin") return s.toLowerCase();
  return s;
}

/**
 * What a path really names, for the protected-prefix check: resolved
 * lexically (so "/tmp/../usr/bin/ls" is "/usr/bin/ls"), then through the
 * filesystem — the real path of the deepest ancestor that exists, with the
 * rest of the path joined back on, so a destination that does not exist yet is
 * still resolved through any symlinked parent. Returns null when `fs` cannot
 * resolve (no realpathSync — an injected test fs — or a loop/permission error);
 * the caller then still has the lexical form to check.
 */
function realPathForCheck(P, fs, resolved) {
  if (!fs || typeof fs.realpathSync !== "function") return null;
  let head = resolved;
  const tail = [];
  for (;;) {
    let real = null;
    try { real = String(fs.realpathSync(head)); } catch (e) {
      if (!e || (e.code !== "ENOENT" && e.code !== "ENOTDIR")) return null;
    }
    if (real !== null) return tail.length ? P.join(real, ...tail.reverse()) : real;
    const parent = P.dirname(head);
    if (parent === head) return null;
    tail.push(P.basename(head));
    head = parent;
  }
}

/**
 * May this path be quarantined? Returns { ok } or { ok:false, reason }.
 *
 * `installDir` is the agent's own directory, refused explicitly: an agent that
 * can be told to quarantine itself is a remote-uninstall with no audit trail.
 *
 * The path is checked as what it RESOLVES to, not as it was spelled. A '..'
 * segment is refused outright rather than resolved (the console never has a
 * reason to send one, and "/tmp/../usr/bin/ls" walked straight past a lexical
 * prefix check of "/tmp/..."). Both the lexically resolved path and, when
 * `fs` can provide it, the real path with symlinks followed are checked, so a
 * symlinked parent ("/tmp/link" -> "/usr/bin") is caught as well.
 */
function quarantineAllowed(platform, filePath, installDir, fs) {
  const raw = String(filePath || "");
  if (!raw) return { ok: false, reason: "no path given" };
  if (raw.includes("\0")) return { ok: false, reason: `${filePath} contains a NUL byte` };
  if (raw.split(/[\\/]+/).includes("..")) {
    return { ok: false, reason: `${filePath} contains a '..' segment — refusing to guess where it means` };
  }
  const P = platform === "win32" ? nodePath.win32 : nodePath.posix;
  const lexical = P.resolve(raw);
  const real = realPathForCheck(P, fs, lexical);

  const prefixes = (PROTECTED_PREFIXES[platform] || PROTECTED_PREFIXES.linux).slice();
  if (installDir) {
    prefixes.push(normalizeForCompare(platform, installDir));
    const realInstall = realPathForCheck(P, fs, P.resolve(String(installDir)));
    if (realInstall) prefixes.push(normalizeForCompare(platform, realInstall));
  }
  const candidates = real && real !== lexical ? [lexical, real] : [lexical];
  for (const candidate of candidates) {
    const p = normalizeForCompare(platform, candidate);
    for (const prefix of prefixes) {
      if (p === prefix || p.startsWith(prefix.endsWith("/") || prefix.endsWith("\\") ? prefix : prefix + (platform === "win32" ? "\\" : "/"))) {
        const via = candidate === raw ? "" : ` (resolves to ${candidate})`;
        return { ok: false, reason: `${filePath}${via} is inside ${prefix}, which this endpoint needs in order to boot or to keep reporting` };
      }
    }
  }
  return { ok: true };
}

/** Where quarantined files live, beside the agent, out of the way. */
function quarantineDir(installDir) {
  return nodePath.join(installDir, "quarantine");
}

function sha256Of(fs, filePath) {
  return crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

/**
 * Read a file for upload. Never modifies anything.
 *
 * Refuses a directory, a symlink, and anything over the cap — a symlink because
 * "collect /tmp/innocent" pointing at /etc/shadow is the oldest trick there is,
 * and the endpoint is the only place that can tell.
 */
function collectFile(o) {
  const fs = o.fs || nodeFs;
  const filePath = String(o.path || "");
  let st;
  try { st = fs.lstatSync(filePath); } catch (e) { return { ok: false, reason: `cannot stat ${filePath}: ${e.message}` }; }
  if (st.isSymbolicLink()) return { ok: false, reason: `${filePath} is a symlink — collect the file it points at by its real path` };
  if (!st.isFile()) return { ok: false, reason: `${filePath} is not a regular file` };
  if (st.size > (o.maxBytes || MAX_COLLECT_BYTES)) {
    return { ok: false, reason: `${filePath} is ${st.size} bytes, over the ${(o.maxBytes || MAX_COLLECT_BYTES)} byte collection limit` };
  }
  let buf;
  try { buf = fs.readFileSync(filePath); } catch (e) { return { ok: false, reason: `cannot read ${filePath}: ${e.message}` }; }
  return {
    ok: true,
    filename: nodePath.basename(filePath),
    sourcePath: filePath,
    size: buf.length,
    sha256: crypto.createHash("sha256").update(buf).digest("hex"),
    content: buf,
  };
}

/**
 * Move a file into quarantine. Reversible by construction: the original path and
 * hash are returned so restore() can undo exactly this.
 */
function quarantineFile(o) {
  const fs = o.fs || nodeFs;
  const platform = o.platform || process.platform;
  const filePath = String(o.path || "");

  const allowed = quarantineAllowed(platform, filePath, o.installDir, fs);
  if (!allowed.ok) return { ok: false, reason: allowed.reason };

  let st;
  try { st = fs.lstatSync(filePath); } catch (e) { return { ok: false, reason: `cannot stat ${filePath}: ${e.message}` }; }
  if (st.isSymbolicLink()) return { ok: false, reason: `${filePath} is a symlink — quarantining it would move the link, not the file` };
  if (!st.isFile()) return { ok: false, reason: `${filePath} is not a regular file` };

  const dir = quarantineDir(o.installDir);
  try { if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 }); } catch (e) {
    return { ok: false, reason: `cannot create the quarantine directory: ${e.message}` };
  }

  let sha256;
  try { sha256 = sha256Of(fs, filePath); } catch (e) { return { ok: false, reason: `cannot hash ${filePath}: ${e.message}` }; }

  // Named by hash, so quarantining the same file twice does not collide and the
  // name itself says what it is.
  const dest = nodePath.join(dir, `${sha256}.quarantined`);
  try {
    fs.renameSync(filePath, dest);
  } catch (e) {
    // Cross-device (a file on another mount) — copy then remove, and if the
    // remove fails put nothing in a half-state: report it, having left the copy.
    try {
      fs.writeFileSync(dest, fs.readFileSync(filePath));
      fs.rmSync(filePath, { force: true });
    } catch (e2) {
      return { ok: false, reason: `cannot move ${filePath} into quarantine: ${e.message} / ${e2.message}` };
    }
  }
  // Strip execute, and make it unreadable to ordinary users. On Windows the
  // directory ACL is what matters and chmod is a no-op; that is why quarantine/
  // is created 0700 inside the agent's own protected directory.
  try { fs.chmodSync(dest, 0o600); } catch { /* best effort */ }

  // A sidecar so a restore works even if the server's record is lost.
  try {
    fs.writeFileSync(`${dest}.json`, JSON.stringify({
      originalPath: filePath, sha256, size: st.size, quarantinedAt: new Date().toISOString(),
    }, null, 2), { mode: 0o600 });
  } catch { /* the server's row is the primary record */ }

  return { ok: true, sourcePath: filePath, quarantinePath: dest, sha256, size: st.size, filename: nodePath.basename(filePath) };
}

/**
 * Is `candidate` inside the quarantine directory of `installDir`? Lexical, on
 * the resolved path, with the platform's own rules (case-insensitive on
 * Windows). A restore MOVES a file out of quarantine and from nowhere else:
 * without this, a payload that could name the quarantine path could name
 * /etc/shadow as "the quarantined copy" and have it moved to a path of its
 * choosing.
 */
function insideQuarantineDir(platform, installDir, candidate) {
  const P = platform === "win32" ? nodePath.win32 : nodePath.posix;
  if (!installDir || !candidate) return false;
  const dir = P.resolve(P.join(String(installDir), "quarantine"));
  const target = P.resolve(String(candidate));
  if (String(candidate).split(/[\\/]+/).includes("..")) return false;
  const a = normalizeForCompare(platform, target);
  const b = normalizeForCompare(platform, dir + P.sep);
  return a.startsWith(b) && a.length > b.length;
}

/**
 * Put a quarantined file back where it came from.
 *
 * The server signs {sha256, path, quarantinePath?} and the caller
 * (agent/exsiem-agent.js) turns that into the path of the quarantined copy.
 * What this checks is the part only the endpoint can: that the copy really is
 * a regular file filed under this agent's own quarantine directory — not a
 * symlink planted there, not a path that merely mentions the directory — and
 * that the destination is an absolute path the machine can afford to have
 * written to. quarantineAllowed() is the same list quarantine_file refuses to
 * take FROM: nothing was ever quarantined out of /usr/bin, so a restore INTO
 * it is not a restore.
 */
function restoreFile(o) {
  const fs = o.fs || nodeFs;
  const platform = o.platform || process.platform;
  const P = platform === "win32" ? nodePath.win32 : nodePath.posix;
  const installDir = String(o.installDir || "");
  const qPath = String(o.quarantinePath || "");
  let originalPath = String(o.originalPath || "");

  if (!installDir) return { ok: false, reason: "no install directory given — cannot tell where quarantine is, so cannot tell whether this path is in it" };
  if (!qPath) return { ok: false, reason: "no quarantine path given — nothing says which quarantined copy to restore" };
  if (!insideQuarantineDir(platform, installDir, qPath)) {
    return { ok: false, reason: `${qPath} is not inside ${P.join(installDir, "quarantine")} — a restore moves files out of quarantine and from nowhere else` };
  }
  let st;
  try { st = fs.lstatSync(qPath); } catch (e) { return { ok: false, reason: `${qPath} is not in quarantine on this endpoint: ${e.message}` }; }
  if (st.isSymbolicLink()) return { ok: false, reason: `${qPath} is a symlink — this agent files quarantined copies as regular files, so it did not put this there` };
  if (!st.isFile()) return { ok: false, reason: `${qPath} is not a regular file` };
  // The copy is a regular file, but a symlinked PARENT inside quarantine/
  // would make a lexically-inside path name a file anywhere. Check what the
  // path really is, against what the quarantine directory really is.
  {
    const realQ = realPathForCheck(P, fs, P.resolve(qPath));
    const realDir = realPathForCheck(P, fs, P.resolve(installDir));
    if (realQ && realDir && !insideQuarantineDir(platform, realDir, realQ)) {
      return { ok: false, reason: `${qPath} resolves to ${realQ}, outside ${P.join(realDir, "quarantine")} — a restore moves files out of quarantine and from nowhere else` };
    }
  }

  if (!originalPath) {
    // Fall back to the sidecar, which is why it is written. It is held to the
    // same rules as a path the server sent: it is a file on disk, not a fact.
    try { originalPath = String(JSON.parse(fs.readFileSync(`${qPath}.json`, "utf8")).originalPath || ""); } catch { /* none */ }
  }
  if (!originalPath) return { ok: false, reason: "the original path is not known — nothing says where this file came from" };
  if (originalPath.includes("\0") || !P.isAbsolute(originalPath) || originalPath.split(/[\\/]+/).includes("..")) {
    return { ok: false, reason: `${originalPath} is not an absolute path free of '..' segments — refusing to guess where it means` };
  }
  const allowed = quarantineAllowed(platform, originalPath, installDir, fs);
  if (!allowed.ok) return { ok: false, reason: `refusing to restore into ${originalPath}: ${allowed.reason}` };
  if (fs.existsSync(originalPath)) {
    return { ok: false, reason: `${originalPath} already exists — refusing to overwrite it with the quarantined copy` };
  }

  try {
    if (!fs.existsSync(P.dirname(originalPath))) fs.mkdirSync(P.dirname(originalPath), { recursive: true });
    fs.renameSync(qPath, originalPath);
  } catch (e) {
    try { fs.writeFileSync(originalPath, fs.readFileSync(qPath)); fs.rmSync(qPath, { force: true }); }
    catch (e2) { return { ok: false, reason: `cannot restore ${originalPath}: ${e.message} / ${e2.message}` }; }
  }
  try { fs.rmSync(`${qPath}.json`, { force: true }); } catch { /* fine */ }
  return { ok: true, restoredTo: originalPath };
}

module.exports = {
  collectFile, quarantineFile, restoreFile, quarantineAllowed, quarantineDir, insideQuarantineDir, realPathForCheck,
  PROTECTED_PREFIXES, MAX_COLLECT_BYTES,
};

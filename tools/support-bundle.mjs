// ExSIEM support bundle — everything needed to diagnose any part of the platform.
//
//     ./logs_collect --note="alerts stopped after the upgrade"
//     → ~/Downloads/exsiem-support-3f9a1c-2026-08-08T00-14-52Z.tar.xz  (6.4MB)
//
// BUILT TO TRAVEL
// A client runs this and sends the bundle to their MSSP; the MSSP forwards it to
// whoever maintains the platform. It passes through hands that were not there
// when the problem happened, so it has to be self-describing, self-contained and
// safe at every hop:
//
//   · 00-BUNDLE.json is machine-readable and SCHEMA VERSIONED, so a bundle
//     produced today can still be parsed by tooling written next year.
//   · 00-README.txt explains what the bundle is and how to read it, for whoever
//     opens it without context.
//   · Every string is redacted by name and by shape (see exsiem-issue-report.mjs).
//   · Every omission is recorded. Nothing is ever truncated silently, because a
//     bundle that quietly leaves something out is worse than one that says it
//     could not collect it.
//
// The `component` field in 00-BUNDLE.json distinguishes "platform" from "agent",
// so endpoint agents can emit the same bundle format and be read by the same
// tooling. This file implements the platform side.
//
// WHAT IT COLLECTS
//   inventory/    version, build, git, node, every dependency, deployment mode,
//                 cluster topology, license state, database schema and migrations,
//                 table sizes, row estimates, PostgreSQL settings
//   logs/         EVERY log under /var/log, discovered by walking the tree — not
//                 a hardcoded list, because the one you need is always the one
//                 that was not on the list
//   services/     systemd units, container state, per-service status
//   system/       OS, kernel, cgroups, memory, disk, network, limits
//   diagnostics/  bounded output of read-only diagnostic commands
//
// EXHAUSTIVE BY DISCOVERY, BOUNDED BY POLICY
// /var/log is walked recursively rather than enumerated, so a service nobody
// anticipated is still collected. Bounds keep it uploadable: each file is capped
// at its last N MB, each command at N seconds and N KB, and the archive as a
// whole at N MB, newest-first so recent evidence survives.
//
// SAFE BY CONSTRUCTION
// Every command in the registry is read-only and terminates on its own. Nothing
// here writes to, restarts, or reconfigures anything.
//
//Stump Industries, LLC
import fs from "fs";
import os from "os";
import path from "path";
import crypto from "crypto";
import { execFileSync } from "child_process";
import { redact, redactDeep, describeEnv, safeUrl, buildReport } from "./exsiem-issue-report.mjs";
import { resolveLogDir, probeHost } from "./service-health-recorder.mjs";

const MB = 1024 * 1024;

// Bump when the bundle's structure changes in a way a reader must know about.
export const BUNDLE_SCHEMA_VERSION = 1;

// ── Bounded, read-only command execution ─────────────────────────────────────
// Every diagnostic command runs through here. A command that hangs would hang
// the bundle, and the moment you need a bundle is the moment things are already
// hanging — so the timeout is not optional.

export function runCommand(cmd, { timeoutMs = 15_000, maxBytes = 512 * 1024 } = {}) {
  const started = Date.now();
  try {
    const out = execFileSync("/bin/sh", ["-c", cmd], {
      encoding: "utf8",
      timeout: timeoutMs,
      killSignal: "SIGKILL",
      maxBuffer: maxBytes * 4,
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env, PAGER: "cat", GIT_PAGER: "cat", SYSTEMD_PAGER: "cat", COLUMNS: "200" },
    });
    const truncated = out.length > maxBytes;
    return {
      ok: true, elapsedMs: Date.now() - started, truncated,
      output: truncated
        ? out.slice(0, maxBytes) + `\n\n… output truncated at ${Math.round(maxBytes / 1024)}KB …\n`
        : out,
    };
  } catch (e) {
    // A non-zero exit is still informative — `systemctl status` returns 3 for a
    // stopped unit, and that IS the answer. Keep whatever was written.
    const partial = (e?.stdout ?? "") + (e?.stderr ? `\n[stderr]\n${e.stderr}` : "");
    // This path truncates too — a command that blows maxBuffer lands here, not
    // in the success branch — so it must declare it just as loudly. Cutting
    // output silently is the one thing this tool must never do.
    const truncated = partial.length > maxBytes;
    return {
      ok: false,
      elapsedMs: Date.now() - started,
      timedOut: e?.killed === true || e?.signal === "SIGKILL",
      exitCode: e?.status ?? null,
      error: e?.code ?? e?.message ?? String(e),
      truncated,
      output: truncated
        ? partial.slice(0, maxBytes) + `\n\n… output truncated at ${Math.round(maxBytes / 1024)}KB …\n`
        : partial,
    };
  }
}

// ── Compression ──────────────────────────────────────────────────────────────
// Log text is enormously redundant, so the compressor choice is worth far more
// than any other size lever here. Measured on this system, on a 95MB tar built
// from four real ExSIEM log files (the realistic case — rotated generations of
// the same log, where a large dictionary finds cross-file matches):
//
//     gzip -6        3.56 MB    26.8x     0.8s     ← what this used to do
//     xz -6          0.76 MB   125.1x     7.0s
//     xz -6 -T0      0.77 MB   123.7x     4.0s     ← default
//     xz -9e         0.72 MB   133.0x    50.9s
//     xz -9e -T0     0.72 MB   133.0x    53.7s     ← --compress=max
//
// xz -6 -T0 is 4.6x smaller than gzip AND faster than single-threaded xz. -9e
// buys a further 7% for 12x the time, so it is opt-in rather than the default.
//
// Memory matters as much as time: xz -6 needs ~10MB per thread to compress and
// ~2MB to decompress, while -9e needs ~674MB to compress and 65MB to DECOMPRESS.
// Defaulting to -9e would risk producing a bundle the recipient cannot open on a
// small box, which defeats the purpose of the bundle.
export const COMPRESSORS = {
  // ratio-ordered; the first available one wins under "auto"
  xz:    { ext: "tar.xz",  program: "xz -6 -T0",     extract: "tar -xf",  needs: "xz" },
  zstd:  { ext: "tar.zst", program: "zstd -19 -T0 --long=27", extract: "tar -xf", needs: "zstd" },
  bzip2: { ext: "tar.bz2", program: "bzip2 -9",      extract: "tar -xf",  needs: "bzip2" },
  gzip:  { ext: "tar.gz",  program: "gzip -6",       extract: "tar -xzf", needs: "gzip" },
  // explicit levels
  max:   { ext: "tar.xz",  program: "xz -9e -T0",    extract: "tar -xf",  needs: "xz" },
  fast:  { ext: "tar.gz",  program: "gzip -6",       extract: "tar -xzf", needs: "gzip" },
};

// Auto order: best ratio first, falling back to whatever exists. gzip is last
// and always present, so this can never fail to produce an archive.
const AUTO_ORDER = ["xz", "zstd", "bzip2", "gzip"];

export function pickCompressor(preference = "auto") {
  if (preference !== "auto") {
    const chosen = COMPRESSORS[preference];
    if (!chosen) return { ...COMPRESSORS.gzip, name: "gzip", note: `unknown --compress=${preference}, using gzip` };
    if (!has(chosen.needs)) {
      return { ...COMPRESSORS.gzip, name: "gzip", note: `${preference} requested but ${chosen.needs} is not installed, using gzip` };
    }
    return { ...chosen, name: preference };
  }
  for (const name of AUTO_ORDER) {
    if (has(COMPRESSORS[name].needs)) return { ...COMPRESSORS[name], name };
  }
  return { ...COMPRESSORS.gzip, name: "gzip" };
}

function has(binary) {
  try {
    execFileSync("/bin/sh", ["-c", `command -v ${binary}`], { stdio: "ignore", timeout: 4000 });
    return true;
  } catch { return false; }
}

function safeRead(file, maxBytes = 256 * 1024) {
  try {
    const st = fs.statSync(file);
    const fd = fs.openSync(file, "r");
    try {
      const len = Math.min(st.size, maxBytes);
      const buf = Buffer.alloc(len);
      fs.readSync(fd, buf, 0, len, 0);
      return buf.toString("utf8");
    } finally { fs.closeSync(fd); }
  } catch { return null; }
}

// ── Where the bundle lands ───────────────────────────────────────────────────
// The bundle exists to be picked up and sent onward, so it is written where the
// person who ran the command will actually find it: their Downloads directory.
// It used to land in /var/log/exsiem, which is root-owned, is not a place anyone
// browses, and — because log discovery walks /var/log — meant every bundle got
// swept into the next one.
//
// The person is not always the process. `sudo ./logs_collect` runs as root while
// the human is $SUDO_USER, so the destination is resolved against THEIR home and
// the finished file is handed back to them. A root-owned bundle sitting in a
// user's Downloads that they cannot scp or delete is the same failure in a new
// place.
//
// Ubuntu localises the directory name (~/Téléchargements on a French desktop),
// so ~/.config/user-dirs.dirs and $XDG_DOWNLOAD_DIR are honoured when present.
// Everything here degrades: a system account with no real home, an unwritable or
// full home, a container running as an anonymous uid — each falls back to the
// caller's fallback directory, and the reason is reported rather than swallowed.

// Conservative on purpose: this name is only ever used to look an account up,
// never interpolated into a shell, and a value that does not look like a POSIX
// user name is far more likely to be junk in the environment than a real login.
const USERNAME_OK = /^[A-Za-z0-9._][A-Za-z0-9._-]*$/;

// A passwd entry by name, for the sudo case where the process cannot ask the OS
// about itself and get the right answer. /etc/passwd first because it needs no
// subprocess; `getent` after it, because directory-backed accounts (LDAP, SSSD,
// AD) are not in /etc/passwd at all and those are exactly the fleets that run
// everything through sudo.
export function accountByName(user) {
  if (!user || !USERNAME_OK.test(user)) return null;
  const parse = (line) => {
    const f = line.split(":");
    if (f.length < 7 || f[0] !== user) return null;
    const uid = Number(f[2]), gid = Number(f[3]);
    if (!Number.isFinite(uid) || !Number.isFinite(gid)) return null;
    return { name: f[0], uid, gid, home: f[5] || null };
  };
  for (const line of (safeRead("/etc/passwd", 4 * MB) ?? "").split("\n")) {
    const hit = parse(line);
    if (hit) return hit;
  }
  try {
    const out = execFileSync("getent", ["passwd", user],
      { encoding: "utf8", timeout: 4000, stdio: ["ignore", "pipe", "ignore"] });
    for (const line of out.split("\n")) {
      const hit = parse(line);
      if (hit) return hit;
    }
  } catch { /* no getent, or no such account */ }
  return null;
}

// Who is this bundle for? Under sudo, the human — not root.
export function invokingAccount(env = process.env) {
  const sudoUser = (env.SUDO_USER ?? "").trim();
  if (sudoUser && sudoUser !== "root") {
    const entry = accountByName(sudoUser);
    if (entry) return { ...entry, viaSudo: true };
  }
  let self = null;
  try { self = os.userInfo(); } catch { /* uid with no passwd entry (container) */ }
  return {
    name: self?.username ?? env.USER ?? env.LOGNAME ?? null,
    uid: typeof self?.uid === "number" ? self.uid : null,
    gid: typeof self?.gid === "number" ? self.gid : null,
    // $HOME first: it is what the shell that ran this command means by "home",
    // and os.userInfo() is the fallback for the environments that have no $HOME.
    home: (env.HOME ?? "").trim() || self?.homedir || null,
    viaSudo: false,
  };
}

function expandHome(value, home) {
  const v = String(value).replace(/^\$HOME(?=\/|$)/, home ?? "").replace(/^~(?=\/|$)/, home ?? "");
  if (path.isAbsolute(v)) return path.resolve(v);
  return home ? path.resolve(home, v) : path.resolve(v);
}

// XDG's answer to "where do downloads go", which is not always ~/Downloads: the
// desktop installer localises it, and an operator may have moved it onto the
// volume with the free space.
export function downloadsDirFor(home, env = process.env) {
  if (!home) return null;
  const fromEnv = (env.XDG_DOWNLOAD_DIR ?? "").trim();
  if (fromEnv) return expandHome(fromEnv, home);
  const dirs = safeRead(path.join(home, ".config", "user-dirs.dirs"), 64 * 1024);
  const m = dirs && dirs.match(/^\s*XDG_DOWNLOAD_DIR\s*=\s*"?([^"\n]+?)"?\s*$/m);
  if (m && m[1].trim()) return expandHome(m[1].trim(), home);
  return path.join(home, "Downloads");
}

// Create it if needed and prove it can be written to. A directory that exists
// and rejects the write is the failure mode that matters here: a full disk or a
// root-squashed NFS home would otherwise be discovered 200MB into the archive.
function ensureUsableDir(dir, account) {
  let created = false;
  try {
    if (!fs.existsSync(dir)) { fs.mkdirSync(dir, { recursive: true }); created = true; }
    const probe = path.join(dir, `.exsiem-bundle-write-test-${process.pid}`);
    fs.writeFileSync(probe, "");
    fs.unlinkSync(probe);
  } catch (e) {
    return e?.code ?? String(e?.message ?? e);
  }
  // We may have just created a directory inside someone else's home as root.
  if (created) giveTo(dir, account);
  return null;
}

// Hand a path we created back to the human who asked for it. No-op unless we
// are root and they are not — chown is the one call here that needs privilege,
// and failing it must never cost the bundle.
export function giveTo(target, account, { recursive = false } = {}) {
  if (!account || typeof account.uid !== "number" || typeof account.gid !== "number") return false;
  if (typeof process.getuid !== "function" || process.getuid() !== 0 || account.uid === 0) return false;
  const chown = (p) => { try { fs.chownSync(p, account.uid, account.gid); return true; } catch { return false; } };
  if (!recursive) return chown(target);
  let ok = chown(target);
  const walk = (dir, depth) => {
    if (depth > 12) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const p = path.join(dir, e.name);
      ok = chown(p) && ok;
      if (e.isDirectory() && !e.isSymbolicLink()) walk(p, depth + 1);
    }
  };
  try { if (fs.statSync(target).isDirectory()) walk(target, 0); } catch { /* gone */ }
  return ok;
}

/**
 * Resolve where a support bundle should be written.
 *
 * Order: EXSIEM_SUPPORT_DIR (an operator who has said where these go), then the
 * invoking human's Downloads directory, then the caller's fallback. Returns the
 * account too, so the caller can hand the finished file over.
 */
export function resolveBundleDir({ env = process.env, fallbackDir = null } = {}) {
  const account = invokingAccount(env);
  const rejected = [];
  const attempts = [];

  const explicit = (env.EXSIEM_SUPPORT_DIR ?? "").trim();
  if (explicit) attempts.push({ dir: expandHome(explicit, account.home), source: "EXSIEM_SUPPORT_DIR" });

  // Only a home that actually exists. Creating /home/<name> ourselves would
  // invent a home directory for a system account that deliberately has none.
  let home = null;
  try { if (account.home && fs.statSync(account.home).isDirectory()) home = account.home; } catch { /* no home */ }
  const downloads = downloadsDirFor(home, env);
  if (downloads) {
    attempts.push({
      dir: downloads,
      source: account.viaSudo ? `${account.name}'s Downloads (via sudo)` : "Downloads",
    });
  } else {
    rejected.push(`no home directory for ${account.name ?? "this account"}`);
  }

  for (const attempt of attempts) {
    const err = ensureUsableDir(attempt.dir, account);
    if (!err) return { ...attempt, account, ok: true, rejected };
    rejected.push(`${attempt.dir} (${err})`);
  }

  return {
    dir: fallbackDir,
    source: "log directory",
    account,
    ok: false,
    rejected,
    why: rejected.length ? rejected.join("; ") : "no writable Downloads directory",
  };
}

// ── Log discovery ────────────────────────────────────────────────────────────
// Walk /var/log rather than enumerate it. The log you need is always the one
// that was not on the hardcoded list — a service someone installed last month, a
// vendor agent, a sidecar. Discovery costs nothing and misses nothing.

// Binary files that are unreadable as text. In --all mode the useful ones are
// still captured, but as rendered text via `last`/`lastb` rather than as bytes.
const SKIP_NAMES = /^(wtmp|btmp|lastlog|faillog|tallylog|utmp|README|journal)$/i;
// Compressed archives and rotated generations. Skipped by default because they
// are historical; included by --all, where .gz is decompressed so its contents
// can be redacted like any other file.
const ARCHIVE_EXT = /\.(gz|xz|bz2|zst|zip)$/i;
const ROTATED_EXT = /\.(\d+|old)$/i;
const SKIP_EXT = /\.(journal|journal~)$/i;
const LOG_LIKE = /(\.log$|\.err$|\.error$|\.out$|\.jsonl$|\.ndjson$|^syslog|^messages$|^kern\.log|^auth\.log$|^secure$|^dmesg$|^cron$|^maillog$|^boot\.log$|^audit\.log$)/i;

// A rotated or compressed name still has to look like a log underneath:
// `ExSIEM-2026-08-05.log.2.gz` → `ExSIEM-2026-08-05.log`.
function baseLogName(name) {
  return name.replace(ARCHIVE_EXT, "").replace(ROTATED_EXT, "");
}

export function discoverLogFiles(root = "/var/log", {
  maxDepth = 4, maxFiles = 2000, includeArchives = false, includeRotated = false,
} = {}) {
  const found = [];
  const skipped = { compressed: 0, rotated: 0, binary: 0, unreadable: 0, tooDeep: 0 };
  const seen = new Set();

  const walk = (dir, depth) => {
    if (found.length >= maxFiles) return;
    if (depth > maxDepth) { skipped.tooDeep++; return; }
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); }
    catch { skipped.unreadable++; return; }

    for (const entry of entries) {
      if (found.length >= maxFiles) return;
      const full = path.join(dir, entry.name);
      // Symlinks are not followed: /var/log is full of them (ExSIEM.log itself is
      // one) and following them double-counts or escapes the tree entirely.
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) { walk(full, depth + 1); continue; }
      if (!entry.isFile()) continue;

      if (SKIP_NAMES.test(entry.name)) { skipped.binary++; continue; }
      if (SKIP_EXT.test(entry.name)) continue;

      const isArchive = ARCHIVE_EXT.test(entry.name);
      const isRotated = ROTATED_EXT.test(entry.name.replace(ARCHIVE_EXT, ""));
      if (isArchive && !includeArchives) { skipped.compressed++; continue; }
      if (isRotated && !includeRotated) { skipped.rotated++; continue; }
      if (!LOG_LIKE.test(baseLogName(entry.name))) continue;

      let st;
      try { st = fs.statSync(full); } catch { skipped.unreadable++; continue; }
      if (st.size === 0) continue;
      if (seen.has(full)) continue;
      seen.add(full);

      // Group by the directory under /var/log, so postgres logs land in
      // logs/postgresql/ and nginx in logs/nginx/ without any hardcoding.
      const rel = path.relative(root, dir);
      const group = rel === "" ? "system" : rel.split(path.sep)[0];
      found.push({
        file: full, group, mtime: st.mtimeMs, size: st.size,
        compressed: isArchive, rotated: isRotated,
        why: isArchive ? "rotated archive (--all)" : isRotated ? "rotated generation (--all)" : `discovered under ${root}`,
      });
    }
  };

  walk(root, 0);
  return { found, skipped, truncated: found.length >= maxFiles };
}

// Places logs live that are NOT under /var/log.
export function extraLogLocations(logDir) {
  const out = [];
  const push = (p, group, why) => {
    if (!p) return;
    try { if (fs.statSync(p).isFile()) out.push({ file: p, group, why }); } catch { /* absent */ }
  };

  // The app's fallback log dir, used whenever /var/log was not writable. Easy to
  // forget and frequently where the answer actually is.
  const local = path.join(process.cwd(), "logs");
  if (local !== logDir) {
    try {
      for (const f of fs.readdirSync(local)) {
        if (/\.(log|error|jsonl)$/i.test(f)) push(path.join(local, f), "exsiem-fallback", "fallback log dir (./logs)");
      }
    } catch { /* normal */ }
  }

  // Node's crash reports and npm's debug logs — written exactly when the process
  // died badly, which is exactly when someone asks for a bundle.
  for (const dir of [process.cwd(), os.tmpdir(), path.join(os.homedir?.() ?? "/root", ".npm", "_logs")]) {
    try {
      for (const f of fs.readdirSync(dir)) {
        if (/^report\.\d+.*\.json$/.test(f)) push(path.join(dir, f), "node-crash", "Node.js diagnostic report");
        if (/-debug-?\d*\.log$/.test(f)) push(path.join(dir, f), "npm", "npm/yarn debug log");
      }
    } catch { /* absent */ }
  }

  // Any EXSIEM_* path variable that points at a real file.
  for (const [name, value] of Object.entries(process.env)) {
    if (!/^(EXSIEM_|INGEST_|LOG_|COLD_|FROZEN_|OTLP_)/.test(name)) continue;
    if (!/_(FILE|PATH|DIR)$/.test(name)) continue;
    // Where bundles are WRITTEN, not where logs are. It matches the shape above,
    // and sweeping it would pull whatever else lives in the operator's Downloads
    // into an archive that is built to leave the machine.
    if (name === "EXSIEM_SUPPORT_DIR") continue;
    if (/KEY|SECRET|TOKEN|PASSWORD|CERT/i.test(name)) continue;   // never read secret material
    if (!value) continue;
    try {
      const st = fs.statSync(value);
      if (st.isFile() && st.size < 4 * MB) push(value, "exsiem-state", `${name}`);
      else if (st.isDirectory()) {
        for (const f of fs.readdirSync(value).slice(0, 50)) {
          if (/\.(log|state|json|jsonl|meta)$/i.test(f)) push(path.join(value, f), "exsiem-state", `${name}/${f}`);
        }
      }
    } catch { /* absent */ }
  }

  return out;
}

// ── Diagnostic command registry ──────────────────────────────────────────────
// Every entry is read-only and self-terminating. `when` gates on a binary being
// present so a bundle from a minimal container is not full of "command not
// found" noise.

export function commandRegistry({ hours, all = false }) {
  // B42-P2-05: `hours` is interpolated into shell strings executed via
  // /bin/sh -c (journalctl --since, docker --since). A crafted value from a
  // programmatic caller could break the quote context and execute shell
  // fragments. Coerce to a bounded positive integer at THIS choke point — the
  // one place every command string is built — so no caller can smuggle text.
  const hoursInt = Math.max(1, Math.min(8760, Math.floor(Number(hours)) || 24));
  const since = `${hoursInt} hours ago`;
  // In --all mode journald is taken from the beginning of its retention rather
  // than the window, and the per-command line caps come off.
  const jSince = all ? "" : `--since '${since}' `;
  const jLines = (n) => (all ? "" : `--lines=${n} `);

  const allOnly = !all ? [] : [
    // Binary account logs, rendered as text. They are skipped as files (they are
    // not text) but `last`/`lastb` make them readable, and login history is
    // exactly what you want when investigating an intrusion.
    { group: "auth", name: "login-history", cmd: "last -F 2>/dev/null | head -500", why: "full login history from wtmp" },
    { group: "auth", name: "failed-logins", cmd: "lastb -F 2>/dev/null | head -500", why: "failed login attempts from btmp" },
    { group: "auth", name: "last-per-user", cmd: "lastlog 2>/dev/null | head -200", why: "last login per account" },
    // Every boot's journal, not just this one — a reboot mid-incident hides the
    // cause in the previous boot.
    { group: "journal", name: "journal-all-boots", cmd: "for b in $(journalctl --list-boots --no-pager 2>/dev/null | awk '{print $1}' | tail -10); do echo \"===== boot $b\"; journalctl -b $b -p warning --no-pager 2>/dev/null | tail -2000; done", why: "warnings and errors from every retained boot", when: () => has("journalctl"), timeoutMs: 300_000, maxBytes: 64 * MB },
    { group: "journal", name: "journal-full", cmd: "journalctl --no-pager 2>/dev/null | tail -50000", why: "the complete recent journal, every unit", when: () => has("journalctl"), timeoutMs: 300_000, maxBytes: 128 * MB },
    { group: "journal", name: "journal-disk-usage", cmd: "journalctl --disk-usage 2>/dev/null; echo; journalctl --verify 2>&1 | tail -20", why: "journal size and integrity", when: () => has("journalctl") },
    // Full container logs rather than just state.
    { group: "services", name: "docker-logs", cmd: "for c in $(docker ps -aq 2>/dev/null | head -20); do echo \"===== $(docker inspect --format '{{.Name}}' $c 2>/dev/null) ($c)\"; docker logs --tail 5000 $c 2>&1 | tail -5000; done", why: "the logs of every container, not just their state", when: () => has("docker"), timeoutMs: 300_000, maxBytes: 64 * MB },
    { group: "services", name: "docker-inspect", cmd: "for c in $(docker ps -aq 2>/dev/null | head -20); do docker inspect $c 2>/dev/null; done", why: "full container configuration including restart counts and OOM flags", when: () => has("docker"), timeoutMs: 120_000, maxBytes: 32 * MB },
    { group: "services", name: "kubernetes-logs", cmd: "for p in $(kubectl get pods -o name 2>/dev/null | head -15); do echo \"===== $p\"; kubectl logs $p --tail=3000 --all-containers 2>&1 | tail -3000; done", why: "pod logs", when: () => has("kubectl"), timeoutMs: 300_000, maxBytes: 64 * MB },
    // The whole config surface, not just the non-default lines.
    { group: "postgres", name: "pg-full-config", cmd: "for f in /etc/postgresql/*/main/*.conf /var/lib/pgsql/data/*.conf; do [ -r \"$f\" ] && echo \"===== $f\" && cat \"$f\"; done 2>/dev/null", why: "complete PostgreSQL configuration, including commented defaults", maxBytes: 8 * MB },
    { group: "postgres", name: "pg-hba", cmd: "for f in /etc/postgresql/*/main/pg_hba.conf /var/lib/pgsql/data/pg_hba.conf; do [ -r \"$f\" ] && echo \"===== $f\" && grep -vE '^\\s*#|^\\s*$' \"$f\"; done 2>/dev/null", why: "client authentication rules — the usual cause of connection refusals" },
    { group: "redis", name: "redis-full", cmd: "redis-cli CONFIG GET '*' 2>/dev/null | paste - - | sort | head -300; echo '--- clients ---'; redis-cli CLIENT LIST 2>/dev/null | head -100", why: "complete Redis configuration and connected clients", when: () => has("redis-cli") },
    { group: "exsiem", name: "full-install-tree", cmd: "find . -maxdepth 2 -not -path './node_modules/*' -not -path './.git/*' -printf '%M %10s %TY-%Tm-%Td %p\\n' 2>/dev/null | sort -k4 | head -400", why: "the complete deployed tree with permissions and timestamps", maxBytes: 8 * MB },
    { group: "exsiem", name: "dependency-tree", cmd: "npm ls --all 2>&1 | head -2000", why: "the full dependency tree, not just top level", timeoutMs: 120_000, maxBytes: 16 * MB },
    { group: "system", name: "all-processes", cmd: "ps auxwwf 2>/dev/null || ps auxww", why: "every process, with the full tree", maxBytes: 8 * MB },
    { group: "system", name: "all-open-files", cmd: "lsof -n 2>/dev/null | head -20000", why: "every open file descriptor on the system", timeoutMs: 120_000, maxBytes: 32 * MB },
    { group: "system", name: "installed-packages", cmd: "(dpkg -l 2>/dev/null || rpm -qa 2>/dev/null) | head -2000", why: "installed packages — a dependency upgrade explains a surprising amount", maxBytes: 8 * MB },
    { group: "system", name: "full-sysctl", cmd: "sysctl -a 2>/dev/null | head -2000", why: "every kernel tunable", maxBytes: 8 * MB },
  ];

  return [...allOnly,
    // ── operating system and kernel ──
    { group: "system", name: "os-release", cmd: "cat /etc/os-release", why: "which distribution and version" },
    { group: "system", name: "kernel", cmd: "uname -a", why: "kernel version and architecture" },
    { group: "system", name: "uptime", cmd: "uptime", why: "how long since the last restart, and load" },
    { group: "system", name: "cpuinfo", cmd: "lscpu 2>/dev/null || head -40 /proc/cpuinfo", why: "CPU model and count — timing results are not comparable across changes" },
    { group: "system", name: "meminfo", cmd: "free -h; echo; head -20 /proc/meminfo", why: "memory pressure" },
    { group: "system", name: "disk", cmd: "df -h; echo; df -i", why: "disk and INODE exhaustion — inodes fail first and look like a mystery" },
    { group: "system", name: "block-devices", cmd: "lsblk 2>/dev/null; echo; cat /proc/diskstats | head -30", why: "storage layout and IO" },
    { group: "system", name: "mounts", cmd: "cat /proc/mounts", why: "filesystem types and mount options (noatime, ro remounts)" },
    { group: "system", name: "vmstat", cmd: "vmstat 1 3 2>/dev/null || cat /proc/vmstat | head -40", why: "swap and IO wait" },
    { group: "system", name: "pressure", cmd: "for f in /proc/pressure/*; do echo \"== $f\"; cat $f; done 2>/dev/null", why: "PSI — the clearest signal of CPU/IO/memory starvation" },
    { group: "system", name: "limits", cmd: "ulimit -a", why: "file descriptor limits — a busy ingest node hits these" },
    { group: "system", name: "sysctl-net", cmd: "sysctl net.core.somaxconn net.ipv4.tcp_max_syn_backlog net.ipv4.ip_local_port_range fs.file-max fs.nr_open vm.swappiness vm.overcommit_memory 2>/dev/null", why: "kernel tunables that matter at ingest scale" },
    { group: "system", name: "dmesg", cmd: all ? `dmesg -T 2>/dev/null || dmesg 2>/dev/null` : `dmesg -T --level=err,crit,alert,emerg 2>/dev/null | tail -300 || dmesg 2>/dev/null | tail -300`, why: "OOM kills, disk errors, kernel faults" },
    { group: "system", name: "cgroup-v2", cmd: "for f in /sys/fs/cgroup/memory.max /sys/fs/cgroup/memory.current /sys/fs/cgroup/memory.events /sys/fs/cgroup/cpu.max /sys/fs/cgroup/cpu.stat /sys/fs/cgroup/pids.max /sys/fs/cgroup/pids.current /sys/fs/cgroup/io.stat; do [ -r \"$f\" ] && echo \"== $f\" && cat \"$f\"; done 2>/dev/null", why: "the limits that actually apply in a container — /proc describes the host, cgroup describes us" },
    { group: "system", name: "cgroup-v1", cmd: "for f in /sys/fs/cgroup/memory/memory.limit_in_bytes /sys/fs/cgroup/memory/memory.usage_in_bytes /sys/fs/cgroup/memory/memory.failcnt /sys/fs/cgroup/cpu/cpu.cfs_quota_us /sys/fs/cgroup/cpu/cpu.cfs_period_us; do [ -r \"$f\" ] && echo \"== $f\" && cat \"$f\"; done 2>/dev/null", why: "same, on cgroup v1 hosts" },
    { group: "system", name: "environment-type", cmd: "echo \"container hints:\"; [ -f /.dockerenv ] && echo '  /.dockerenv present'; grep -qa 'docker\\|kubepods\\|containerd\\|lxc' /proc/1/cgroup 2>/dev/null && echo '  cgroup indicates container'; [ -n \"$KUBERNETES_SERVICE_HOST\" ] && echo '  KUBERNETES_SERVICE_HOST set'; systemd-detect-virt 2>/dev/null", why: "bare metal, VM, container or Kubernetes — changes what every other number means" },

    // ── processes and network ──
    { group: "runtime", name: "processes", cmd: "ps auxww --sort=-%mem 2>/dev/null | head -60 || ps aux | head -60", why: "what is running and what is using memory" },
    { group: "runtime", name: "process-tree", cmd: "ps -ejH 2>/dev/null | head -80 || pstree -p 2>/dev/null | head -80", why: "worker/parent relationships in a clustered server" },
    { group: "runtime", name: "node-processes", cmd: "ps auxww 2>/dev/null | grep -i '[n]ode\\|[t]sx' | head -40", why: "the ExSIEM processes specifically, with their arguments" },
    { group: "runtime", name: "open-files", cmd: "lsof -n 2>/dev/null | wc -l; echo '--- per node process ---'; for p in $(pgrep -f 'node' 2>/dev/null | head -12); do echo \"pid $p: $(ls /proc/$p/fd 2>/dev/null | wc -l) fds\"; done", why: "fd exhaustion presents as random unrelated failures" },
    { group: "runtime", name: "listening-ports", cmd: "ss -tulpn 2>/dev/null || netstat -tulpn 2>/dev/null", why: "what is actually bound — port conflicts and missing listeners" },
    { group: "runtime", name: "connections", cmd: "ss -s 2>/dev/null; echo; ss -tan 2>/dev/null | awk '{print $1}' | sort | uniq -c | sort -rn | head", why: "socket state distribution — TIME_WAIT and CLOSE_WAIT buildup" },
    { group: "runtime", name: "network-config", cmd: "ip addr 2>/dev/null | head -40; echo; ip route 2>/dev/null; echo; cat /etc/resolv.conf 2>/dev/null", why: "addressing and DNS — DNS is the usual cause of intermittent 'service unreachable'" },
    { group: "runtime", name: "firewall", cmd: "(iptables -S 2>/dev/null | head -60); (nft list ruleset 2>/dev/null | head -60); (ufw status verbose 2>/dev/null); (firewall-cmd --list-all 2>/dev/null)", why: "blocked ingest ports" },

    // ── init systems and containers ──
    { group: "services", name: "systemd-units", cmd: "systemctl list-units --type=service --all --no-pager --no-legend 2>/dev/null | head -120", why: "every service and its state", when: () => has("systemctl") },
    { group: "services", name: "systemd-failed", cmd: "systemctl list-units --state=failed --no-pager 2>/dev/null", why: "what is already broken", when: () => has("systemctl") },
    { group: "services", name: "systemd-exsiem", cmd: "for u in exsiem exsiem-ingest exsiem-manager exsiem-syslog exsiem-health postgresql redis-server redis clickhouse-server nginx; do echo \"===== $u\"; systemctl status $u --no-pager -l 2>/dev/null | head -25; done", why: "status of every service ExSIEM depends on", when: () => has("systemctl") },
    { group: "services", name: "systemd-timers", cmd: "systemctl list-timers --all --no-pager 2>/dev/null | head -30", why: "scheduled jobs that may be competing for resources", when: () => has("systemctl") },
    { group: "services", name: "boot-list", cmd: "journalctl --list-boots --no-pager 2>/dev/null | tail -15", why: "how many times this host has rebooted — a restart nobody mentioned explains a lot", when: () => has("journalctl") },
    { group: "services", name: "coredumps", cmd: "coredumpctl list --no-pager 2>/dev/null | tail -25", why: "processes that crashed hard", when: () => has("coredumpctl") },
    { group: "services", name: "docker-ps", cmd: "docker ps -a --no-trunc 2>/dev/null | head -40; echo; docker stats --no-stream 2>/dev/null | head -30", why: "container state and resource use", when: () => has("docker") },
    { group: "services", name: "docker-events", cmd: `docker events --since '${since}' --until '1s ago' 2>/dev/null | tail -80`, why: "container restarts and OOM kills, with timestamps", when: () => has("docker") },
    { group: "services", name: "podman-ps", cmd: "podman ps -a 2>/dev/null | head -40", why: "container state under podman", when: () => has("podman") },
    { group: "services", name: "kubernetes", cmd: "kubectl get pods -o wide 2>/dev/null | head -40; echo; kubectl get events --sort-by=.lastTimestamp 2>/dev/null | tail -50", why: "pod state and cluster events", when: () => has("kubectl") },
    { group: "services", name: "crontab", cmd: "crontab -l 2>/dev/null; echo '--- /etc/cron.d ---'; ls -la /etc/cron.d/ 2>/dev/null", why: "scheduled work that can collide with ingest peaks" },
    { group: "services", name: "logrotate", cmd: "cat /etc/logrotate.conf 2>/dev/null | head -30; echo '--- exsiem ---'; cat /etc/logrotate.d/exsiem 2>/dev/null; echo '--- state ---'; tail -40 /var/lib/logrotate/status 2>/dev/null || tail -40 /var/lib/logrotate.status 2>/dev/null", why: "rotation config and state — this system had 481MB files and zero-byte archives" },

    // ── journald, bounded ──
    { group: "journal", name: "journal-errors", cmd: `journalctl --no-pager ${jSince}-p err ${jLines(2000)}2>/dev/null`, why: "every error-level message from every service, one timeline", when: () => has("journalctl"), timeoutMs: 45_000, maxBytes: 4 * MB },
    { group: "journal", name: "journal-exsiem", cmd: `journalctl --no-pager ${jSince}${jLines(3000)}-u exsiem -u exsiem-ingest -u exsiem-manager -u exsiem-syslog 2>/dev/null`, why: "the platform's own journal", when: () => has("journalctl"), timeoutMs: 45_000, maxBytes: 4 * MB },
    { group: "journal", name: "journal-deps", cmd: `journalctl --no-pager ${jSince}${jLines(2000)}-u postgresql -u postgresql@* -u redis-server -u redis -u clickhouse-server -u nginx 2>/dev/null`, why: "the dependencies' journals", when: () => has("journalctl"), timeoutMs: 45_000, maxBytes: 4 * MB },
    { group: "journal", name: "journal-kernel", cmd: `journalctl --no-pager ${jSince}-k -p warning ${jLines(500)}2>/dev/null`, why: "kernel warnings including the OOM killer", when: () => has("journalctl"), timeoutMs: 30_000 },

    // ── dependencies, probed directly ──
    { group: "postgres", name: "pg-version", cmd: "psql --version 2>/dev/null; postgres --version 2>/dev/null; pg_isready 2>/dev/null", why: "server version and whether it is accepting connections" },
    { group: "postgres", name: "pg-config-files", cmd: "for d in /etc/postgresql/*/main /var/lib/pgsql/data /var/lib/postgresql/data; do [ -d \"$d\" ] && echo \"== $d\" && ls -la \"$d\" 2>/dev/null | head -20; done", why: "where the config lives and whether it looks sane" },
    { group: "postgres", name: "pg-settings-file", cmd: "for f in /etc/postgresql/*/main/postgresql.conf /var/lib/pgsql/data/postgresql.conf; do [ -r \"$f\" ] && echo \"== $f\" && grep -vE '^\\s*#|^\\s*$' \"$f\" | head -60; done 2>/dev/null", why: "non-default settings — the usual cause of surprising performance" },
    { group: "redis", name: "redis-info", cmd: "redis-cli --no-raw INFO 2>/dev/null | head -120; echo '--- slowlog ---'; redis-cli SLOWLOG GET 20 2>/dev/null", why: "memory, evictions, rejected connections, slow commands", when: () => has("redis-cli") },
    { group: "clickhouse", name: "clickhouse", cmd: "clickhouse-client --query 'SELECT version()' 2>/dev/null; clickhouse-client --query 'SELECT name, value FROM system.settings WHERE changed' 2>/dev/null | head -40", why: "version and non-default settings", when: () => has("clickhouse-client") },
    { group: "nginx", name: "nginx-config", cmd: "nginx -T 2>/dev/null | head -150", why: "the effective reverse-proxy config — proxy timeouts and body limits break ingest", when: () => has("nginx") },

    // ── the ExSIEM installation itself ──
    { group: "exsiem", name: "install-tree", cmd: "ls -la . 2>/dev/null | head -40; echo '--- dist ---'; ls -la dist/ 2>/dev/null | head -20", why: "what is actually deployed, and whether a build exists" },
    { group: "exsiem", name: "node-version", cmd: "node --version; npm --version 2>/dev/null; echo \"exec: $(command -v node)\"", why: "runtime version — several failures are version-specific" },
    { group: "exsiem", name: "npm-integrity", cmd: "npm ls --depth=0 2>&1 | head -60", why: "missing or mismatched dependencies after a partial install" },
    { group: "exsiem", name: "disk-usage", cmd: "du -sh /var/log/exsiem 2>/dev/null; du -sh ./logs 2>/dev/null; echo '--- largest log files ---'; find /var/log -type f -size +50M 2>/dev/null | head -20 | xargs -r ls -lh 2>/dev/null", why: "runaway logs — this platform had a 481MB single file" },
    { group: "exsiem", name: "spool-state", cmd: "for d in \"$INGEST_SPOOL_DIR\" ./spool /var/lib/exsiem/spool; do [ -d \"$d\" ] && echo \"== $d\" && ls -la \"$d\" 2>/dev/null | head -30 && du -sh \"$d\" 2>/dev/null; done", why: "the durable ingest spool — depth here means events are backed up, not lost" },
  ];
}

// ── Database inventory ───────────────────────────────────────────────────────
// Row ESTIMATES, not counts. `SELECT count(*) FROM security_events` on a real
// deployment can run for minutes and would make the bundle time out on exactly
// the busiest systems. pg_class.reltuples is instant and close enough to answer
// "is there data in here".

const DB_QUERIES = [
  { name: "version", why: "PostgreSQL server version and build",
    sql: `SELECT version() AS version, current_database() AS database, current_user AS "user",
                 inet_server_addr()::text AS server_addr, inet_server_port() AS server_port` },
  { name: "uptime", why: "when the server last started — a restart nobody mentioned explains a lot",
    sql: `SELECT pg_postmaster_start_time()::text AS started,
                 (now() - pg_postmaster_start_time())::text AS uptime,
                 pg_is_in_recovery() AS in_recovery` },
  { name: "settings", why: "the tunables that decide throughput and the ones that cause outages",
    sql: `SELECT name, setting, unit, source FROM pg_settings
          WHERE name IN ('max_connections','shared_buffers','work_mem','maintenance_work_mem',
            'effective_cache_size','wal_level','max_wal_size','checkpoint_timeout','random_page_cost',
            'statement_timeout','idle_in_transaction_session_timeout','autovacuum','max_worker_processes',
            'max_parallel_workers','synchronous_commit','fsync','data_checksums','log_min_duration_statement')
          ORDER BY name` },
  { name: "connections", why: "connection pressure and what those connections are doing",
    sql: `SELECT state, wait_event_type, count(*) AS n,
                 max(extract(epoch from (now()-state_change)))::int AS oldest_sec
          FROM pg_stat_activity GROUP BY 1,2 ORDER BY n DESC` },
  { name: "activity", why: "long-running and blocked queries, with their text redacted",
    sql: `SELECT pid, state, wait_event_type, wait_event,
                 extract(epoch from (now()-xact_start))::int AS xact_sec,
                 extract(epoch from (now()-query_start))::int AS query_sec,
                 left(query, 300) AS query
          FROM pg_stat_activity
          WHERE state <> 'idle' AND pid <> pg_backend_pid()
          ORDER BY xact_sec DESC NULLS LAST LIMIT 30` },
  { name: "locks", why: "blocking chains — the cause of 'the UI just hangs'",
    sql: `SELECT blocked.pid AS blocked_pid, blocking.pid AS blocking_pid,
                 left(blocked.query,150) AS blocked_query, left(blocking.query,150) AS blocking_query
          FROM pg_stat_activity blocked
          JOIN pg_stat_activity blocking ON blocking.pid = ANY(pg_blocking_pids(blocked.pid))
          WHERE cardinality(pg_blocking_pids(blocked.pid)) > 0 LIMIT 20` },
  { name: "database-stats", why: "deadlocks, rollbacks, cache hit ratio, temp file spills",
    sql: `SELECT datname, numbackends, xact_commit, xact_rollback, deadlocks, conflicts,
                 temp_files, pg_size_pretty(temp_bytes) AS temp_bytes,
                 CASE WHEN blks_hit+blks_read > 0
                      THEN round(100.0*blks_hit/(blks_hit+blks_read),2) ELSE NULL END AS cache_hit_pct,
                 pg_size_pretty(pg_database_size(datname)) AS size
          FROM pg_stat_database WHERE datname NOT LIKE 'template%' ORDER BY numbackends DESC` },
  { name: "table-sizes", why: "where the disk went, and which tables carry the data",
    sql: `SELECT c.relname AS table, n.nspname AS schema,
                 pg_size_pretty(pg_total_relation_size(c.oid)) AS total_size,
                 pg_size_pretty(pg_relation_size(c.oid)) AS table_size,
                 pg_size_pretty(pg_indexes_size(c.oid)) AS index_size,
                 -- reltuples is -1 on a table that has never been analyzed.
                 -- Reported as NULL rather than -1, which reads as a bug.
                 CASE WHEN c.reltuples < 0 THEN NULL ELSE c.reltuples::bigint END AS estimated_rows
          FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
          WHERE c.relkind = 'r' AND n.nspname NOT IN ('pg_catalog','information_schema')
          ORDER BY pg_total_relation_size(c.oid) DESC LIMIT 60` },
  { name: "bloat-and-vacuum", why: "dead tuples and when autovacuum last ran — silent performance decay",
    sql: `SELECT relname AS table, n_live_tup, n_dead_tup,
                 CASE WHEN n_live_tup > 0 THEN round(100.0*n_dead_tup/n_live_tup,1) ELSE NULL END AS dead_pct,
                 last_vacuum::text, last_autovacuum::text, last_analyze::text, last_autoanalyze::text
          FROM pg_stat_user_tables WHERE n_dead_tup > 1000 ORDER BY n_dead_tup DESC LIMIT 30` },
  // idx_scan alone is NOT actionable: a zero on freshly reset statistics means
  // "not measured", not "not needed", and dropping an index on that reading is
  // how a read path loses its index. A field bundle showed 12 zero-scan indexes
  // on security_logs — 1461MB of index against 1373MB of table, one of them
  // 154MB — but ALSO a zero on ioc_entries_pkey, which a primary key does not
  // earn honestly. That single ambiguity made the whole list unusable. Carry
  // the age of the statistics with the counts so the reading can be trusted.
  { name: "index-usage", why: "unused indexes costing write throughput, and missing ones costing reads",
    sql: `SELECT s.relname AS table, s.indexrelname AS index, s.idx_scan,
                 pg_size_pretty(pg_relation_size(s.indexrelid)) AS size,
                 i.indisunique AS is_unique, i.indisprimary AS is_primary,
                 d.stats_reset::text AS stats_reset,
                 CASE WHEN d.stats_reset IS NULL THEN NULL
                      ELSE round(EXTRACT(epoch FROM now() - d.stats_reset) / 86400)::int
                 END AS stats_age_days
          FROM pg_stat_user_indexes s
          JOIN pg_index i ON i.indexrelid = s.indexrelid
          CROSS JOIN (SELECT stats_reset FROM pg_stat_database WHERE datname = current_database()) d
          ORDER BY s.idx_scan ASC, pg_relation_size(s.indexrelid) DESC LIMIT 30` },
  // Index weight relative to the heap. On the highest-write table in a SIEM this
  // is the number that explains ingest cost: every index is updated per row.
  { name: "index-weight", why: "tables whose indexes outweigh their data — direct write-throughput cost",
    sql: `SELECT relname AS table,
                 pg_size_pretty(pg_relation_size(relid)) AS table_size,
                 pg_size_pretty(pg_indexes_size(relid)) AS index_size,
                 CASE WHEN pg_relation_size(relid) > 0
                      THEN round((pg_indexes_size(relid)::numeric / pg_relation_size(relid)) * 100)::int
                 END AS index_pct_of_table,
                 (SELECT count(*) FROM pg_index WHERE indrelid = relid) AS index_count
          FROM pg_stat_user_tables
          WHERE pg_relation_size(relid) > 10485760
          ORDER BY pg_indexes_size(relid) DESC LIMIT 15` },
  { name: "seq-scans", why: "large tables being scanned sequentially — the usual cause of sudden slowness",
    sql: `SELECT relname AS table, seq_scan, seq_tup_read, idx_scan, n_live_tup
          FROM pg_stat_user_tables WHERE seq_scan > 0 AND n_live_tup > 10000
          ORDER BY seq_tup_read DESC LIMIT 20` },
  { name: "extensions", why: "installed extensions and versions",
    sql: `SELECT extname, extversion FROM pg_extension ORDER BY extname` },
  { name: "replication", why: "replica lag, if this is a replicated deployment",
    sql: `SELECT client_addr::text, state, sync_state,
                 pg_wal_lsn_diff(sent_lsn, replay_lsn) AS replay_lag_bytes
          FROM pg_stat_replication` },
  // This project does NOT use drizzle's migration table. tools/apply-sql-migrations.cjs
  // keeps its own `schema_migrations` ledger (filename + checksum + applied_at),
  // and `drizzle.__drizzle_migrations` is absent on a real deployment — so the
  // first version of this query reported an error for the single most useful
  // upgrade-diagnostic fact on every system it ran against.
  //
  // The drizzle ledger is deliberately NOT queried as a fallback: `db:push` runs
  // drizzle-kit *push*, which never creates that table, so it would be an entry
  // guaranteed to fail in every bundle for no diagnostic benefit.
  { name: "migrations", why: "which schema migrations have been applied — a partial migration explains almost any oddity",
    sql: `SELECT filename, left(checksum, 12) AS checksum, applied_at::text
          FROM schema_migrations ORDER BY applied_at DESC LIMIT 40` },
  // Deployment scale, resolved WITHOUT naming a single table in the query.
  //
  // The first version of this was one SELECT with five subqueries, and it was
  // wrong twice. `cluster_nodes` is created lazily at boot by nodeRegistry.ts
  // rather than declared in shared/schema.ts, so on any deployment that has not
  // booted — or any fresh `drizzle-kit push` database — the whole statement
  // errored and took the four working numbers down with it. And it counted
  // `security_events`, which does not exist: the real table is
  // `security_audit_events`, and `idx_security_events_created_id` is only an
  // index NAME. A scalar subquery over a missing pg_class row returns NULL
  // rather than raising, so that reported `null` on every real deployment
  // forever — a silently wrong answer, which is worse than an error.
  //
  // Reading pg_class directly fixes both: a table that is absent simply does not
  // come back, every table is independent, and nothing has to be kept in sync
  // with a hand-written list. reltuples is -1 before the first ANALYZE, so an
  // un-analyzed table reports NULL rather than a nonsense negative.
  { name: "exsiem-scale", why: "tenants, users, rules, events and nodes — the shape of this deployment",
    sql: `SELECT c.relname AS table,
                 CASE WHEN c.reltuples < 0 THEN NULL ELSE c.reltuples::bigint END AS estimated_rows,
                 pg_size_pretty(pg_total_relation_size(c.oid)) AS total_size
          FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
          WHERE c.relkind = 'r' AND n.nspname = 'public'
            AND c.relname IN ('tenants','users','correlation_rules','security_audit_events',
                              'cluster_nodes','session_audit','soar_playbooks','custom_parsers',
                              'alert_rules','network_assets','threat_intel_feeds')
          ORDER BY c.reltuples DESC NULLS LAST` },
  { name: "audit-chain", why: "the tamper-evident audit checkpoint chain — is it sealing, and how far behind",
    sql: `SELECT count(*) AS checkpoints, max(seq) AS latest_seq,
                 max(created_at)::text AS latest_at, max(to_created_at)::text AS covers_through
          FROM audit_checkpoints` },
];

export async function collectDatabaseInventory({ timeoutMs = 20_000 } = {}) {
  const result = { available: false, error: null, results: {} };
  if (!process.env.DATABASE_URL) { result.error = "DATABASE_URL is not set"; return result; }

  let pg;
  try { ({ default: pg } = await import("pg")); }
  catch { result.error = "the pg module is not installed"; return result; }

  const client = new pg.Client({
    connectionString: process.env.DATABASE_URL,
    connectionTimeoutMillis: timeoutMs,
    statement_timeout: timeoutMs,
    application_name: "exsiem-support-bundle",
  });
  try { await client.connect(); }
  catch (e) { result.error = redact(e?.message ?? String(e)); return result; }

  result.available = true;
  for (const q of DB_QUERIES) {
    try {
      const { rows } = await client.query(q.sql);
      // Query text and identifiers can carry literals, so the whole result is
      // walked rather than trusted.
      result.results[q.name] = { why: q.why, rowCount: rows.length, rows: redactDeep(rows) };
    } catch (e) {
      // A missing table is information, not a failure — it tells you which
      // migrations have not run.
      result.results[q.name] = { why: q.why, error: redact(e?.message ?? String(e)) };
    }
  }
  try { await client.end(); } catch {}
  return result;
}

// ── Platform inventory ───────────────────────────────────────────────────────

function gitFacts() {
  const run = (args) => {
    try { return execFileSync("git", args, { encoding: "utf8", timeout: 5000, stdio: ["ignore", "pipe", "ignore"] }).trim(); }
    catch { return null; }
  };
  const status = run(["status", "--porcelain"]) ?? "";

  // Commit SHAs are kept raw and deliberately: "which commit is deployed" is the
  // single most useful fact in the whole bundle, and redact() would eat a 40-char
  // hex string as a high-entropy blob.
  //
  // Everything else here is free text an author controls — a branch name, a
  // commit subject — so it goes through redaction. Someone eventually commits a
  // credential in a message or names a branch after a token, and the inventory
  // is otherwise not redacted at all.
  const subject = run(["log", "-1", "--format=%s"]);
  return {
    commit: run(["rev-parse", "HEAD"]),
    shortCommit: run(["rev-parse", "--short", "HEAD"]),
    branch: redact(run(["rev-parse", "--abbrev-ref", "HEAD"])),
    describe: redact(run(["describe", "--tags", "--always", "--dirty"])),
    tag: redact(run(["describe", "--tags", "--abbrev=0"])),
    dirty: status.length > 0,
    dirtyFiles: status.split("\n").filter(Boolean).slice(0, 40).map((l) => redact(l)),
    lastCommitAt: run(["log", "-1", "--format=%cI"]),
    lastCommitSubject: subject ? redact(subject) : null,
    remote: safeUrl(run(["remote", "get-url", "origin"]) ?? ""),
  };
}

function dependencyVersions(pkg) {
  // Declared version vs what is actually on disk. The gap between those two is a
  // real and frequent cause of "it works on my machine".
  const out = {};
  for (const section of ["dependencies", "devDependencies"]) {
    for (const [name, declared] of Object.entries(pkg[section] ?? {})) {
      let installed = null;
      try {
        installed = JSON.parse(fs.readFileSync(path.join(process.cwd(), "node_modules", name, "package.json"), "utf8")).version;
      } catch { /* not installed */ }
      out[name] = { declared, installed, section, mismatch: installed === null ? "NOT INSTALLED" : undefined };
    }
  }
  return out;
}

// A stable, non-identifying id so multiple bundles from the same deployment can
// be correlated without the hostname itself travelling.
function deploymentId() {
  const material = [os.hostname(), process.env.EXSIEM_NODE_NAME ?? "", process.cwd()].join("|");
  return crypto.createHash("sha256").update(material).digest("hex").slice(0, 12);
}

export async function buildInventory({ hours }) {
  let pkg = {};
  try { pkg = JSON.parse(fs.readFileSync(path.join(process.cwd(), "package.json"), "utf8")); } catch { /* ignore */ }

  const env = describeEnv();
  const host = probeHost();

  return {
    platform: {
      product: "ExSIEM",
      version: pkg.version ?? null,
      packageName: pkg.name ?? null,
      component: "platform",
      installDir: process.cwd(),
      build: gitFacts(),
    },
    runtime: {
      node: process.version,
      npm: runCommand("npm --version", { timeoutMs: 8000 }).output?.trim() ?? null,
      execPath: process.execPath,
      platform: process.platform,
      arch: process.arch,
      pid: process.pid,
      v8: process.versions.v8,
      openssl: process.versions.openssl,
      versions: process.versions,
    },
    deployment: {
      mode: process.env.EXSIEM_MODE ?? "standalone (unset)",
      nodeEnv: process.env.NODE_ENV ?? null,
      port: process.env.PORT ?? null,
      clusterWorkers: process.env.CLUSTER_WORKERS ?? null,
      deploymentId: deploymentId(),
      // Presence, never the value.
      licenseConfigured: Boolean(process.env.EXSIEM_LICENSE_KEY),
      enrollmentConfigured: Boolean(process.env.EXSIEM_ENROLLMENT_TOKEN),
      clickhouseConfigured: Boolean(process.env.CLICKHOUSE_URL),
      redisConfigured: Boolean(process.env.REDIS_URL),
      databaseConfigured: Boolean(process.env.DATABASE_URL),
      databaseTarget: safeUrl(process.env.DATABASE_URL ?? ""),
    },
    host: {
      hostnameHash: crypto.createHash("sha256").update(os.hostname()).digest("hex").slice(0, 12),
      os: `${os.platform()} ${os.release()}`,
      arch: os.arch(),
      cpuCount: host.cpuCount,
      cgroupCpuLimit: host.cgroupCpuLimit ?? null,
      totalMemoryBytes: host.memTotalBytes ?? null,
      availableMemoryBytes: host.memAvailableBytes ?? null,
      cgroupMemMaxBytes: host.cgroupMemMaxBytes ?? null,
      uptimeSec: host.uptimeSec ?? null,
      bootId: host.bootId ?? null,
      oomKills: host.oomKills ?? null,
      diskTotalBytes: host.diskTotalBytes ?? null,
      diskAvailBytes: host.diskAvailBytes ?? null,
      loadavg: os.loadavg(),
    },
    dependencies: dependencyVersions(pkg),
    configuration: {
      shownCount: env.shown.length,
      withheldCount: env.setButHidden.length,
      shown: Object.fromEntries(env.shown),
      withheld: Object.fromEntries(env.setButHidden),
    },
    collection: { hours, generatedAt: new Date().toISOString() },
  };
}

export { DB_QUERIES };

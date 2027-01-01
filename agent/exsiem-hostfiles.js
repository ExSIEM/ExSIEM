/**
 * ExSIEM agent — what the agent removes from its host, and what it owns there.
 *
 * REMOVAL (Linux). The agent used to start its own cleanup as a detached child
 * of the service and report "completed" before it had started anything. Two
 * things were wrong with that:
 *   - systemd's default KillMode=control-group stops every process in the
 *     service's cgroup, detached or not. The cleanup's first act was
 *     `systemctl disable --now exsiem-agent`, which stopped the cleanup too —
 *     before it removed the unit file or the install directory.
 *   - a package install (.deb) was removed with rm: dpkg still listed
 *     exsiem-agent as installed, and /usr/bin/exsiem-console stayed.
 * Now the cleanup is started through `systemd-run`, as a transient unit of its
 * own, BEFORE the outcome is reported; it waits for the agent to release it
 * (the report has been sent) and removes the package through dpkg when dpkg
 * knows it. If the cleanup cannot be started, nothing is reported as removed.
 *
 * OWNERSHIP. The private Node the install script unpacks came out of a tarball
 * whose files belong to a non-root uid; unpacked by root, they kept it, so the
 * binary the service runs as root belonged to whichever local account has that
 * uid. claimPrivateRuntime() gives an existing install's copy back to root.
 */
"use strict";

const nodeFs = require("fs");
const path = require("path");

const UNIT_PATH = "/etc/systemd/system/exsiem-agent.service";
const CONSOLE_PATH = "/usr/local/bin/exsiem-console";
const shq = (s) => `'${String(s).replace(/'/g, "'\\''")}'`;

/** The cleanup, as a POSIX sh script. Does nothing until `goFile` exists (or `waitSeconds` pass). */
function linuxRemovalScript({ dir, goFile, unitPath = UNIT_PATH, consolePath = CONSOLE_PATH, waitSeconds = 120 }) {
  return [
    `i=0; while [ ! -e ${shq(goFile)} ] && [ "$i" -lt ${Number(waitSeconds) || 0} ]; do sleep 1; i=$((i + 1)); done`,
    "sleep 2",
    "systemctl disable --now exsiem-agent 2>/dev/null",
    // A package install is removed by its package manager, so dpkg's own record
    // and the files it placed (/usr/bin/exsiem-console) go with it.
    "if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W exsiem-agent >/dev/null 2>&1; then",
    "  DEBIAN_FRONTEND=noninteractive dpkg --purge exsiem-agent >/dev/null 2>&1 || echo 'ExSIEM agent: dpkg could not purge the exsiem-agent package (is another package operation running?) - its files are removed below; run: dpkg --purge exsiem-agent'",
    "fi",
    `rm -f ${shq(unitPath)}`,
    // Only the launcher the install script wrote — never some other program of that name.
    `if [ -f ${shq(consolePath)} ] && grep -q 'exsiem-console.js' ${shq(consolePath)} 2>/dev/null; then rm -f ${shq(consolePath)}; fi`,
    "systemctl daemon-reload 2>/dev/null",
    `rm -rf ${shq(dir)}`,
  ].join("\n");
}

/**
 * Start the cleanup where stopping the service cannot reach it, held until
 * release(). Returns { scheduled, how, detail, release }; never throws.
 */
function scheduleLinuxRemoval({ dir, execFileSync, spawn, fs = nodeFs, env = process.env, systemdMarker = "/run/systemd/system", now = Date.now }) {
  const goFile = path.join(dir, ".uninstall-go");
  try { fs.rmSync(goFile, { force: true }); } catch { /* absent */ }
  const script = linuxRemovalScript({ dir, goFile });
  const release = () => { try { fs.writeFileSync(goFile, ""); return true; } catch { return false; } };
  // INVOCATION_ID is set by systemd for every service it starts.
  const underSystemd = !!env.INVOCATION_ID && fs.existsSync(systemdMarker);
  if (underSystemd) {
    const unit = `exsiem-agent-uninstall-${now()}`;
    try {
      execFileSync("systemd-run", ["--quiet", "--collect", "--unit", unit, "--description", "Remove the ExSIEM agent", "/bin/sh", "-c", script], { stdio: "ignore", timeout: 30000 });
    } catch (e) {
      return { scheduled: false, how: "systemd-run", release: () => false,
        detail: `systemd-run could not start the removal outside this service (${(e && e.message ? e.message : String(e)).split("\n")[0]}); a helper started inside the service is stopped with it, so nothing was removed` };
    }
    return { scheduled: true, how: "systemd-run", unit, release, detail: `the removal runs as its own unit (${unit}), outside this service` };
  }
  try {
    const child = spawn("/bin/sh", ["-c", script], { detached: true, stdio: "ignore" });
    if (!child || !child.pid) throw new Error("the helper did not start");
    if (typeof child.on === "function") child.on("error", () => {});
    if (typeof child.unref === "function") child.unref();
    return { scheduled: true, how: "detached", release, detail: "the removal runs as a detached helper (this agent is not a systemd service)" };
  } catch (e) {
    return { scheduled: false, how: "detached", release: () => false, detail: `the removal helper could not be started (${e && e.message ? e.message : String(e)})` };
  }
}

/**
 * Give <installDir>/node back to root: every entry not owned by uid 0, or
 * writable by group/other, is chowned to root and loses those write bits.
 * Only as root; looks at the tree only when the binary or its directories
 * show the problem. Returns { changed, error }.
 */
function claimPrivateRuntime(installDir, { fs = nodeFs, getuid = process.getuid } = {}) {
  const out = { changed: 0, error: null };
  if (typeof getuid !== "function" || getuid() !== 0) return out;
  const top = path.join(installDir, "node");
  const wrong = (st) => st.uid !== 0 || (!st.isSymbolicLink() && (st.mode & 0o022) !== 0);
  const stat = (p) => { try { return fs.lstatSync(p); } catch { return null; } };
  const heads = [top, path.join(top, "bin"), path.join(top, "bin", "node")].map(stat);
  if (!heads[0] || !heads.some((st) => st && wrong(st))) return out;
  const walk = (p) => {
    const st = stat(p);
    if (!st) return;
    if (wrong(st)) {
      try {
        fs.lchownSync(p, 0, 0);
        if (!st.isSymbolicLink()) fs.chmodSync(p, st.mode & 0o7777 & ~0o022);
        out.changed++;
      } catch (e) { out.error = out.error || `${p}: ${e && e.message}`; }
    }
    if (st.isDirectory()) {
      let names = [];
      try { names = fs.readdirSync(p); } catch { /* unreadable: reported by the chown above if at all */ }
      for (const n of names) walk(path.join(p, n));
    }
  };
  walk(top);
  return out;
}

/**
 * Replace `file` with `data`, whole or not at all: written to a temporary file
 * beside it, flushed, then renamed over it.
 *
 * The agent's state — its configuration and API key, the upgrade marker, the
 * integrity baselines — was written with fs.writeFileSync straight onto the
 * live file, which empties it first. A full disk, a crash or a power cut in
 * that moment left an empty or half-written file: an agent with no address
 * and no key that could not start again, or a baseline that read as "none".
 * A failure here leaves the old file exactly as it was and throws.
 *
 * Where the rename itself is refused (Windows, while another process holds
 * the file open) the file is written in place, as before.
 */
function writeFileAtomic(file, data, { mode = 0o600, fs = nodeFs } = {}) {
  const tmp = `${file}.tmp-${process.pid}`;
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), "utf8");
  let fd;
  try {
    fd = fs.openSync(tmp, "w", mode);
    let off = 0;
    while (off < buf.length) {
      const n = fs.writeSync(fd, buf, off, buf.length - off);
      if (!(n > 0)) throw new Error(`short write to ${tmp} (${off} of ${buf.length} bytes)`);
      off += n;
    }
    try { fs.fsyncSync(fd); } catch { /* not every filesystem can */ }
    fs.closeSync(fd); fd = undefined;
    try { fs.chmodSync(tmp, mode); } catch { /* windows / unsupported */ }
  } catch (e) {
    if (fd !== undefined) { try { fs.closeSync(fd); } catch { /* already closed */ } }
    try { fs.rmSync(tmp, { force: true }); } catch { /* best effort */ }
    throw e;
  }
  try {
    fs.renameSync(tmp, file);
  } catch (e) {
    try { fs.rmSync(tmp, { force: true }); } catch { /* best effort */ }
    if (!["EPERM", "EACCES", "EBUSY"].includes(e && e.code)) throw e;
    fs.writeFileSync(file, buf, { mode });
  }
}

/**
 * Read a JSON object from `file` before rewriting it. Missing → {}. Present
 * but unreadable → a copy is kept beside it (<file>.unreadable-<time>) and {}
 * is returned: the rewrite that follows used to replace whatever was there —
 * an operator's settings behind one stray comma — with the one value being
 * saved, and nothing said so.
 */
function readJsonForRewrite(file, { fs = nodeFs, log = () => {}, now = Date.now } = {}) {
  let text;
  try { text = fs.readFileSync(file, "utf8"); } catch (e) {
    if (e && e.code === "ENOENT") return {};
    throw e; // a file that is there and cannot be read is not rewritten blind
  }
  try {
    const v = JSON.parse(text.replace(/^\uFEFF/, ""));
    if (v && typeof v === "object" && !Array.isArray(v)) return v;
  } catch { /* kept below */ }
  if (text.trim()) {
    const kept = `${file}.unreadable-${now()}`;
    try { writeFileAtomic(kept, text, { fs }); log(`${file} is not valid JSON — its contents are kept in ${kept} before it is rewritten`); }
    catch (e) { log(`${file} is not valid JSON and a copy could not be kept (${e && e.message})`); }
  }
  return {};
}

module.exports = { writeFileAtomic, readJsonForRewrite, linuxRemovalScript, scheduleLinuxRemoval, claimPrivateRuntime, UNIT_PATH, CONSOLE_PATH };

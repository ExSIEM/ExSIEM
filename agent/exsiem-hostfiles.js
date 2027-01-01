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
 * own; it waits for the agent to release it and removes the package through
 * dpkg when dpkg knows it. If the cleanup cannot be started, the action is
 * reported as failed. And the agent no longer says "completed" at all: the
 * server deletes the endpoint's record on that word, so it is sent by the
 * cleanup's reporter only after the cleanup has CHECKED that the service is
 * stopped and the files are gone — and "failed", with the reason, otherwise
 * (linuxRemovalScript, reportRemovalOutcome).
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

/**
 * The cleanup, as a POSIX sh script. Does nothing until `goFile` exists (or
 * `waitSeconds` pass).
 *
 * It used to run every step whatever the one before it did, and exit 0: a
 * service that would not stop, or a `dpkg --purge` that failed, was followed
 * by deleting the runtime and the unit anyway — a half-removed agent dpkg
 * still listed — and nobody was told, because the agent had reported
 * "completed" before the script began. Now:
 *   - each step is checked (is the service stopped? did dpkg purge? is the
 *     unit file gone? is the directory gone?);
 *   - when the service will not stop or the package will not purge, NOTHING
 *     else is removed and the service is started again, so what is left is an
 *     agent that works;
 *   - the outcome — "completed" only when every check passed, otherwise
 *     "failed" and why — is written to `workDir/outcome`, and the reporter
 *     (`reporter`, the agent's own runtime started with
 *     EXSIEM_FINISH_UNINSTALL) sends THAT to the server. The reporter is
 *     started after the service has stopped and before any file is removed;
 *     it keeps what it needs in memory.
 */
function linuxRemovalScript({ dir, goFile, unitPath = UNIT_PATH, consolePath = CONSOLE_PATH, waitSeconds = 120,
  workDir = null, reporter = null, systemdMarker = "/run/systemd/system", readyWaitSeconds = 45 }) {
  const reports = !!(workDir && Array.isArray(reporter) && reporter.length);
  const lines = [
    'FAIL=""',
    'note() { if [ -n "$FAIL" ]; then FAIL="$FAIL; $1"; else FAIL="$1"; fi; }',
    `i=0; while [ ! -e ${shq(goFile)} ] && [ "$i" -lt ${Number(waitSeconds) || 0} ]; do sleep 1; i=$((i + 1)); done`,
    "sleep 2",
    `SD=0; if command -v systemctl >/dev/null 2>&1 && [ -d ${shq(systemdMarker)} ]; then SD=1; fi`,
    'if [ "$SD" = 1 ]; then',
    "  systemctl disable --now exsiem-agent >/dev/null 2>&1",
    '  if systemctl is-active --quiet exsiem-agent 2>/dev/null; then note "the exsiem-agent service is still running: systemctl could not stop it"; fi',
    "fi",
  ];
  if (reports) {
    lines.push(
      // Outside the (stopped) service, with the agent's files still in place.
      `( cd ${shq(dir)} 2>/dev/null; EXSIEM_FINISH_UNINSTALL=${shq(workDir)} exec ${reporter.map(shq).join(" ")} ) >/dev/null 2>&1 &`,
      "FIN=$!",
      `i=0; while [ ! -e ${shq(path.join(workDir, "ready"))} ] && [ "$i" -lt ${Number(readyWaitSeconds) || 0} ] && kill -0 "$FIN" 2>/dev/null; do sleep 1; i=$((i + 1)); done`,
    );
  }
  lines.push(
    // A package install is removed by its package manager, so dpkg's own record
    // and the files it placed (/usr/bin/exsiem-console) go with it.
    'if [ -z "$FAIL" ] && command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W exsiem-agent >/dev/null 2>&1; then',
    "  if ! ERR=$(DEBIAN_FRONTEND=noninteractive dpkg --purge exsiem-agent 2>&1); then",
    '    note "dpkg could not purge the exsiem-agent package ($(printf \'%s\' "$ERR" | tail -n 1)); nothing else was removed - when no other package operation is running: dpkg --purge exsiem-agent"',
    "  fi",
    "fi",
    'if [ -z "$FAIL" ]; then',
    `  rm -f ${shq(unitPath)}`,
    // Only the launcher the install script wrote — never some other program of that name.
    `  if [ -f ${shq(consolePath)} ] && grep -q 'exsiem-console.js' ${shq(consolePath)} 2>/dev/null; then rm -f ${shq(consolePath)}; fi`,
    '  if [ "$SD" = 1 ]; then systemctl daemon-reload 2>/dev/null; fi',
    `  rm -rf ${shq(dir)}`,
    `  if [ -e ${shq(unitPath)} ]; then note ${shq(`the unit file ${unitPath} could not be removed`)}; fi`,
    `  if [ -e ${shq(dir)} ]; then note ${shq(`the install directory ${dir} could not be removed`)}; fi`,
    "else",
    // What is left must be an agent that works, not a stopped half of one.
    '  if [ "$SD" = 1 ]; then',
    "    systemctl enable exsiem-agent >/dev/null 2>&1",
    '    if systemctl restart exsiem-agent >/dev/null 2>&1; then note "the agent was left installed and its service was started again"; else note "the agent was left installed but its service could not be started again - check: systemctl status exsiem-agent"; fi',
    "  fi",
    "fi",
  );
  if (reports) {
    const outcome = path.join(workDir, "outcome");
    lines.push(
      'if [ -z "$FAIL" ]; then',
      `  if [ "$SD" = 1 ]; then WHAT='the service is stopped and disabled, its unit file is removed, and '; else WHAT=''; fi`,
      `  printf 'completed\\n%s%s\\n' "$WHAT" ${shq(`${dir} is deleted (checked after the fact)`)} > ${shq(outcome + ".tmp")}`,
      "else",
      `  printf 'failed\\n%s\\n' "$FAIL" > ${shq(outcome + ".tmp")}`,
      "fi",
      `mv -f ${shq(outcome + ".tmp")} ${shq(outcome)}`,
      'wait "$FIN" 2>/dev/null',
      `rm -rf ${shq(workDir)}`,
    );
  }
  lines.push('[ -z "$FAIL" ]');
  return lines.join("\n");
}

/**
 * Start the cleanup where stopping the service cannot reach it, held until
 * release(). Returns { scheduled, how, detail, release, reports }; never throws.
 *
 * With `actionId` and `reporter` (the command that starts this agent's runtime)
 * the cleanup reports its own verified outcome for that action, so the caller
 * must NOT report "completed" itself (`reports` is true).
 */
function scheduleLinuxRemoval({ dir, execFileSync, spawn, fs = nodeFs, env = process.env, systemdMarker = "/run/systemd/system", now = Date.now,
  actionId = null, reporter = null, workRoots = ["/run", require("os").tmpdir()] }) {
  const goFile = path.join(dir, ".uninstall-go");
  try { fs.rmSync(goFile, { force: true }); } catch { /* absent */ }
  // A private (0700) directory outside the install directory: the reporter's
  // instructions, its "ready" mark and the cleanup's outcome.
  let workDir = null;
  if (actionId && Array.isArray(reporter) && reporter.length) {
    for (const root of workRoots) {
      try {
        const made = fs.mkdtempSync(path.join(root, "exsiem-agent-uninstall-"));
        fs.writeFileSync(path.join(made, "spec.json"), JSON.stringify({ actionId: String(actionId), dir }), { mode: 0o600 });
        workDir = made;
        break;
      } catch { /* next root */ }
    }
  }
  const reports = !!workDir;
  const script = linuxRemovalScript({ dir, goFile, workDir, reporter: reports ? reporter : null, systemdMarker });
  const release = () => { try { fs.writeFileSync(goFile, ""); return true; } catch { return false; } };
  const abandon = () => { if (workDir) { try { fs.rmSync(workDir, { recursive: true, force: true }); } catch { /* left for tmp cleanup */ } } };
  // INVOCATION_ID is set by systemd for every service it starts.
  const underSystemd = !!env.INVOCATION_ID && fs.existsSync(systemdMarker);
  if (underSystemd) {
    const unit = `exsiem-agent-uninstall-${now()}`;
    try {
      execFileSync("systemd-run", ["--quiet", "--collect", "--unit", unit, "--description", "Remove the ExSIEM agent", "/bin/sh", "-c", script], { stdio: "ignore", timeout: 30000 });
    } catch (e) {
      abandon();
      return { scheduled: false, how: "systemd-run", reports: false, release: () => false,
        detail: `systemd-run could not start the removal outside this service (${(e && e.message ? e.message : String(e)).split("\n")[0]}); a helper started inside the service is stopped with it, so nothing was removed` };
    }
    return { scheduled: true, how: "systemd-run", unit, release, reports, detail: `the removal runs as its own unit (${unit}), outside this service` };
  }
  try {
    const child = spawn("/bin/sh", ["-c", script], { detached: true, stdio: "ignore" });
    if (!child || !child.pid) throw new Error("the helper did not start");
    if (typeof child.on === "function") child.on("error", () => {});
    if (typeof child.unref === "function") child.unref();
    return { scheduled: true, how: "detached", release, reports, detail: "the removal runs as a detached helper (this agent is not a systemd service)" };
  } catch (e) {
    abandon();
    return { scheduled: false, how: "detached", reports: false, release: () => false, detail: `the removal helper could not be started (${e && e.message ? e.message : String(e)})` };
  }
}

/**
 * The reporter's half (the agent's runtime started with EXSIEM_FINISH_UNINSTALL
 * = workDir): mark ready, wait for the cleanup's outcome, send it.
 * `send(actionId, status, message)` resolves when the server has it, rejects
 * otherwise; an error carrying `final: true` is not retried.
 * Resolves { status, message, delivered }.
 */
async function reportRemovalOutcome({ workDir, send, warm = async () => {}, fs = nodeFs, sleep = (ms) => new Promise((r) => setTimeout(r, ms)),
  outcomeWaitMs = 10 * 60 * 1000, deliverForMs = 15 * 60 * 1000, retryEveryMs = 10000, now = Date.now }) {
  const spec = JSON.parse(fs.readFileSync(path.join(workDir, "spec.json"), "utf8"));
  // One real request while the agent's files still exist, so everything the
  // request path loads is in memory before they are deleted.
  try { await warm(); } catch { /* the server may be away; it is asked again below */ }
  try { fs.writeFileSync(path.join(workDir, "ready"), ""); } catch { /* the cleanup stops waiting by itself */ }
  const outcomeFile = path.join(workDir, "outcome");
  let status = "failed", message = `the cleanup of ${spec.dir} did not say how it ended within ${Math.round(outcomeWaitMs / 60000)} minutes; check the endpoint`;
  for (const until = now() + outcomeWaitMs; now() < until;) {
    let text = null;
    try { text = fs.readFileSync(outcomeFile, "utf8"); } catch { /* not yet */ }
    if (text !== null) {
      const nl = text.indexOf("\n");
      const first = (nl < 0 ? text : text.slice(0, nl)).trim();
      const rest = nl < 0 ? "" : text.slice(nl + 1).trim();
      status = first === "completed" ? "completed" : "failed";
      message = status === "completed"
        ? `this agent was removed from ${spec.dir}: ${rest}`
        : `this agent was NOT fully removed from ${spec.dir}: ${rest || "the cleanup gave no reason"}`;
      break;
    }
    await sleep(500);
  }
  let delivered = false;
  for (const until = now() + deliverForMs; ;) {
    try { await send(spec.actionId, status, message); delivered = true; break; }
    catch (e) { if ((e && e.final) || now() >= until) break; }
    await sleep(retryEveryMs);
  }
  return { status, message, delivered };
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

module.exports = { writeFileAtomic, readJsonForRewrite, linuxRemovalScript, scheduleLinuxRemoval, reportRemovalOutcome, claimPrivateRuntime, UNIT_PATH, CONSOLE_PATH };

/**
 * Collecting a file from an endpoint, quarantining one, and putting it back.
 *
 * The channel could kill a process and never obtain the binary that started it,
 * and could not take a file out of harm's way from the console. Killing a
 * process without touching what spawned it is a temporary result — the file is
 * still there, and so is whatever runs it next.
 *
 * Three things this file is really about, because each is a way the feature
 * could be worse than not having it:
 *
 *  1. A QUARANTINE THAT CANNOT BE UNDONE is a fleet-wide outage waiting for one
 *     typo. Every quarantine engine ever built has eventually quarantined
 *     something it should not have, so restore is part of the feature.
 *  2. A CONSOLE THAT CAN QUARANTINE ANYTHING can render a fleet unbootable from
 *     a text box. The endpoint refuses what the machine needs to boot, and what
 *     belongs to the agent itself — the server cannot make that judgement,
 *     because only the endpoint knows what is on the path.
 *  3. A COLLECTED ARTEFACT IS FREQUENTLY THE MALWARE. Handing an analyst
 *     "invoice.pdf.exe" under its own name is how a sample gets double-clicked
 *     on the machine of the person investigating it.
 *
 * Run:
 *   npx tsx tests/agent-file-actions.test.ts
 */
import { createRequire } from "module";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync, statSync } from "fs";
import { tmpdir } from "os";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { AGENT_ACTION_TYPES } from "../shared/schema";
import { validateAction } from "../server/activeResponse";
import { RUNTIME_JS } from "../server/agentInstaller";
import { IS_WIN } from "./_platform";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const files = createRequire(import.meta.url)("../agent/exsiem-files.js");

// ───────────────────────── 1. the commands, and what the server will accept
console.log("\n1. the server accepts a path and nothing else");
{
  for (const t of ["collect_file", "quarantine_file", "restore_file", "collect_diagnostics"]) {
    ok((AGENT_ACTION_TYPES as readonly string[]).includes(t), `${t} is an action type`);
  }
  ok(validateAction("collect_file", { path: "/tmp/x" }).ok, "an absolute path is accepted");
  ok(!validateAction("collect_file", { path: "tmp/x" }).ok,
    "a RELATIVE path is refused — it would resolve against whatever directory the agent happens to be in");
  ok(!validateAction("collect_file", { path: "/a/../etc/shadow" }).ok, "a '..' segment is refused");
  ok(!validateAction("collect_file", { path: "/a\0b" }).ok,
    "a NUL byte is refused — it truncates a path in a C API while looking harmless in JSON");
  ok(!validateAction("collect_file", { path: "/tmp/x", extra: 1 }).ok, "unknown parameters are refused");
  ok(validateAction("quarantine_file", { path: "C:\\x\\y.exe" }).ok, "a Windows path is accepted");
  ok(!validateAction("restore_file", { path: "/a", artifactId: "550e8400-e29b-41d4-a716-446655440000" }).ok,
    "restore takes the quarantine record OR sha256 + path, never a mix — two ways to name one file is two ways to disagree about which file");
  ok(!validateAction("restore_file", { path: "/a" }).ok,
    "…and a bare path is refused: it is the DESTINATION, and names nothing in quarantine (tests/restore-file-contract.test.ts has the rest)");
  ok(validateAction("collect_diagnostics", {}).ok, "diagnostics needs no parameters");
}

// ───────────────────────── 2. what the endpoint refuses to quarantine
console.log("\n2. the endpoint refuses to make itself unbootable");
{
  const winInstall = "C:\\Program Files\\ExSIEM Agent";
  const refuse = (pl: string, p: string, inst: string) => !files.quarantineAllowed(pl, p, inst).ok;

  ok(refuse("win32", "C:\\Windows\\System32\\ntoskrnl.exe", winInstall), "Windows system32 is refused");
  ok(refuse("win32", "c:\\windows\\system32\\drivers\\x.sys", winInstall), "…case-insensitively");
  ok(refuse("win32", "C:/Windows/System32/x.dll", winInstall), "…and with forward slashes, which Windows accepts too");
  ok(refuse("win32", `${winInstall}\\ExSIEMAgent.exe`, winInstall),
    "the agent refuses to quarantine ITSELF — that would be a remote uninstall with no audit trail");
  ok(!refuse("win32", "C:\\Users\\jane\\Downloads\\evil.exe", winInstall), "a user's download is allowed");
  ok(!refuse("win32", "C:\\Windows\\Temp\\evil.exe", winInstall),
    "…and so is Windows\\Temp, which is where malware actually lives — the list is about bootability, not about location");

  ok(refuse("linux", "/usr/bin/ls", "/opt/exsiem-agent"), "/usr/bin is refused");
  ok(refuse("linux", "/boot/vmlinuz", "/opt/exsiem-agent"), "/boot is refused");
  ok(refuse("linux", "/opt/exsiem-agent/exsiem-agent.js", "/opt/exsiem-agent"), "the agent's own directory is refused");
  ok(!refuse("linux", "/tmp/evil", "/opt/exsiem-agent"), "/tmp is allowed");
  ok(!refuse("linux", "/usr/binary-thing", "/opt/exsiem-agent"),
    "a protected prefix is a PATH prefix, not a string prefix — /usr/binary-thing is not inside /usr/bin");

  // The path is checked as what it RESOLVES to, not as it was spelled. The
  // compare used to run on the raw string, so "/tmp/../usr/bin/ls" began with
  // "/tmp/" and was allowed — and it IS /usr/bin/ls.
  const why = (pl: string, p: string) => files.quarantineAllowed(pl, p, "/opt/exsiem-agent").reason ?? "";
  ok(refuse("linux", "/tmp/../usr/bin/ls", "/opt/exsiem-agent"), "THE DEFECT: '/tmp/../usr/bin/ls' is refused — it is /usr/bin/ls however it is spelled");
  ok(/'\.\.'/.test(why("linux", "/tmp/../usr/bin/ls")), "…and a '..' segment is refused outright, not resolved and reasoned about");
  ok(refuse("linux", "/home/./../boot/vmlinuz", "/opt/exsiem-agent") && refuse("win32", "C:\\Temp\\..\\Windows\\System32\\x.dll", winInstall),
    "…on either platform");
  ok(refuse("linux", "/usr/lib64/libc.so.6", "/opt/exsiem-agent") && refuse("linux", "/lib64/ld-linux-x86-64.so.2", "/opt/exsiem-agent"),
    "/usr/lib64 and /lib64 are refused — that is glibc and the dynamic loader on RHEL, Fedora and SUSE");
  ok(refuse("linux", "/usr/libexec/openssh/sshd-session", "/opt/exsiem-agent") && refuse("linux", "/usr/lib32/libc.so.6", "/opt/exsiem-agent"),
    "…and /usr/libexec (sshd's and sudo's helpers on Fedora/RHEL) and Debian's multilib /usr/lib32");
  ok(!refuse("linux", "/usr/lib64-not/x", "/opt/exsiem-agent") && !refuse("linux", "/usr/local/bin/tool", "/opt/exsiem-agent"), "…still as path prefixes");

  // macOS spells its directories in mixed case and its default filesystem is
  // case-insensitive, so /System IS /system. The list is lower-case and the
  // compare used to be case-sensitive only on Windows: no real macOS path
  // ever matched /system or /library/launchdaemons.
  ok(refuse("darwin", "/System/Library/CoreServices/launchd", "/opt/exsiem-agent"),
    "THE DEFECT: macOS /System is refused as macOS spells it");
  ok(refuse("darwin", "/Library/LaunchDaemons/com.evil.plist", "/opt/exsiem-agent"), "…and /Library/LaunchDaemons");
  ok(refuse("darwin", "/usr/bin/ls", "/opt/exsiem-agent") && refuse("darwin", "/usr/libexec/opendirectoryd", "/opt/exsiem-agent") && refuse("darwin", "/usr/sbin/sshd", "/opt/exsiem-agent"),
    "…/usr/bin, /usr/libexec and /usr/sbin");
  ok(refuse("darwin", "/OPT/EXSIEM-AGENT/exsiem-agent.js", "/opt/exsiem-agent"), "…and the agent's own directory in any case");
  ok(!refuse("darwin", "/Users/jane/Downloads/evil", "/opt/exsiem-agent") && !refuse("darwin", "/Library/LaunchAgents/com.evil.plist", "/opt/exsiem-agent"),
    "a user's download and a LaunchAgent (not on the list) are allowed");
  ok(refuse("linux", "/usr/bin/ls", "/opt/exsiem-agent") && !refuse("linux", "/USR/BIN/ls", "/opt/exsiem-agent"),
    "Linux stays case-sensitive: /USR/BIN is a different directory there");
}

// ───────────────────────── 3. collect, quarantine, restore, on a real filesystem
console.log("\n3. the round trip, on a real filesystem");
{
  const work = mkdtempSync(join(tmpdir(), "exsiem-files-"));
  const install = join(work, "agent");
  mkdirSync(install, { recursive: true });
  // The real-filesystem calls take THIS platform: the module picks its path
  // semantics (win32 vs posix) from it, and a Windows path fed through
  // posix.resolve is not the file on disk. The guardrail lists themselves are
  // exercised by name in section 2 and by the /usr/bin/ls call below.
  const fsPlatform = IS_WIN ? "win32" : "linux";
  // A directory link is a junction on Windows (no privilege needed); a FILE
  // symlink there needs SeCreateSymbolicLinkPrivilege, which an elevated
  // process — the windows lane of platform-gates.yml — has.
  const linkDir = (target: string, at: string) => symlinkSync(target, at, IS_WIN ? "junction" : undefined);
  try {
    const target = join(work, "evil.exe");
    writeFileSync(target, "MZ-pretend-malware");

    // COLLECT changes nothing.
    const c = files.collectFile({ path: target });
    ok(c.ok, `collect succeeds — ${c.reason ?? "ok"}`);
    ok(c.sha256 && c.sha256.length === 64 && c.size === 18, "…returning the hash and size of what it read");
    ok(existsSync(target), "…and the file is still there: collection reads, it does not move");

    ok(!files.collectFile({ path: join(work, "nope") }).ok, "a missing file is refused, not invented");
    const dirRes = files.collectFile({ path: work });
    ok(!dirRes.ok && /not a regular file/.test(dirRes.reason), "a directory is refused");
    ok(!files.collectFile({ path: target, maxBytes: 4 }).ok, "a file over the cap is refused before it is read into memory");

    // A symlink is the oldest trick there is, and only the endpoint can see it.
    const link = join(work, "innocent.txt");
    symlinkSync(target, link);
    const linkRes = files.collectFile({ path: link });
    ok(!linkRes.ok && /symlink/.test(linkRes.reason),
      "a symlink is refused — 'collect /tmp/innocent' pointing at /etc/shadow is what this stops");

    // QUARANTINE moves it, reversibly.
    const q = files.quarantineFile({ path: target, platform: fsPlatform, installDir: install });
    ok(q.ok, `quarantine succeeds — ${q.reason ?? "ok"}`);
    ok(!existsSync(target), "…the file is GONE from where it was");
    ok(existsSync(q.quarantinePath), "…and present in quarantine");
    ok(q.quarantinePath.includes(q.sha256), "…named by its hash, so quarantining the same file twice cannot collide");
    if (IS_WIN) {
      // chmod is a no-op on Windows; the module relies on quarantine/ living
      // inside the agent's DACL-protected install directory (see writeConfig
      // in exsiem-agent-sea.js), which this temporary directory is not.
      console.log("  note: Windows — the quarantined file's mode bits are not asserted; the install-directory DACL is the protection there");
    } else {
      ok((statSync(q.quarantinePath).mode & 0o777) === 0o600, "…and not readable or executable by ordinary users");
    }
    ok(existsSync(`${q.quarantinePath}.json`),
      "a sidecar records where it came from, so a restore works even if the server's row is lost");

    // RESTORE puts it back. installDir is what containment is measured against
    // (the copy must be inside <installDir>/quarantine), so it is not optional.
    const r = files.restoreFile({ quarantinePath: q.quarantinePath, installDir: install, platform: fsPlatform });
    ok(r.ok, `restore succeeds from the sidecar alone — ${r.reason ?? "ok"}`);
    ok(r.restoredTo === target && existsSync(target), "…to exactly where it came from");
    ok(readFileSync(target, "utf8") === "MZ-pretend-malware", "…byte for byte");
    ok(!existsSync(q.quarantinePath), "…and quarantine no longer holds it");

    // Restore must never clobber.
    const q2 = files.quarantineFile({ path: target, platform: fsPlatform, installDir: install });
    writeFileSync(target, "something else got written here");
    const clobber = files.restoreFile({ quarantinePath: q2.quarantinePath, installDir: install, platform: fsPlatform });
    ok(!clobber.ok && /already exists/.test(clobber.reason),
      "restoring over a file that now exists is refused — recovery must not become destruction");

    const protectedRes = files.quarantineFile({ path: "/usr/bin/ls", platform: "linux", installDir: install });
    ok(!protectedRes.ok, "the guardrail is enforced by the operation itself, not only by the caller");

    // A symlinked PARENT: "/tmp/x/bindir/ls" is spelled outside every protected
    // prefix and IS /usr/bin/ls. Only the filesystem can say so, and this is
    // the real one. The CHECK is what is exercised here, never the move: run
    // against a module without the resolution, quarantineFile would move the
    // real /usr/bin/ls into a temp directory this block then deletes — which
    // is exactly what happened once, so the destructive call below is made
    // only on a throwaway file inside the temp directory.
    const bindir = join(work, "bindir");
    if (IS_WIN) {
      // The same trap in Windows terms: a junction into System32, and a file
      // named through it. Only a real Windows filesystem can resolve this.
      linkDir("C:\\Windows\\System32", bindir);
      const viaLink = files.quarantineAllowed("win32", join(bindir, "cmd.exe"), install, { realpathSync });
      ok(!viaLink.ok && /resolves to .*\\windows\\system32\\cmd\.exe/i.test(viaLink.reason ?? "") && /inside c:\\windows\\system32/.test(viaLink.reason ?? ""),
        `THE DEFECT, on Windows: a path through a junction into System32 is refused for what it resolves to — ${viaLink.reason}`);
    } else {
      linkDir("/usr/bin", bindir);
      const viaLink = files.quarantineAllowed("linux", join(bindir, "ls"), install, { realpathSync });
      // What /usr/bin/ls IS on this machine, asked of the filesystem. It was
      // hard-coded as /usr/bin/ls until a runner image shipped coreutils as
      // symlinks into /usr/lib/cargo/bin: the agent then refused the path for
      // what it really resolves to ("…/usr/lib/cargo/bin/coreutils/ls is inside
      // /usr/lib") — the correct answer — and this check called that a failure.
      // …or, where there is no /usr/bin/ls at all (macOS keeps it in /bin), what
      // the name would resolve to: the real directory plus the leaf. Calling
      // realpathSync on the missing file threw ENOENT and took the macOS lane red.
      let realLs: string;
      try { realLs = realpathSync("/usr/bin/ls"); } catch { realLs = join(realpathSync("/usr/bin"), "ls"); }
      const protectedDir = ["/usr/bin", "/usr/lib", "/usr/sbin", "/bin", "/sbin", "/lib"].find((d) => realLs.startsWith(d + "/"));
      ok(!!protectedDir, `/usr/bin/ls resolves somewhere this check knows to be protected  [${realLs}]`);
      ok(!viaLink.ok && (viaLink.reason ?? "").includes(`resolves to ${realLs}`) && (viaLink.reason ?? "").includes(`inside ${protectedDir}`),
        `THE DEFECT: a path through a symlinked parent is refused for what it resolves to — ${viaLink.reason}`);
    }

    // The agent's own directory reached through a different spelling: the
    // install dir is a symlink, the file is named by its real path. This IS a
    // quarantineFile call, so it proves the operation passes its fs to the
    // check — on a throwaway file, where a broken module moves nothing that
    // matters.
    const agentLink = join(work, "agent-link");
    linkDir(install, agentLink);
    writeFileSync(join(install, "self.js"), "module.exports = 1");
    const self = files.quarantineFile({ path: join(install, "self.js"), platform: fsPlatform, installDir: agentLink });
    ok(!self.ok && /keep reporting/.test(self.reason ?? ""), `quarantineFile resolves through the real fs: the agent's own directory is refused whichever spelling names it — ${self.reason}`);
    ok(existsSync(join(install, "self.js")), "…and the agent file is untouched");
  } finally { rmSync(work, { recursive: true, force: true }); }
}

// ───────────────────────── 4. the server side of an upload
console.log("\n4. the server accepts only what an action asked for");
{
  const routes = readRouteSource();
  const up = routes.slice(routes.indexOf('app.post("/api/agents/artifacts"'));
  const body = up.slice(0, up.indexOf("\n  });") + 6);

  ok(/authenticateAgent/.test(body), "the upload is authenticated as an agent");
  ok(/action\.agentId !== agent\.id/.test(body),
    "…and the action must belong to THAT agent — otherwise one agent could upload against another's action");
  ok(/\["collect_file", "collect_diagnostics"\]\.includes/.test(body),
    "…and must be an action that ASKED for an upload, or any agent could push arbitrary files at its manager");
  ok(/total > cap/.test(body) && /req\.destroy\(\)/.test(body),
    "the body is cut off mid-flight when it exceeds the cap — buffering it and rejecting afterwards IS the attack");
  ok(/declared !== sha256/.test(body) && /rmSync/.test(body),
    "a payload that does not match the hash the agent declared is discarded, not stored");
  ok(/randomUUID\(\)/.test(body) && /\$\{id\}\.bin/.test(body),
    "the server chooses the filename — the endpoint does not get to say where its bytes land");

  const dl = routes.slice(routes.indexOf('app.get("/api/agents/artifacts/:artifactId/download"'));
  const dlBody = dl.slice(0, dl.indexOf("\n  });") + 6);
  ok(/application\/octet-stream/.test(dlBody) && /nosniff/.test(dlBody), "a download is an opaque blob");
  ok(/\$\{\(row as any\)\.sha256 \|\| "artifact"\}\.bin/.test(dlBody),
    "…named by its SHA-256, never by the name it had on the endpoint — that is how a sample gets double-clicked by the analyst");
  ok(/auditLog\(/.test(dlBody), "…and every download is audited");
  ok(/requireAdmin/.test(dlBody), "…and admin-only");

  const list = routes.slice(routes.indexOf('app.get("/api/agents/:id/artifacts"'));
  ok(/storagePath, \.\.\.rest/.test(list.slice(0, 1200)),
    "the listing strips the server filesystem path — useless to a browser, and exactly what ends up in a screenshot");
}

// ───────────────────────── 5. it ships
console.log("\n5. it reaches endpoints");
{
  ok(RUNTIME_JS.includes("exsiem-files.js"), "exsiem-files.js is in the shipping manifest");
  ok(RUNTIME_JS.includes("exsiem-agent-collect.js"),
    "…and so is the diagnostics collector, which collect_diagnostics runs in-process");
  const agentJs = readFileSync(join(ROOT, "agent", "exsiem-agent.js"), "utf8");
  ok(/actionId=\$\{encodeURIComponent\(actionId\)\}/.test(agentJs),
    "the upload names the action that asked for it");
  ok(/enforceFingerprintPin\(req, pin\)/.test(agentJs.slice(agentJs.indexOf("async function uploadArtifact"))),
    "the upload honours certificate pinning like every other request");
  ok(/applyProxy\(options, url, proxyEnv\(\), config\.proxyUrl\)/.test(agentJs.slice(agentJs.indexOf("async function uploadArtifact"))),
    "…and goes through the proxy, or it would be the one request that fails on a proxied network");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} agent-file-actions: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log("   - " + f); process.exit(1); }
